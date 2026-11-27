package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"c2ray/internal/aether"
	"c2ray/internal/model"
	"c2ray/internal/share"
	"c2ray/internal/store"
	xraycfg "c2ray/internal/xray/config"
)

func (s *Server) handleProfilesList(w http.ResponseWriter, r *http.Request) {
	var filter store.ProfileFilter
	groupParam := r.URL.Query().Get("group")
	switch groupParam {
	case "", "all":
	case "default":
		filter.DefaultOnly = true
	default:
		id, err := strconv.ParseInt(groupParam, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid group parameter"})
			return
		}
		filter.SubscriptionID = &id
	}
	filter.Search = r.URL.Query().Get("q")

	list, err := s.profiles.List(r.Context(), filter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []model.Profile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": list})
}

type importProfilesRequest struct {
	Text           string `json:"text"`
	SubscriptionID *int64 `json:"subscription_id"`
}

func (s *Server) handleProfilesImport(w http.ResponseWriter, r *http.Request) {
	var body importProfilesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	parsed, parseErrors := share.Parse(body.Text)
	if len(parsed) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":        "no valid profiles found",
			"parse_errors": parseErrors,
		})
		return
	}

	for i := range parsed {
		parsed[i].SubscriptionID = body.SubscriptionID
		parsed[i].SortOrder = i
	}

	created, err := s.profiles.CreateBatch(r.Context(), parsed)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("imported %d server profile(s)", len(created)))

	writeJSON(w, http.StatusOK, map[string]any{
		"imported":     len(created),
		"profiles":     created,
		"parse_errors": parseErrors,
	})
}

func (s *Server) handleProfileCreate(w http.ResponseWriter, r *http.Request) {
	var body model.Profile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.Remark == "" {
		if body.Protocol == "aether" {
			ac := aether.NormalizeConfig(body)
			body.Remark = "Aether (" + ac.Protocol + ")"
		} else {
			body.Remark = body.Address
		}
	}
	if !body.IsCustom {
		if link, err := share.Serialize(body); err == nil {
			body.ShareLink = link
		}
	}
	created, err := s.profiles.Create(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"profile": created})
}

func (s *Server) handleProfileUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid profile id"})
		return
	}
	var body model.Profile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	body.ID = id
	updated, err := s.profiles.Update(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	if updated.IsActive && s.proc.Status().Running {
		_ = s.startActiveProfile(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": updated})
}

func (s *Server) handleProfileDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid profile id"})
		return
	}

	existing, err := s.profiles.Get(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err := s.profiles.Delete(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if existing.IsActive && (s.proc.Status().Running || s.aether.Status().Running) {
		_ = s.proc.Stop()
		_ = s.aether.Stop()
		s.hub.Broadcast("core_status", s.proc.Status())
		s.hub.Broadcast("aether_status", s.aether.Status())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type bulkDeleteRequest struct {
	IDs []int64 `json:"ids"`
}

func (s *Server) handleProfilesBulkDelete(w http.ResponseWriter, r *http.Request) {
	var body bulkDeleteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	deleted, err := s.profiles.BulkDelete(r.Context(), body.IDs)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func (s *Server) handleProfileActivate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid profile id"})
		return
	}

	p, err := s.profiles.SetActive(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.activeBalancerID = 0
	s.mu.Unlock()

	var startWarning string
	status := s.proc.Status()
	if status.Installed {
		if err := s.startActiveProfile(r.Context()); err != nil {
			startWarning = err.Error()
		}
		status = s.proc.Status()
	} else {
		startWarning = "Active server saved, but Xray binary is not installed yet (install in Core tab)."
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"profile": p,
		"core":    status,
		"aether":  s.aether.Status(),
		"warning": startWarning,
	})
}

func (s *Server) handleProfileShare(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid profile id"})
		return
	}
	p, err := s.profiles.Get(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	uri, err := share.Serialize(p)
	if err != nil {
		uri = p.ShareLink
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"share_link": uri,
		"remark":     p.Remark,
	})
}

type reorderProfilesRequest struct {
	IDs []int64 `json:"ids"`
}

func (s *Server) handleProfilesReorder(w http.ResponseWriter, r *http.Request) {
	var body reorderProfilesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := s.profiles.Reorder(r.Context(), body.IDs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type moveProfilesRequest struct {
	IDs            []int64 `json:"ids"`
	SubscriptionID *int64  `json:"subscription_id"`
}

func (s *Server) handleProfilesMove(w http.ResponseWriter, r *http.Request) {
	var body moveProfilesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	moved, err := s.profiles.MoveGroup(r.Context(), body.IDs, body.SubscriptionID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"moved": moved})
}

func (s *Server) handleProfileClone(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid profile id"})
		return
	}
	cloned, err := s.profiles.Clone(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"profile": cloned})
}

func (s *Server) handleProfilePreviewOutbound(w http.ResponseWriter, r *http.Request) {
	var body model.Profile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if body.IsCustom {
		writeJSON(w, http.StatusOK, map[string]any{"json": body.Settings.CustomJSON})
		return
	}
	chain, err := xraycfg.BuildOutboundChain(body, appSettings, "proxy", s.loadProfileMap(r.Context()))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var payload any = chain[0]
	if len(chain) > 1 {
		payload = chain
	}
	pretty, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"json": string(pretty)})
}

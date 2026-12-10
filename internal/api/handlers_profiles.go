package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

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
	HysteriaCore   string `json:"hysteria_core,omitempty"`
}

func applyDefaultHysteriaCore(profiles []model.Profile, explicitCore, defaultCore string) {
	chosen := strings.ToLower(strings.TrimSpace(explicitCore))
	if chosen != "hysteria" && chosen != "xray" {
		chosen = strings.ToLower(strings.TrimSpace(defaultCore))
	}
	if chosen != "hysteria" && chosen != "xray" {
		return
	}
	for i := range profiles {
		if !model.IsHysteriaProtocol(profiles[i].Protocol) {
			continue
		}
		if profiles[i].Settings.Hysteria != nil {
			ov := strings.ToLower(strings.TrimSpace(profiles[i].Settings.Hysteria.ServerOverride))
			if strings.HasPrefix(ov, "realm://") || strings.HasPrefix(ov, "realm+http://") {
				profiles[i].Settings.HyCore = "hysteria"
				continue
			}
		}
		if profiles[i].Settings.HyCore == "" {
			profiles[i].Settings.HyCore = chosen
		}
	}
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

	defaultCore := ""
	if appSettings, err := s.settings.GetAll(r.Context()); err == nil {
		defaultCore = appSettings.Core.HysteriaDefaultCore
	}
	applyDefaultHysteriaCore(parsed, body.HysteriaCore, defaultCore)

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
	if model.IsDNSTunnelProfile(body) && body.Settings.DNSTunnel != nil {
		if body.Address == "" && len(body.Settings.DNSTunnel.Domains) > 0 {
			body.Address = body.Settings.DNSTunnel.Domains[0]
		}
		if body.Port == 0 {
			body.Port = 53
		}
		if body.Network == "" {
			body.Network = "udp"
		}
	}
	if body.Remark == "" {
		if body.Protocol == "aether" {
			ac := aether.NormalizeConfig(body)
			body.Remark = "Aether (" + ac.Protocol + ")"
		} else if model.IsDNSTunnelProfile(body) {
			if body.Address != "" {
				body.Remark = model.DNSTunnelEngineLabel(body) + " (" + body.Address + ")"
			} else {
				body.Remark = model.DNSTunnelEngineLabel(body)
			}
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

	if s.isProxyRunning() && (updated.IsActive || s.isProfileReferencedInActiveConfig(r.Context(), updated.ID)) {
		_ = s.startActiveProfile(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": updated})
}

func (s *Server) isProfileReferencedInActiveConfig(ctx context.Context, profileID int64) bool {
	if profileID <= 0 {
		return false
	}
	allProfiles := s.loadProfileMap(ctx)
	chainContains := func(root model.Profile) bool {
		visited := map[int64]bool{}
		cur := root
		for depth := 0; depth < 6; depth++ {
			if cur.ID == profileID {
				return true
			}
			if cur.ID > 0 {
				if visited[cur.ID] {
					break
				}
				visited[cur.ID] = true
			}
			if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
				break
			}
			next, ok := allProfiles[*cur.Settings.DialerProxyID]
			if !ok {
				break
			}
			cur = next
		}
		return false
	}

	s.mu.Lock()
	balID := s.activeBalancerID
	s.mu.Unlock()
	if balID > 0 {
		if bg, err := s.balancers.Get(ctx, balID); err == nil {
			if bg.FallbackProfileID != nil && *bg.FallbackProfileID > 0 {
				if *bg.FallbackProfileID == profileID {
					return true
				}
				if fb, ok := allProfiles[*bg.FallbackProfileID]; ok && chainContains(fb) {
					return true
				}
			}
			for _, m := range s.loadBalancerMembers(ctx, bg.MemberIDs) {
				if chainContains(m) {
					return true
				}
			}
		}
	} else if active, err := s.profiles.GetActive(ctx); err == nil && active != nil {
		if chainContains(*active) {
			return true
		}
	}

	for _, ex := range s.loadExtraInbounds(ctx) {
		if !ex.Enabled || ex.TargetProfileID == nil || *ex.TargetProfileID <= 0 {
			continue
		}
		if *ex.TargetProfileID == profileID {
			return true
		}
		if target, ok := allProfiles[*ex.TargetProfileID]; ok && chainContains(target) {
			return true
		}
	}
	return false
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
	wasReferenced := !existing.IsActive && s.isProfileReferencedInActiveConfig(r.Context(), id)
	if err := s.profiles.Delete(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if existing.IsActive && (s.proc.Status().Running || s.aether.Status().Running || s.psiphon.Status().Running || s.hysteria.Status().Running || s.dnstunnel.Status().Running || (s.firefoxvpn.Status().Running && !s.firefoxvpn.Status().DaemonOnly)) {
		_ = s.proc.Stop()
		_ = s.aether.Stop()
		_ = s.psiphon.Stop()
		_ = s.hysteria.Stop()
		_ = s.dnstunnel.Stop()
		if !s.firefoxvpn.Status().DaemonOnly {
			_ = s.firefoxvpn.Stop()
		}
		s.hub.Broadcast("core_status", s.proc.Status())
		s.hub.Broadcast("aether_status", s.aether.Status())
		s.hub.Broadcast("psiphon_status", s.psiphon.Status())
		s.hub.Broadcast("hysteria_status", s.hysteria.Status())
		s.hub.Broadcast("dnstunnel_status", s.dnstunnel.Status())
		s.hub.Broadcast("firefoxvpn_status", s.firefoxvpn.Status())
	} else if wasReferenced && s.isProxyRunning() {
		_ = s.startActiveConfiguration(r.Context())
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
	canStartStandaloneHy := model.IsNativeHysteriaProfile(p) && s.hysteria.Status().Installed
	canStartStandalonePsiphon := model.IsPsiphonProtocol(p.Protocol) && s.psiphon.Status().Installed
	if status.Installed || canStartStandaloneHy || canStartStandalonePsiphon {
		if err := s.startActiveProfile(r.Context()); err != nil {
			startWarning = err.Error()
		}
		status = s.proc.Status()
	} else if model.IsNativeHysteriaProfile(p) {
		startWarning = "Active server saved, but Hysteria 2 binary is not installed yet (install in Core tab)."
	} else if model.IsPsiphonProtocol(p.Protocol) {
		startWarning = "Active server saved, but Psiphon binary is not installed yet (install/update Aether in Core tab)."
	} else {
		startWarning = "Active server saved, but Xray binary is not installed yet (install in Core tab)."
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"profile":    p,
		"core":       status,
		"aether":     s.aether.Status(),
		"psiphon":    s.psiphon.Status(),
		"hysteria":   s.hysteria.Status(),
		"dnstunnel":  s.dnstunnel.Status(),
		"firefoxvpn": s.firefoxvpn.Status(),
		"warning":    startWarning,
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

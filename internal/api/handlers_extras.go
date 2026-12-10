package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"c2ray/internal/model"
	"c2ray/internal/store"
	xraycfg "c2ray/internal/xray/config"
)

func (s *Server) loadProfileMap(ctx context.Context) map[int64]model.Profile {
	list, err := s.profiles.List(ctx, store.ProfileFilter{})
	if err != nil {
		return nil
	}
	m := make(map[int64]model.Profile, len(list))
	for _, p := range list {
		m[p.ID] = p
	}
	return m
}

func (s *Server) loadExtraInbounds(ctx context.Context) []model.ExtraInbound {
	if s.inbounds == nil {
		return nil
	}
	list, err := s.inbounds.List(ctx)
	if err != nil {
		return nil
	}
	return list
}

// --- Profiles: Deduplicate & Select Fastest ---

type groupScopeRequest struct {
	Group string `json:"group"`
}

func parseGroupFilter(group string) (store.ProfileFilter, error) {
	var f store.ProfileFilter
	switch group {
	case "", "all":
	case "default":
		f.DefaultOnly = true
	default:
		id, err := strconv.ParseInt(group, 10, 64)
		if err != nil {
			return f, fmt.Errorf("invalid group %q", group)
		}
		f.SubscriptionID = &id
	}
	return f, nil
}

func (s *Server) handleProfilesDeduplicate(w http.ResponseWriter, r *http.Request) {
	var body groupScopeRequest
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)

	filter, err := parseGroupFilter(body.Group)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	removed, err := s.profiles.Deduplicate(r.Context(), filter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if removed > 0 {
		s.proc.AppendLog("c2ray", "info", fmt.Sprintf("removed %d duplicate server(s)", removed))
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed})
}

func (s *Server) handleProfilesSelectFastest(w http.ResponseWriter, r *http.Request) {
	var body groupScopeRequest
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)

	filter, err := parseGroupFilter(body.Group)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	fastest, err := s.profiles.FindFastest(r.Context(), filter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if fastest == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no tested servers with positive latency found; run TCPing or Real Delay first"})
		return
	}

	activated, err := s.profiles.SetActive(r.Context(), fastest.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.activeBalancerID = 0
	s.mu.Unlock()

	var warning string
	status := s.proc.Status()
	if status.Installed {
		if err := s.startActiveConfiguration(r.Context()); err != nil {
			warning = err.Error()
		}
		status = s.proc.Status()
	} else {
		warning = "Fastest server selected, but Xray binary is not installed yet."
	}
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("auto-selected fastest server: %s", activated.Remark))
	writeJSON(w, http.StatusOK, map[string]any{
		"profile": activated,
		"core":    status,
		"warning": warning,
	})
}

// --- Extra Inbounds & Port-to-Node Mapping ---

func (s *Server) handleInboundsList(w http.ResponseWriter, r *http.Request) {
	list, err := s.inbounds.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []model.ExtraInbound{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": list})
}

func (s *Server) handleInboundCreate(w http.ResponseWriter, r *http.Request) {
	var body model.ExtraInbound
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.Port < 1 || body.Port > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid port (1-65535) is required"})
		return
	}
	created, err := s.inbounds.Create(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var warning string
	if s.isProxyRunning() {
		if err := s.startActiveConfiguration(r.Context()); err != nil {
			warning = err.Error()
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inbound": created, "warning": warning})
}

func (s *Server) handleInboundUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid inbound id"})
		return
	}
	var body model.ExtraInbound
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.Port < 1 || body.Port > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid port (1-65535) is required"})
		return
	}
	body.ID = id
	updated, err := s.inbounds.Update(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var warning string
	if s.isProxyRunning() {
		if err := s.startActiveConfiguration(r.Context()); err != nil {
			warning = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbound": updated, "warning": warning})
}

func (s *Server) handleInboundDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid inbound id"})
		return
	}
	if err := s.inbounds.Delete(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	var warning string
	if s.isProxyRunning() {
		if err := s.startActiveConfiguration(r.Context()); err != nil {
			warning = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "warning": warning})
}

// --- Live Connections Inspector (RAM-only) ---

func (s *Server) handleConnectionsList(w http.ResponseWriter, r *http.Request) {
	appSettings, _ := s.settings.GetAll(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"connections": s.proc.Connections(),
		"capturing":   appSettings.Core.AccessLogStream,
	})
}

func (s *Server) handleConnectionsClear(w http.ResponseWriter, _ *http.Request) {
	s.proc.ClearConnections()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type toggleConnectionsRequest struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) handleConnectionsToggle(w http.ResponseWriter, r *http.Request) {
	var body toggleConnectionsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	appSettings.Core.AccessLogStream = body.Enabled
	raw, _ := json.Marshal(appSettings.Core)
	if err := s.settings.SetRaw(r.Context(), "core", raw); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	var warning string
	if s.proc.Status().Running {
		if err := s.startActiveConfiguration(r.Context()); err != nil {
			warning = err.Error()
		}
	}
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("live connection capture %s (RAM-only)", map[bool]string{true: "enabled", false: "disabled"}[body.Enabled]))
	writeJSON(w, http.StatusOK, map[string]any{
		"capturing": body.Enabled,
		"warning":   warning,
	})
}

// --- Route Tester & Saved Routing Rule Sets ---

type routeTestRequest struct {
	Target  string `json:"target"`
	Port    string `json:"port"`
	Network string `json:"network"`
}

func (s *Server) handleRoutingTest(w http.ResponseWriter, r *http.Request) {
	var body routeTestRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.Target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target domain or IP is required"})
		return
	}
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	rules, err := s.routing.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	res := xraycfg.TestRoute(body.Target, body.Port, body.Network, appSettings, rules, s.cfg.AssetsDir())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRoutingSetsList(w http.ResponseWriter, r *http.Request) {
	sets, err := s.routingSets.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if sets == nil {
		sets = []model.RoutingSet{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sets": sets})
}

type saveRoutingSetRequest struct {
	Name string `json:"name"`
}

func (s *Server) handleRoutingSetSave(w http.ResponseWriter, r *http.Request) {
	var body saveRoutingSetRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	rules, err := s.routing.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	saved, err := s.routingSets.Save(r.Context(), model.RoutingSet{
		Name:           body.Name,
		Mode:           appSettings.Routing.Mode,
		DomainStrategy: appSettings.Routing.DomainStrategy,
		Rules:          rules,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"set": saved})
}

func (s *Server) handleRoutingSetDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid routing set id"})
		return
	}
	if err := s.routingSets.Delete(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRoutingSetActivate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid routing set id"})
		return
	}
	set, err := s.routingSets.Get(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err := s.routingSets.ReplaceActiveRules(r.Context(), set.Rules); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	appSettings, err := s.settings.GetAll(r.Context())
	if err == nil {
		appSettings.Routing.Mode = set.Mode
		appSettings.Routing.DomainStrategy = set.DomainStrategy
		raw, _ := json.Marshal(appSettings.Routing)
		_ = s.settings.SetRaw(r.Context(), "routing", raw)
	}
	if s.proc.Status().Running {
		_ = s.startActiveConfiguration(r.Context())
	}
	rules, _ := s.routing.List(r.Context())
	updatedSettings, _ := s.settings.GetAll(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"set":      set,
		"rules":    rules,
		"settings": updatedSettings,
	})
}

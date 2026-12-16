package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	sniproxycfg "c2ray/internal/snispoofproxy/config"
	sniproxyctrl "c2ray/internal/snispoofproxy/controller"
	"c2ray/internal/snispoofproxy/spoof"
)

func (s *Server) handleSNISpoofProxyStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.sniSpoofProxy.Status())
}

func (s *Server) handleSNISpoofProxyMeta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"default_rotate_pool":     sniproxycfg.DefaultRotatePool(),
		"default_rotate_ttl_pool": sniproxycfg.DefaultRotateTTLPool(),
		"default_scan_candidates": spoof.DefaultScanCandidates(),
		"verified_speedtest_snis": []string{"www.speedtest.net", "speedtest.net", "c.speedtest.net", "api.speedtest.net"},
		"payload_modes":           []string{"clienthello", "hex", "http"},
		"d222_split_modes":        []string{"sni", "decoy"},
		"probe_suites":            []string{"default", "ipopt-d222", "ablation", "settle"},
	})
}

func (s *Server) handleSNISpoofProxyDriverInstall(w http.ResponseWriter, r *http.Request) {
	caps, err := s.sniSpoofProxy.InstallDriver(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":        err.Error(),
			"capabilities": caps,
			"status":       s.sniSpoofProxy.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"capabilities": caps,
		"status":       s.sniSpoofProxy.Status(),
	})
}

func (s *Server) handleSNISpoofProxyStart(w http.ResponseWriter, _ *http.Request) {
	if err := s.sniSpoofProxy.Start(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.sniSpoofProxy.Status())
}

func (s *Server) handleSNISpoofProxyStop(w http.ResponseWriter, _ *http.Request) {
	_ = s.sniSpoofProxy.Stop()
	writeJSON(w, http.StatusOK, s.sniSpoofProxy.Status())
}

func (s *Server) handleSNISpoofProxyRestart(w http.ResponseWriter, _ *http.Request) {
	if err := s.sniSpoofProxy.Restart(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.sniSpoofProxy.Status())
}

func (s *Server) handleSNISpoofProxyRotatorReset(w http.ResponseWriter, _ *http.Request) {
	s.sniSpoofProxy.ResetRotator()
	writeJSON(w, http.StatusOK, s.sniSpoofProxy.Status())
}

func (s *Server) handleSNISpoofProxyConfigGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.sniSpoofProxy.GetConfig())
}

func (s *Server) handleSNISpoofProxyConfigUpdate(w http.ResponseWriter, r *http.Request) {
	var incoming sniproxycfg.Config
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&incoming); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if incoming.Target != "" {
		incoming.Fallback = incoming.Target
	}
	restart := r.URL.Query().Get("restart") != "false"
	if err := s.sniSpoofProxy.SaveConfig(incoming, restart); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": s.sniSpoofProxy.GetConfig(),
		"status": s.sniSpoofProxy.Status(),
	})
}

func (s *Server) handleSNISpoofProxyLogsGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": s.sniSpoofProxy.Hub().RecentLogs(),
	})
}

func (s *Server) handleSNISpoofProxyLogsClear(w http.ResponseWriter, _ *http.Request) {
	s.sniSpoofProxy.Hub().ClearLogs()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSNISpoofProxyProfilesList(w http.ResponseWriter, _ *http.Request) {
	list, err := s.sniSpoofProxy.ListProfiles()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": list})
}

func (s *Server) handleSNISpoofProxyProfileSave(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string              `json:"name"`
		Config *sniproxycfg.Config `json:"config,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.sniSpoofProxy.GetConfig()
	if body.Config != nil {
		cfg = *body.Config
		if cfg.Target != "" {
			cfg.Fallback = cfg.Target
		}
	}
	if err := s.sniSpoofProxy.SaveProfile(body.Name, cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	list, _ := s.sniSpoofProxy.ListProfiles()
	writeJSON(w, http.StatusOK, map[string]any{"profiles": list})
}

func (s *Server) handleSNISpoofProxyProfileLoad(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		Restart bool   `json:"restart"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cfg, err := s.sniSpoofProxy.LoadProfile(body.Name, body.Restart)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": cfg, "status": s.sniSpoofProxy.Status()})
}

func (s *Server) handleSNISpoofProxyProfileDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.sniSpoofProxy.DeleteProfile(body.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	list, _ := s.sniSpoofProxy.ListProfiles()
	writeJSON(w, http.StatusOK, map[string]any{"profiles": list})
}

func (s *Server) handleSNISpoofProxyProbeRun(w http.ResponseWriter, r *http.Request) {
	var req sniproxyctrl.ProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.sniSpoofProxy.RunProbe(req); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
}

func (s *Server) handleSNISpoofProxyProbeCancel(w http.ResponseWriter, _ *http.Request) {
	s.sniSpoofProxy.CancelProbe()
	writeJSON(w, http.StatusOK, map[string]bool{"cancelled": true})
}

func (s *Server) handleSNISpoofProxyScanRun(w http.ResponseWriter, r *http.Request) {
	var req sniproxyctrl.ScanSNIRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.sniSpoofProxy.RunScanSNI(req); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
}

func (s *Server) handleSNISpoofProxyScanCancel(w http.ResponseWriter, _ *http.Request) {
	s.sniSpoofProxy.CancelScanSNI()
	writeJSON(w, http.StatusOK, map[string]bool{"cancelled": true})
}

func (s *Server) handleSNISpoofProxyApplyProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProfileID       int64 `json:"profile_id"`
		StartService    bool  `json:"start_service"`
		ActivateProfile bool  `json:"activate_profile"`
		DisableFragment *bool `json:"disable_fragment,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.ProfileID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile_id is required"})
		return
	}

	prof, err := s.profiles.Get(r.Context(), body.ProfileID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "profile not found"})
		return
	}
	proto := strings.ToLower(strings.TrimSpace(prof.Protocol))
	if proto != "vless" && proto != "vmess" && proto != "trojan" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("protocol %q is not supported by SNI-spoof proxy (use vless, vmess, or trojan)", prof.Protocol)})
		return
	}

	cfg := s.sniSpoofProxy.GetConfig()
	host, portStr, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid SNI-spoof listen address: " + cfg.Listen})
		return
	}
	if host == "0.0.0.0" || host == "::" || host == "" {
		host = "127.0.0.1"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid SNI-spoof listen port: " + portStr})
		return
	}

	prof.Address = host
	prof.Port = port
	// Clear per-profile DialMode so packets aren't double-spoofed.
	prof.Settings.DialMode = ""

	disableFrag := true
	if body.DisableFragment != nil {
		disableFrag = *body.DisableFragment
	}
	if disableFrag {
		if appSettings, gErr := s.settings.GetAll(r.Context()); gErr == nil && appSettings.Fragment.Enabled {
			appSettings.Fragment.Enabled = false
			if raw, mErr := json.Marshal(appSettings.Fragment); mErr == nil {
				_ = s.settings.SetRaw(r.Context(), "fragment", raw)
			}
		}
	}

	updated, err := s.profiles.Update(r.Context(), prof)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "update profile: " + err.Error()})
		return
	}

	if body.StartService && !s.sniSpoofProxy.Status().Running {
		if err := s.sniSpoofProxy.Start(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error":   "profile updated, but failed to start SNI-spoof: " + err.Error(),
				"profile": updated,
				"status":  s.sniSpoofProxy.Status(),
			})
			return
		}
	}

	if body.ActivateProfile {
		if err := s.ActivateProfileByID(r.Context(), updated.ID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error":   "profile updated, but failed to activate Xray profile: " + err.Error(),
				"profile": updated,
				"status":  s.sniSpoofProxy.Status(),
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"profile": updated,
		"status":  s.sniSpoofProxy.Status(),
	})
}

package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"c2ray/internal/aether"
	"c2ray/internal/dnstunnel"
	"c2ray/internal/firefoxvpn"
	"c2ray/internal/hysteria"
	"c2ray/internal/model"
	"c2ray/internal/psiphon"
	"c2ray/internal/store"
	"c2ray/internal/xray/config"
)

func (s *Server) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": appSettings})
}

func (s *Server) handleSettingsUpdate(w http.ResponseWriter, r *http.Request) {
	var body model.AppSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	if body.Inbounds.SocksPort < 1 || body.Inbounds.SocksPort > 65535 ||
		body.Inbounds.HTTPPort < 1 || body.Inbounds.HTTPPort > 65535 ||
		body.Inbounds.SocksPort == body.Inbounds.HTTPPort {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or duplicate inbound ports"})
		return
	}
	if body.Core.AetherListenPort == 0 {
		body.Core.AetherListenPort = aether.DefaultListenPort
	}
	if body.Core.AetherListenPort < 1 || body.Core.AetherListenPort > 65530 ||
		body.Core.AetherListenPort == body.Inbounds.SocksPort ||
		body.Core.AetherListenPort == body.Inbounds.HTTPPort {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or conflicting Aether listen port"})
		return
	}
	if body.Core.HysteriaListenPort == 0 {
		body.Core.HysteriaListenPort = hysteria.DefaultListenPort
	}
	if body.Core.HysteriaListenPort < 1 || body.Core.HysteriaListenPort > 65530 ||
		body.Core.HysteriaListenPort == body.Inbounds.SocksPort ||
		body.Core.HysteriaListenPort == body.Inbounds.HTTPPort ||
		body.Core.HysteriaListenPort == body.Core.AetherListenPort {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or conflicting Hysteria listen port"})
		return
	}
	if body.Core.DNSTunnelListenPort == 0 {
		body.Core.DNSTunnelListenPort = dnstunnel.DefaultListenPort
	}
	if body.Core.DNSTunnelListenPort < 1 || body.Core.DNSTunnelListenPort > 65530 ||
		body.Core.DNSTunnelListenPort == body.Inbounds.SocksPort ||
		body.Core.DNSTunnelListenPort == body.Inbounds.HTTPPort ||
		body.Core.DNSTunnelListenPort == body.Core.AetherListenPort ||
		body.Core.DNSTunnelListenPort == body.Core.HysteriaListenPort {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or conflicting DNS Tunnel listen port"})
		return
	}
	switch strings.ToLower(strings.TrimSpace(body.Core.HysteriaDefaultCore)) {
	case "hysteria":
		body.Core.HysteriaDefaultCore = "hysteria"
	default:
		body.Core.HysteriaDefaultCore = "xray"
	}
	switch strings.ToLower(strings.TrimSpace(body.Core.LogLevel)) {
	case "debug", "info", "warning", "error", "none":
		body.Core.LogLevel = strings.ToLower(strings.TrimSpace(body.Core.LogLevel))
	case "warn":
		body.Core.LogLevel = "warning"
	default:
		body.Core.LogLevel = "warning"
	}
	if body.Core.HysteriaUpMbps < 0 {
		body.Core.HysteriaUpMbps = 0
	}
	if body.Core.HysteriaDownMbps < 0 {
		body.Core.HysteriaDownMbps = 0
	}

	sections := []struct {
		key string
		val any
	}{
		{"inbounds", body.Inbounds},
		{"geo", body.Geo},
		{"test", body.Test},
		{"routing", body.Routing},
		{"core", body.Core},
		{"fragment", body.Fragment},
		{"mux", body.Mux},
		{"dns", body.DNS},
		{"failover", body.Failover},
		{"tun", body.TUN},
	}
	for _, sec := range sections {
		raw, err := json.Marshal(sec.val)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if err := s.settings.SetRaw(r.Context(), sec.key, raw); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}

	var applyWarning string
	if s.isProxyRunning() {
		if err := s.startActiveConfiguration(r.Context()); err != nil {
			applyWarning = err.Error()
		}
	}

	updated, _ := s.settings.GetAll(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": updated,
		"warning":  applyWarning,
	})
}

func (s *Server) handleConfigPreview(w http.ResponseWriter, r *http.Request) {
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

	aetherPort := appSettings.Core.AetherListenPort
	if aetherPort <= 0 {
		aetherPort = aether.DefaultListenPort
	}
	psiphonPort := appSettings.Core.PsiphonListenPort
	if psiphonPort <= 0 {
		psiphonPort = psiphon.DefaultListenPort
	}
	hysteriaPort := appSettings.Core.HysteriaListenPort
	if hysteriaPort <= 0 {
		hysteriaPort = hysteria.DefaultListenPort
	}
	dnsTunnelPort := appSettings.Core.DNSTunnelListenPort
	if dnsTunnelPort <= 0 {
		dnsTunnelPort = dnstunnel.DefaultListenPort
	}
	ffPort := appSettings.Core.FirefoxVPNListenPort
	if ffPort <= 0 {
		ffPort = firefoxvpn.DefaultListenPort
	}
	extraInbounds := s.loadExtraInbounds(r.Context())
	var tunBypassPort int
	if appSettings.TUN.Enabled {
		tunBypassPort = selectTUNBypassPort(appSettings, s.proc.APIPort(), extraInbounds)
	}
	opts := config.GenerateOptions{
		APIPort:                s.proc.APIPort(),
		AetherPort:             aetherPort,
		AetherUpstreamPort:     aetherPort + 3,
		PsiphonPort:            psiphonPort,
		PsiphonUpstreamPort:    psiphonPort + 3,
		HysteriaPort:           hysteriaPort,
		DNSTunnelPort:          dnsTunnelPort,
		FirefoxVPNPort:         ffPort,
		FirefoxVPNUpstreamPort: ffPort + 3,
		TUNBypassPort:          tunBypassPort,
		AssetsDir:              s.cfg.AssetsDir(),
		AllProfiles:            s.loadProfileMap(r.Context()),
		ExtraInbounds:          extraInbounds,
	}

	var targetProfile model.Profile
	s.mu.Lock()
	balID := s.activeBalancerID
	s.mu.Unlock()

	if balID > 0 {
		bg, err := s.balancers.Get(r.Context(), balID)
		if err == nil {
			members := s.loadBalancerMembers(r.Context(), bg.MemberIDs)
			opts.Balancer = &bg
			opts.BalancerMembers = members
		}
	}

	if opts.Balancer == nil {
		active, err := s.profiles.GetActive(r.Context())
		if err == nil && active != nil {
			targetProfile = *active
		} else {
			list, _ := s.profiles.List(r.Context(), store.ProfileFilter{})
			if len(list) > 0 {
				targetProfile = list[0]
			} else {
				targetProfile = model.Profile{
					Remark:   "Sample Preview",
					Protocol: "vless",
					Address:  "example.com",
					Port:     443,
					Settings: model.ProfileSettings{UUID: "00000000-0000-0000-0000-000000000000"},
				}
			}
		}
	}

	cfgBytes, warnings, err := config.GenerateMainConfigWithWarnings(targetProfile, appSettings, rules, opts)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"json":     string(cfgBytes),
		"warnings": warnings,
	})
}

func (s *Server) handleTrafficDaily(w http.ResponseWriter, r *http.Request) {
	days := 14
	if q := r.URL.Query().Get("days"); q != "" {
		if parsed, err := strconv.Atoi(q); err == nil && parsed > 0 && parsed <= 90 {
			days = parsed
		}
	}
	list, err := s.traffic.ListRecent(r.Context(), days)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []store.DailyTraffic{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": list})
}

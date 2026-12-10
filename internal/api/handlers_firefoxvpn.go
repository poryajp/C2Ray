package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"c2ray/internal/firefoxvpn"
	"c2ray/internal/model"
	"c2ray/internal/xray/updater"
)

func (s *Server) tunBypassSOCKSURL() string {
	bypass := s.tunMgr.BypassInfo()
	if !bypass.Active {
		return ""
	}
	if port := bypass.EffectiveSOCKSPort(); port > 0 {
		return fmt.Sprintf("socks5://127.0.0.1:%d", port)
	}
	return ""
}

func (s *Server) ensureFirefoxVPNDaemon(ctx context.Context) (*firefoxvpn.Client, error) {
	port := firefoxvpn.DefaultListenPort
	if appSettings, err := s.settings.GetAll(ctx); err == nil && appSettings.Core.FirefoxVPNListenPort > 0 {
		port = appSettings.Core.FirefoxVPNListenPort
	}
	return s.firefoxvpn.EnsureDaemon(ctx, port, s.tunBypassSOCKSURL())
}

func (s *Server) handleFirefoxVPNStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"firefoxvpn": s.firefoxvpn.Status(),
	})
}

func (s *Server) handleFirefoxVPNReleases(w http.ResponseWriter, r *http.Request) {
	useProxy := r.URL.Query().Get("use_proxy") == "true"
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(useProxy && s.isProxyRunning(), socksPort, 30*time.Second)

	releases, err := firefoxvpn.ListReleases(r.Context(), client, "", 15)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}

func (s *Server) handleFirefoxVPNInstall(w http.ResponseWriter, r *http.Request) {
	var body installCoreRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	prevStatus := s.firefoxvpn.Status()
	wasActive := prevStatus.Running && !prevStatus.DaemonOnly
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(body.UseProxy && s.isProxyRunning(), socksPort, 5*time.Minute)
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installing firefoxvpn core (%s)...", body.Version))

	info, err := firefoxvpn.Install(r.Context(), updater.InstallOptions{
		Version:   body.Version,
		BinDir:    s.cfg.BinDir(),
		TmpDir:    s.cfg.TmpDir(),
		MirrorURL: body.MirrorURL,
		Client:    client,
		OnProgress: func(p updater.DownloadProgress) {
			s.hub.Broadcast("download_progress", p)
		},
		BeforeSwap: func() error {
			if prevStatus.Running {
				return s.firefoxvpn.Stop()
			}
			return nil
		},
	})
	if err != nil {
		s.proc.AppendLog("c2ray", "error", "firefoxvpn install failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	s.firefoxvpn.ClearError()
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installed firefoxvpn core v%s", info.Version))
	if wasActive {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.firefoxvpn.Status()
	s.hub.Broadcast("firefoxvpn_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "firefoxvpn": status})
}

func (s *Server) handleFirefoxVPNUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024*1024)
	if err := r.ParseMultipartForm(128 * 1024 * 1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid multipart upload"})
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing file field"})
		return
	}
	defer file.Close()

	prevStatus := s.firefoxvpn.Status()
	wasActive := prevStatus.Running && !prevStatus.DaemonOnly
	if prevStatus.Running {
		_ = s.firefoxvpn.Stop()
	}

	info, err := firefoxvpn.InstallFromReader(r.Context(), file, hdr.Filename, s.cfg.BinDir(), s.cfg.TmpDir(), false)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.firefoxvpn.ClearError()
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("uploaded firefoxvpn core v%s", info.Version))
	if wasActive {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.firefoxvpn.Status()
	s.hub.Broadcast("firefoxvpn_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "firefoxvpn": status})
}

func (s *Server) handleFirefoxVPNStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.firefoxvpn.Stop(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	status := s.firefoxvpn.Status()
	s.hub.Broadcast("firefoxvpn_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"firefoxvpn": status})
}

func (s *Server) handleFirefoxVPNPreviewConfig(w http.ResponseWriter, r *http.Request) {
	var body model.Profile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	port := appSettings.Core.FirefoxVPNListenPort
	if port <= 0 {
		port = firefoxvpn.DefaultListenPort
	}
	var upstreamURL string
	if body.Settings.DialerProxyID != nil && *body.Settings.DialerProxyID > 0 {
		upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port+3)
		if up, err := s.profiles.Get(r.Context(), *body.Settings.DialerProxyID); err == nil {
			switch {
			case strings.EqualFold(up.Protocol, "aether"):
				ap := appSettings.Core.AetherListenPort
				if ap <= 0 {
					ap = 1819
				}
				if up.Settings.Aether != nil && strings.EqualFold(up.Settings.Aether.PsiphonMode, "chain") {
					ap++
				}
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", ap)
			case model.IsPsiphonProtocol(up.Protocol):
				pp := appSettings.Core.PsiphonListenPort
				if pp <= 0 {
					pp = 1821
				}
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", pp)
			case model.IsNativeHysteriaProfile(up):
				hp := appSettings.Core.HysteriaListenPort
				if hp <= 0 {
					hp = 1829
				}
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", hp)
			case model.IsDNSTunnelProfile(up):
				dp := appSettings.Core.DNSTunnelListenPort
				if dp <= 0 {
					dp = 1839
				}
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", dp)
			}
		}
	}

	cfgJSON, warnings, err := firefoxvpn.PreviewConfigJSON(body, firefoxvpn.RunOptions{
		ListenPort:  port,
		APIPort:     port + firefoxvpn.DefaultAPIPortOffset,
		UpstreamURL: upstreamURL,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"json":     cfgJSON,
		"warnings": warnings,
	})
}

func (s *Server) handleFirefoxVPNAccounts(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.ListAccounts(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNThreshold(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ThresholdPercent float64 `json:"switch_threshold_percent"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.ThresholdPercent < 50 || body.ThresholdPercent > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "switch_threshold_percent must be between 50 and 100"})
		return
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sv, err := client.GetSettings(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	sv.Config.Accounts.SwitchThresholdPercent = body.ThresholdPercent
	if err := client.UpdateSettings(r.Context(), sv.Config); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"switch_threshold_percent": body.ThresholdPercent})
}

func (s *Server) handleFirefoxVPNAccountOrder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := client.SetAccountOrder(r.Context(), body.IDs); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFirefoxVPNAccountActivate(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := client.ActivateAccount(r.Context(), r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFirefoxVPNAccountEnabled(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := client.SetAccountEnabled(r.Context(), r.PathValue("id"), body.Enabled); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFirefoxVPNAccountRefresh(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := client.RefreshAccount(r.Context(), r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFirefoxVPNAccountDelete(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := client.RemoveAccount(r.Context(), r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFirefoxVPNSignInStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email     string `json:"email"`
		Password  string `json:"password"`
		AccountID string `json:"account_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	view, err := client.StartSignIn(r.Context(), body.Email, body.Password, body.AccountID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, view)
}

func (s *Server) handleFirefoxVPNSignInBrowser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email        string `json:"email"`
		SessionToken string `json:"session_token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	view, err := client.StartBrowserSignIn(r.Context(), body.Email, body.SessionToken)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, view)
}

func (s *Server) handleFirefoxVPNSignInGet(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	view, err := client.GetSignIn(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleFirefoxVPNSignInAnswer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	view, err := client.AnswerSignIn(r.Context(), r.PathValue("id"), body.Value)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleFirefoxVPNSignInCancel(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := client.CancelSignIn(r.Context(), r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"cancelled": true})
}

func (s *Server) handleFirefoxVPNBackupExport(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	data, filename, err := client.ExportBackup(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleFirefoxVPNBackupInspect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Data string `json:"data"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.InspectBackup(r.Context(), body.Data)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNBackupImport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Data string `json:"data"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.ImportBackup(r.Context(), body.Data)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNLocations(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.ListLocations(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNLocationsPing(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Codes []string `json:"codes"`
		Fresh bool     `json:"fresh"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body)
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	pingCtx, cancel := context.WithCancel(r.Context())
	s.mu.Lock()
	if s.ffPingCancel != nil {
		s.ffPingCancel()
	}
	s.ffPingCancel = cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		s.ffPingCancel = nil
		s.mu.Unlock()
	}()

	res, err := client.PingLocationsStream(pingCtx, body.Codes, body.Fresh, func(ev firefoxvpn.PingStreamEvent) {
		s.hub.Broadcast("firefoxvpn_ping", ev)
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNLocationsPingCancel(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	cancel := s.ffPingCancel
	s.mu.Unlock()
	cancelled := false
	if cancel != nil {
		cancel()
		cancelled = true
	}
	writeJSON(w, http.StatusOK, map[string]bool{"cancelled": cancelled})
}

func (s *Server) handleFirefoxVPNConnectionTest(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.ConnectionTest(r.Context())
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNRelayTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL string `json:"url"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body)
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.TestRelayStream(r.Context(), body.URL, func(ev firefoxvpn.RelayStreamEvent) {
		s.hub.Broadcast("firefoxvpn_relay_test", ev)
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNDNSTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Servers []string `json:"servers"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body)
	}
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.TestDNS(r.Context(), body.Servers)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNWarp(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.GetWarp(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNWarpTest(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.TestWarp(r.Context())
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirefoxVPNWarpClear(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := client.ClearWarp(r.Context()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFirefoxVPNEdges(w http.ResponseWriter, r *http.Request) {
	client, err := s.ensureFirefoxVPNDaemon(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := client.GetEdges(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

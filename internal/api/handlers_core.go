package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"time"

	"c2ray/internal/aether"
	"c2ray/internal/model"
	"c2ray/internal/tun"
	"c2ray/internal/xray/config"
	"c2ray/internal/xray/updater"
)

type tunSetupError struct {
	err error
}

func (e *tunSetupError) Error() string { return "TUN setup failed: " + e.err.Error() }
func (e *tunSetupError) Unwrap() error { return e.err }

func (s *Server) handleCoreStatus(w http.ResponseWriter, _ *http.Request) {
	status := s.proc.Status()
	geo := updater.GetGeoStatus(s.cfg.AssetsDir())
	writeJSON(w, http.StatusOK, map[string]any{
		"core":   status,
		"aether": s.aether.Status(),
		"geo":    geo,
	})
}

func (s *Server) handleCoreReleases(w http.ResponseWriter, r *http.Request) {
	useProxy := r.URL.Query().Get("use_proxy") == "true"
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(useProxy && s.proc.Status().Running, socksPort, 30*time.Second)

	releases, err := updater.ListReleases(r.Context(), client, "", 15)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}

type installCoreRequest struct {
	Version   string `json:"version"`
	UseProxy  bool   `json:"use_proxy"`
	MirrorURL string `json:"mirror_url"`
}

func (s *Server) handleCoreInstall(w http.ResponseWriter, r *http.Request) {
	var body installCoreRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	wasRunning := s.proc.Status().Running
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(body.UseProxy && wasRunning, socksPort, 5*time.Minute)
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installing xray-core (%s)...", body.Version))

	info, err := updater.InstallCore(r.Context(), updater.InstallOptions{
		Version:   body.Version,
		BinDir:    s.cfg.BinDir(),
		TmpDir:    s.cfg.TmpDir(),
		MirrorURL: body.MirrorURL,
		Client:    client,
		OnProgress: func(p updater.DownloadProgress) {
			s.hub.Broadcast("download_progress", p)
		},
		BeforeSwap: func() error {
			if wasRunning {
				err := s.proc.Stop()
				_ = s.tunMgr.Cleanup()
				return err
			}
			return nil
		},
	})
	if err != nil {
		s.proc.AppendLog("c2ray", "error", "core install failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installed xray-core v%s", info.Version))
	if wasRunning {
		_ = s.startActiveConfiguration(r.Context())
	}
	s.hub.Broadcast("core_status", s.proc.Status())
	writeJSON(w, http.StatusOK, map[string]any{"core": info})
}

func (s *Server) handleCoreUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 96*1024*1024)
	if err := r.ParseMultipartForm(96 * 1024 * 1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid multipart upload"})
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing file field"})
		return
	}
	defer file.Close()

	wasRunning := s.proc.Status().Running
	if wasRunning {
		_ = s.proc.Stop()
		_ = s.tunMgr.Cleanup()
	}

	info, err := updater.InstallCoreFromReader(r.Context(), file, hdr.Filename, s.cfg.BinDir(), s.cfg.TmpDir(), false)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("uploaded xray-core v%s", info.Version))
	if wasRunning {
		_ = s.startActiveConfiguration(r.Context())
	}
	s.hub.Broadcast("core_status", s.proc.Status())
	writeJSON(w, http.StatusOK, map[string]any{"core": info})
}

func (s *Server) handleCoreStart(w http.ResponseWriter, r *http.Request) {
	if err := s.startActiveConfiguration(r.Context()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"core": s.proc.Status()})
}

func (s *Server) handleCoreStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.proc.Stop(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.aether.Stop()
	_ = s.tunMgr.Cleanup()
	status := s.proc.Status()
	aetherStatus := s.aether.Status()
	s.hub.Broadcast("core_status", status)
	s.hub.Broadcast("aether_status", aetherStatus)
	writeJSON(w, http.StatusOK, map[string]any{"core": status, "aether": aetherStatus})
}

func (s *Server) handleCoreRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.startActiveConfiguration(r.Context()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"core": s.proc.Status()})
}

type geoUpdateRequest struct {
	UseProxy  bool   `json:"use_proxy"`
	MirrorURL string `json:"mirror_url"`
}

func (s *Server) handleGeoUpdate(w http.ResponseWriter, r *http.Request) {
	var body geoUpdateRequest
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)

	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	client := updater.HTTPClient(body.UseProxy && s.proc.Status().Running, appSettings.Inbounds.SocksPort, 3*time.Minute)
	s.proc.AppendLog("c2ray", "info", "updating geoip.dat and geosite.dat...")

	geoStatus, err := updater.UpdateGeoFilesWithProgress(
		r.Context(),
		appSettings.Geo,
		s.cfg.AssetsDir(),
		s.cfg.TmpDir(),
		client,
		body.MirrorURL,
		func(p updater.DownloadProgress) {
			s.hub.Broadcast("download_progress", p)
		},
	)
	if err != nil {
		s.proc.AppendLog("c2ray", "error", "geo update failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.proc.AppendLog("c2ray", "info", "geo files updated successfully")
	writeJSON(w, http.StatusOK, map[string]any{"geo": geoStatus})
}

func (s *Server) handleLogsGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"logs": s.proc.Logs()})
}

func (s *Server) handleLogsClear(w http.ResponseWriter, _ *http.Request) {
	s.proc.ClearLogs()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) currentSocksPort(ctx context.Context) int {
	if appSettings, err := s.settings.GetAll(ctx); err == nil {
		return appSettings.Inbounds.SocksPort
	}
	return 1088
}

func (s *Server) startActiveProfile(ctx context.Context) error {
	return s.startActiveConfiguration(ctx)
}

func (s *Server) startActiveConfiguration(ctx context.Context) error {
	appSettings, err := s.settings.GetAll(ctx)
	if err != nil {
		return err
	}
	s.proc.SetAutoRestart(appSettings.Core.AutoRestart)
	s.aether.SetAutoRestart(appSettings.Core.AutoRestart)

	tunEnabled := appSettings.TUN.Enabled
	if tunEnabled {
		if caps := s.tunMgr.Capabilities(); !caps.Supported {
			msg := fmt.Sprintf("TUN mode is enabled in settings but unavailable (%s); starting Xray without TUN", caps.Reason)
			s.log.Warn(msg)
			s.proc.AppendLog("c2ray", "warn", msg)
			appSettings.TUN.Enabled = false
			tunEnabled = false
		}
	}
	// Clear any prior TUN policy routes before DNS bypass lookups or restarting Xray.
	if s.tunMgr.Active() || tunEnabled {
		_ = s.tunMgr.Cleanup()
	}

	rules, err := s.routing.List(ctx)
	if err != nil {
		return err
	}

	aetherPort := appSettings.Core.AetherListenPort
	if aetherPort <= 0 {
		aetherPort = aether.DefaultListenPort
	}
	upstreamPort := aetherPort + 3
	extraInbounds := s.loadExtraInbounds(ctx)
	var tunBypassPort int
	if tunEnabled {
		tunBypassPort = selectTUNBypassPort(appSettings, s.proc.APIPort(), extraInbounds)
	}

	opts := config.GenerateOptions{
		APIPort:            s.proc.APIPort(),
		AetherPort:         aetherPort,
		AetherUpstreamPort: upstreamPort,
		TUNBypassPort:      tunBypassPort,
		AssetsDir:          s.cfg.AssetsDir(),
		AllProfiles:        s.loadProfileMap(ctx),
		ExtraInbounds:      extraInbounds,
	}

	s.mu.Lock()
	balID := s.activeBalancerID
	s.mu.Unlock()

	var targetProfile model.Profile
	var activeID int64
	var activeRemark string

	if balID > 0 {
		bg, err := s.balancers.Get(ctx, balID)
		if err == nil {
			members := s.loadBalancerMembers(ctx, bg.MemberIDs)
			if len(members) > 0 {
				opts.Balancer = &bg
				opts.BalancerMembers = members
				activeRemark = "Balancer: " + bg.Name
			}
		}
	}

	if opts.Balancer == nil {
		active, err := s.profiles.GetActive(ctx)
		if err != nil {
			return err
		}
		if active == nil {
			return fmt.Errorf("no active server selected; choose a server first")
		}
		targetProfile = *active
		activeID = active.ID
		activeRemark = active.Remark
	}

	aetherProf, upstreamProf := config.FindActiveAetherProfile(targetProfile, opts)
	if aetherProf != nil && !s.aether.Status().Installed {
		return fmt.Errorf("Aether core is not installed; download or upload it in the Core tab first")
	}

	var tunBypassIPs []string
	if tunEnabled {
		prepared, prepErr := s.tunMgr.Prepare(ctx, appSettings.TUN)
		if prepErr != nil {
			s.log.Warn("TUN prepare failed", "err", prepErr)
		} else if prepared.InterfaceName != "" {
			opts.TUNInterfaceOverride = prepared.InterfaceName
		}
		tunBypassIPs = s.resolveTUNBypassIPs(ctx, targetProfile, opts, aetherProf)
		if runtime.GOOS != "linux" && aetherProf != nil && upstreamProf == nil {
			tunBypassIPs = append(tunBypassIPs, tun.AetherBypassCIDRs()...)
		}
	}

	cfgBytes, err := config.GenerateMainConfig(targetProfile, appSettings, rules, opts)
	if err != nil {
		return err
	}

	if aetherProf == nil {
		_ = s.aether.Stop()
		if err := s.proc.Start(ctx, cfgBytes, activeID, activeRemark); err != nil {
			return err
		}
	} else {
		aetherOpts := aether.RunOptions{
			ListenPort: aetherPort,
			ConfigPath: filepath.Join(s.cfg.AetherDir(), aether.BaseConfigFile),
			LogLevel:   appSettings.Core.LogLevel,
		}

		// Bidirectional chaining order:
		// - When Aether chains over an upstream Xray server (dialer_proxy_id), start Xray FIRST so
		//   aether-upstream-in (127.0.0.1:<upstreamPort>) is listening before Aether dials --upstream.
		// - Otherwise start Aether FIRST (with Linux TUN SO_MARK if TUN is enabled) and then start Xray.
		if upstreamProf != nil {
			aetherOpts.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", upstreamPort)
			if err := s.proc.Start(ctx, cfgBytes, activeID, activeRemark); err != nil {
				return err
			}
			waitLoopbackListening(ctx, fmt.Sprintf("127.0.0.1:%d", upstreamPort), 2500*time.Millisecond)
			if err := s.aether.Start(ctx, *aetherProf, aetherOpts); err != nil {
				_ = s.proc.Stop()
				return err
			}
		} else {
			if appSettings.TUN.Enabled && appSettings.TUN.SOFMark > 0 {
				aetherOpts.SOMark = appSettings.TUN.SOFMark
			}
			if err := s.aether.Start(ctx, *aetherProf, aetherOpts); err != nil {
				return err
			}
			if err := s.proc.Start(ctx, cfgBytes, activeID, activeRemark); err != nil {
				_ = s.aether.Stop()
				return err
			}
		}
	}

	if !tunEnabled {
		_ = s.tunMgr.Cleanup()
		return nil
	}
	if err := s.applyTUNForSettings(ctx, appSettings.TUN, tunBypassIPs); err != nil {
		return err
	}
	s.tunMgr.SetBypassPort(tunBypassPort)
	return nil
}

func selectTUNBypassPort(appSettings model.AppSettings, apiPort int, extraInbounds []model.ExtraInbound) int {
	aetherPort := appSettings.Core.AetherListenPort
	if aetherPort <= 0 {
		aetherPort = aether.DefaultListenPort
	}
	used := map[int]bool{
		appSettings.Inbounds.SocksPort: true,
		appSettings.Inbounds.HTTPPort:  true,
		aetherPort:                     true,
		aetherPort + 3:                 true,
		apiPort:                        true,
	}
	for _, ex := range extraInbounds {
		if ex.Enabled && ex.Port > 0 {
			used[ex.Port] = true
		}
	}
	for cand := aetherPort + 4; cand < 65535; cand++ {
		if !used[cand] {
			return cand
		}
	}
	for cand := 18000; cand < 65535; cand++ {
		if !used[cand] {
			return cand
		}
	}
	return 0
}

var _ = errors.Is

func waitLoopbackListening(ctx context.Context, addr string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(60 * time.Millisecond)
	}
}

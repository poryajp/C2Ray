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
	"strings"
	"time"

	"c2ray/internal/aether"
	"c2ray/internal/dnstunnel"
	"c2ray/internal/firefoxvpn"
	"c2ray/internal/hysteria"
	"c2ray/internal/model"
	"c2ray/internal/psiphon"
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
		"core":       status,
		"aether":     s.aether.Status(),
		"psiphon":    s.psiphon.Status(),
		"hysteria":   s.hysteria.Status(),
		"dnstunnel":  s.dnstunnel.Status(),
		"firefoxvpn": s.firefoxvpn.Status(),
		"geo":        geo,
	})
}

func (s *Server) handleCoreReleases(w http.ResponseWriter, r *http.Request) {
	useProxy := r.URL.Query().Get("use_proxy") == "true"
	source := r.URL.Query().Get("source")
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(useProxy && s.isProxyRunning(), socksPort, 30*time.Second)

	releases, err := updater.ListReleasesForSource(r.Context(), client, "", source, 15)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}

type installCoreRequest struct {
	Version   string `json:"version"`
	Source    string `json:"source,omitempty"`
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
	client := updater.HTTPClient(body.UseProxy && s.isProxyRunning(), socksPort, 5*time.Minute)
	srcID, repo := updater.NormalizeCoreSource(body.Source)
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installing %s (%s)...", repo, body.Version))

	info, err := updater.InstallCore(r.Context(), updater.InstallOptions{
		Version:   body.Version,
		Source:    srcID,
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
	writeJSON(w, http.StatusOK, map[string]any{"core": s.proc.Status(), "aether": s.aether.Status(), "psiphon": s.psiphon.Status(), "hysteria": s.hysteria.Status(), "dnstunnel": s.dnstunnel.Status(), "firefoxvpn": s.firefoxvpn.Status()})
}

func (s *Server) handleCoreStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.proc.Stop(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.aether.Stop()
	_ = s.psiphon.Stop()
	_ = s.hysteria.Stop()
	_ = s.dnstunnel.Stop()
	_ = s.firefoxvpn.Stop()
	_ = s.tunMgr.Cleanup()
	status := s.proc.Status()
	aetherStatus := s.aether.Status()
	psiStatus := s.psiphon.Status()
	hysteriaStatus := s.hysteria.Status()
	dnsStatus := s.dnstunnel.Status()
	ffStatus := s.firefoxvpn.Status()
	s.hub.Broadcast("core_status", status)
	s.hub.Broadcast("aether_status", aetherStatus)
	s.hub.Broadcast("psiphon_status", psiStatus)
	s.hub.Broadcast("hysteria_status", hysteriaStatus)
	s.hub.Broadcast("dnstunnel_status", dnsStatus)
	s.hub.Broadcast("firefoxvpn_status", ffStatus)
	writeJSON(w, http.StatusOK, map[string]any{"core": status, "aether": aetherStatus, "psiphon": psiStatus, "hysteria": hysteriaStatus, "dnstunnel": dnsStatus, "firefoxvpn": ffStatus})
}

func (s *Server) handleCoreRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.startActiveConfiguration(r.Context()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"core": s.proc.Status(), "aether": s.aether.Status(), "psiphon": s.psiphon.Status(), "hysteria": s.hysteria.Status(), "dnstunnel": s.dnstunnel.Status(), "firefoxvpn": s.firefoxvpn.Status()})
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

	client := updater.HTTPClient(body.UseProxy && s.isProxyRunning(), appSettings.Inbounds.SocksPort, 3*time.Minute)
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
	s.psiphon.SetAutoRestart(appSettings.Core.AutoRestart)
	s.hysteria.SetAutoRestart(appSettings.Core.AutoRestart)
	s.dnstunnel.SetAutoRestart(appSettings.Core.AutoRestart)
	s.firefoxvpn.SetAutoRestart(appSettings.Core.AutoRestart)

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
	upstreamPort := aetherPort + 3
	psiUpstreamPort := psiphonPort + 3
	ffUpstreamPort := ffPort + 3
	extraInbounds := s.loadExtraInbounds(ctx)
	var tunBypassPort int
	if tunEnabled {
		tunBypassPort = selectTUNBypassPort(appSettings, s.proc.APIPort(), extraInbounds)
	}

	opts := config.GenerateOptions{
		APIPort:                s.proc.APIPort(),
		AetherPort:             aetherPort,
		AetherUpstreamPort:     upstreamPort,
		PsiphonPort:            psiphonPort,
		PsiphonUpstreamPort:    psiUpstreamPort,
		HysteriaPort:           hysteriaPort,
		DNSTunnelPort:          dnsTunnelPort,
		FirefoxVPNPort:         ffPort,
		FirefoxVPNUpstreamPort: ffUpstreamPort,
		TUNBypassPort:          tunBypassPort,
		AssetsDir:              s.cfg.AssetsDir(),
		AllProfiles:            s.loadProfileMap(ctx),
		ExtraInbounds:          extraInbounds,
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

	xrayInstalled := s.proc.Status().Installed
	hasEnabledExtra := hasEnabledExtraInbounds(extraInbounds)
	if opts.Balancer == nil && model.IsStandaloneHysteriaProfile(targetProfile, xrayInstalled) {
		if !s.hysteria.Status().Installed {
			return fmt.Errorf("Hysteria 2 core is not installed; download or upload it in the Core tab first")
		}
		if xrayInstalled && hasEnabledExtra {
			s.proc.AppendLog("c2ray", "info", "enabled extra inbounds require Xray-core router; running Hysteria 2 in bridge mode")
		} else {
			if !xrayInstalled && (targetProfile.Settings.Hysteria == nil || targetProfile.Settings.Hysteria.RunMode != "standalone") {
				s.proc.AppendLog("c2ray", "info", "Xray-core is not installed; starting Hysteria 2 in standalone mode")
			}
			_ = s.proc.Stop()
			_ = s.aether.Stop()
			_ = s.psiphon.Stop()
			_ = s.dnstunnel.Stop()
			_ = s.firefoxvpn.Stop()
			_ = s.tunMgr.Cleanup()
			s.hub.Broadcast("core_status", s.proc.Status())
			s.hub.Broadcast("aether_status", s.aether.Status())
			s.hub.Broadcast("firefoxvpn_status", s.firefoxvpn.Status())

			hyOpts := hysteria.RunOptions{
				Mode:             "standalone",
				ListenPort:       hysteriaPort,
				Inbounds:         appSettings.Inbounds,
				CoreSettings:     appSettings.Core,
				HysteriaDir:      s.cfg.HysteriaDir(),
				LogLevel:         appSettings.Core.LogLevel,
				MaterializeCerts: true,
			}
			if err := s.hysteria.Start(ctx, targetProfile, hyOpts); err != nil {
				return err
			}
			return nil
		}
	}

	if opts.Balancer == nil && model.IsStandalonePsiphonProfile(targetProfile, xrayInstalled) {
		if !s.psiphon.Status().Installed {
			return fmt.Errorf("Psiphon core is not installed; download or upload it in the Core tab first")
		}
		if xrayInstalled && hasEnabledExtra {
			s.proc.AppendLog("c2ray", "info", "enabled extra inbounds require Xray-core router; running Psiphon in bridge mode")
		} else {
			if !xrayInstalled && (targetProfile.Settings.Psiphon == nil || targetProfile.Settings.Psiphon.RunMode != "standalone") {
				s.proc.AppendLog("c2ray", "info", "Xray-core is not installed; starting Psiphon in standalone mode")
			}
			_ = s.proc.Stop()
			_ = s.aether.Stop()
			_ = s.hysteria.Stop()
			_ = s.dnstunnel.Stop()
			_ = s.firefoxvpn.Stop()
			_ = s.tunMgr.Cleanup()
			s.hub.Broadcast("core_status", s.proc.Status())
			s.hub.Broadcast("aether_status", s.aether.Status())
			s.hub.Broadcast("hysteria_status", s.hysteria.Status())
			s.hub.Broadcast("dnstunnel_status", s.dnstunnel.Status())
			s.hub.Broadcast("firefoxvpn_status", s.firefoxvpn.Status())

			psiOpts := psiphon.RunOptions{
				Mode:             "standalone",
				ListenPort:       psiphonPort,
				Inbounds:         appSettings.Inbounds,
				PsiphonDir:       s.cfg.PsiphonDir(),
				MaterializeFiles: true,
			}
			return s.psiphon.Start(ctx, targetProfile, psiOpts)
		}
	}

	aetherProf, upstreamProf := config.FindActiveAetherProfile(targetProfile, opts)
	if aetherProf != nil && !s.aether.Status().Installed {
		return fmt.Errorf("Aether core is not installed; download or upload it in the Core tab first")
	}
	if aetherProf != nil && aether.NeedsPsiphon(aether.NormalizeConfig(*aetherProf)) && !s.psiphon.Status().Installed {
		return fmt.Errorf("Psiphon core is not installed; download or upload it in the Core tab to use Aether Psiphon or --handshake-via region modes")
	}
	psiProf, psiUpstreamProf := config.FindActivePsiphonProfile(targetProfile, opts)
	if psiProf != nil && !s.psiphon.Status().Installed {
		return fmt.Errorf("Psiphon core is not installed; download or upload it in the Core tab first")
	}
	hyProf := config.FindActiveHysteriaProfile(targetProfile, opts)
	if hyProf != nil && !s.hysteria.Status().Installed {
		return fmt.Errorf("Hysteria 2 core is not installed; download or upload it in the Core tab first")
	}
	dnsProf := config.FindActiveDNSTunnelProfile(targetProfile, opts)
	if dnsProf != nil && dnsProf.Settings.DNSTunnel != nil {
		eng := dnstunnel.NormalizeEngine(dnsProf.Settings.DNSTunnel.Engine)
		if !s.dnstunnel.IsEngineInstalled(eng) {
			return fmt.Errorf("%s core is not installed; download or upload it in the Core tab first", eng)
		}
	}
	ffProf, ffUpstreamProf := config.FindActiveFirefoxVPNProfile(targetProfile, opts)
	if ffProf != nil && !s.firefoxvpn.Status().Installed {
		return fmt.Errorf("Firefox VPN core is not installed; download or upload it in the Core tab first")
	}

	var tunBypassIPs []string
	if tunEnabled {
		prepared, prepErr := s.tunMgr.Prepare(ctx, appSettings.TUN)
		if prepErr != nil {
			s.log.Warn("TUN prepare failed", "err", prepErr)
		} else {
			if prepared.InterfaceName != "" {
				opts.TUNInterfaceOverride = prepared.InterfaceName
			}
			if prepared.PhysicalInterface != "" {
				opts.TUNPhysicalInterface = prepared.PhysicalInterface
			}
		}
		tunBypassIPs = s.resolveTUNBypassIPs(ctx, targetProfile, opts, aetherProf)
		if runtime.GOOS != "linux" && aetherProf != nil && upstreamProf == nil {
			tunBypassIPs = append(tunBypassIPs, tun.AetherBypassCIDRs()...)
		}
	}

	cfgBytes, warnings, err := config.GenerateMainConfigWithWarnings(targetProfile, appSettings, rules, opts)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		s.proc.AppendLog("c2ray", "warn", w)
	}

	effAetherPort := aetherPort
	if aetherProf != nil && aether.NormalizeConfig(*aetherProf).PsiphonMode == "chain" {
		effAetherPort = aetherPort + 1
	}
	plan, err := planCoreStartup(coreStartupSpec{
		Hysteria:               hyProf,
		DNSTunnel:              dnsProf,
		Aether:                 aetherProf,
		AetherUpstream:         upstreamProf,
		Psiphon:                psiProf,
		PsiphonUpstream:        psiUpstreamProf,
		FirefoxVPN:             ffProf,
		FirefoxVPNUpstream:     ffUpstreamProf,
		HysteriaPort:           hysteriaPort,
		DNSTunnelPort:          dnsTunnelPort,
		AetherEffectivePort:    effAetherPort,
		AetherUpstreamPort:     upstreamPort,
		PsiphonPort:            psiphonPort,
		PsiphonUpstreamPort:    psiUpstreamPort,
		FirefoxVPNPort:         ffPort,
		FirefoxVPNUpstreamPort: ffUpstreamPort,
		TUNEnabled:             tunEnabled,
		TUNBypassPort:          tunBypassPort,
	})
	if err != nil {
		return err
	}

	if hyProf == nil {
		_ = s.hysteria.Stop()
	}
	if dnsProf == nil {
		_ = s.dnstunnel.Stop()
	}
	if aetherProf == nil {
		_ = s.aether.Stop()
	}
	if psiProf == nil {
		_ = s.psiphon.Stop()
	}
	if ffProf == nil && !s.firefoxvpn.Status().DaemonOnly {
		_ = s.firefoxvpn.Stop()
	}

	var rollbacks []func()
	rollbackAll := func() {
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
	}

	runStep := func(step coreStartupStep, effectiveTUNBypassPort int) error {
		switch step.Core {
		case coreHysteria:
			hyOpts := hysteria.RunOptions{
				Mode:             "bridge",
				ListenPort:       hysteriaPort,
				Inbounds:         appSettings.Inbounds,
				CoreSettings:     appSettings.Core,
				HysteriaDir:      s.cfg.HysteriaDir(),
				LogLevel:         appSettings.Core.LogLevel,
				MaterializeCerts: true,
			}
			if step.UseSOMark && appSettings.TUN.SOFMark > 0 {
				hyOpts.SOMark = appSettings.TUN.SOFMark
			}
			if err := s.hysteria.Start(ctx, *hyProf, hyOpts); err != nil {
				return err
			}
			rollbacks = append(rollbacks, func() { _ = s.hysteria.Stop() })

		case coreDNSTunnel:
			dnsOpts := dnstunnel.RunOptions{
				ListenPort: dnsTunnelPort,
				LogLevel:   appSettings.Core.LogLevel,
			}
			if step.UseSOMark && appSettings.TUN.SOFMark > 0 {
				dnsOpts.SOMark = appSettings.TUN.SOFMark
			}
			if err := s.dnstunnel.Start(ctx, s.resolveDNSTunnelPool(ctx, *dnsProf), dnsOpts); err != nil {
				return err
			}
			rollbacks = append(rollbacks, func() { _ = s.dnstunnel.Stop() })

		case coreAether:
			aetherOpts := aether.RunOptions{
				ListenPort:  aetherPort,
				ConfigPath:  filepath.Join(s.cfg.AetherDir(), aether.BaseConfigFile),
				LogLevel:    appSettings.Core.LogLevel,
				UpstreamURL: step.UpstreamURL,
			}
			ac := aether.NormalizeConfig(*aetherProf)
			if aether.NeedsPsiphon(ac) {
				aetherOpts.PsiphonBinPath = s.psiphon.BinPath()
				aetherOpts.PsiphonStateDir = filepath.Join(s.cfg.PsiphonDir(), "aether-state")
				if ac.PsiphonMode == "chain" {
					aetherOpts.PsiphonBindPort = aetherPort + 1
				}
			}
			if step.UseSOMark && appSettings.TUN.SOFMark > 0 {
				aetherOpts.SOMark = appSettings.TUN.SOFMark
			}
			if err := s.aether.Start(ctx, *aetherProf, aetherOpts); err != nil {
				return err
			}
			rollbacks = append(rollbacks, func() { _ = s.aether.Stop() })

		case corePsiphon:
			psiOpts := psiphon.RunOptions{
				Mode:             "bridge",
				ListenPort:       psiphonPort,
				UpstreamURL:      step.UpstreamURL,
				Inbounds:         appSettings.Inbounds,
				PsiphonDir:       s.cfg.PsiphonDir(),
				MaterializeFiles: true,
			}
			if err := s.psiphon.Start(ctx, *psiProf, psiOpts); err != nil {
				return err
			}
			rollbacks = append(rollbacks, func() { _ = s.psiphon.Stop() })

		case coreFirefoxVPN:
			upstreamURL := step.UpstreamURL
			if step.UseTUNBypassProxy && effectiveTUNBypassPort > 0 {
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", effectiveTUNBypassPort)
			}
			ffOpts := firefoxvpn.RunOptions{
				ListenPort:  ffPort,
				APIPort:     ffPort + firefoxvpn.DefaultAPIPortOffset,
				UpstreamURL: upstreamURL,
				VerboseLog:  strings.EqualFold(appSettings.Core.LogLevel, "debug") || strings.EqualFold(appSettings.Core.LogLevel, "info"),
			}
			if err := s.firefoxvpn.Start(ctx, *ffProf, ffOpts); err != nil {
				return err
			}
			rollbacks = append(rollbacks, func() { _ = s.firefoxvpn.Stop() })
		}

		if step.WaitListenPort > 0 {
			waitLoopbackListening(ctx, fmt.Sprintf("127.0.0.1:%d", step.WaitListenPort), step.WaitListenTimeout)
		}
		return nil
	}

	for _, step := range plan.PreXray {
		if err := runStep(step, 0); err != nil {
			rollbackAll()
			return err
		}
	}

	if err := s.proc.Start(ctx, cfgBytes, activeID, activeRemark); err != nil {
		rollbackAll()
		return err
	}
	rollbacks = append(rollbacks, func() { _ = s.proc.Stop() })

	for _, port := range plan.XrayWaitPorts {
		waitLoopbackListening(ctx, fmt.Sprintf("127.0.0.1:%d", port), 2500*time.Millisecond)
	}

	effectiveTUNBypassPort := tunBypassPort
	if plan.NeedTUNBypassProxy && tunBypassPort > 0 {
		s.tunMgr.SetBypassPort(tunBypassPort)
		bp, _ := s.tunMgr.StartBypassProxy(appSettings.DNS.DirectServers)
		if bp > 0 {
			effectiveTUNBypassPort = bp
		}
		rollbacks = append(rollbacks, func() { s.tunMgr.StopBypassProxy() })
	}

	for _, step := range plan.PostXray {
		if err := runStep(step, effectiveTUNBypassPort); err != nil {
			rollbackAll()
			return err
		}
	}

	if !tunEnabled {
		_ = s.tunMgr.Cleanup()
		s.firefoxvpn.SyncDaemonBypass(ctx, "")
		return nil
	}
	if err := s.applyTUNForSettings(ctx, appSettings.TUN, tunBypassIPs); err != nil {
		return err
	}
	s.tunMgr.SetBypassPort(tunBypassPort)
	_, _ = s.tunMgr.StartBypassProxy(appSettings.DNS.DirectServers)
	if ffProf == nil {
		s.firefoxvpn.SyncDaemonBypass(ctx, s.tunBypassSOCKSURL())
	}
	return nil
}

func hasEnabledExtraInbounds(inbounds []model.ExtraInbound) bool {
	for _, ex := range inbounds {
		if ex.Enabled && ex.Port >= 1 && ex.Port <= 65535 {
			return true
		}
	}
	return false
}

func selectTUNBypassPort(appSettings model.AppSettings, apiPort int, extraInbounds []model.ExtraInbound) int {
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
	used := map[int]bool{
		appSettings.Inbounds.SocksPort: true,
		appSettings.Inbounds.HTTPPort:  true,
		aetherPort:                     true,
		aetherPort + 1:                 true,
		aetherPort + 3:                 true,
		psiphonPort:                    true,
		psiphonPort + 3:                true,
		hysteriaPort:                   true,
		dnsTunnelPort:                  true,
		ffPort:                         true,
		ffPort + 1:                     true,
		ffPort + 3:                     true,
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

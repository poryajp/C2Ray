package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"

	"c2ray/internal/model"
	"c2ray/internal/tun"
	"c2ray/internal/xray/config"
	"c2ray/internal/xray/updater"
)

func (s *Server) handleTUNStatus(w http.ResponseWriter, r *http.Request) {
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"capabilities": s.tunMgr.Capabilities(),
		"active":       s.tunMgr.Active(),
		"settings":     appSettings.TUN,
	})
}

type tunToggleRequest struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) handleTUNToggle(w http.ResponseWriter, r *http.Request) {
	var body tunToggleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if body.Enabled {
		caps := s.tunMgr.Capabilities()
		if !caps.Supported {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "TUN unavailable: " + caps.Reason})
			return
		}
		wasRunning := s.proc.Status().Running
		appSettings.TUN.Enabled = true
		raw, _ := json.Marshal(appSettings.TUN)
		if err := s.settings.SetRaw(r.Context(), "tun", raw); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		if s.proc.Status().Installed {
			if err := s.startActiveConfiguration(r.Context()); err != nil {
				s.rollbackTUN(r.Context(), appSettings.TUN)
				if wasRunning {
					_ = s.startActiveConfiguration(r.Context())
				}
				code := http.StatusBadRequest
				var tunErr *tunSetupError
				if errors.As(err, &tunErr) {
					code = http.StatusInternalServerError
				}
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
		}
	} else {
		_ = s.tunMgr.Cleanup()
		s.firefoxvpn.SyncDaemonBypass(r.Context(), "")
		appSettings.TUN.Enabled = false
		raw, _ := json.Marshal(appSettings.TUN)
		if err := s.settings.SetRaw(r.Context(), "tun", raw); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if s.proc.Status().Running {
			_ = s.startActiveConfiguration(r.Context())
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"capabilities": s.tunMgr.Capabilities(),
		"active":       s.tunMgr.Active(),
		"settings":     appSettings.TUN,
	})
}

type installWintunRequest struct {
	UseProxy  bool   `json:"use_proxy"`
	MirrorURL string `json:"mirror_url"`
}

func (s *Server) handleTUNInstallWintun(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "windows" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "wintun.dll is only required on Windows"})
		return
	}
	var body installWintunRequest
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	}
	mirror := strings.TrimSpace(body.MirrorURL)
	if mirror == "" {
		mirror = s.cfg.MirrorURL
	}

	client := updater.HTTPClient(body.UseProxy && s.proc.Status().Running, s.currentSocksPort(r.Context()), 2*time.Minute)
	s.proc.AppendLog("c2ray", "info", "installing wintun.dll...")

	destPath, err := s.tunMgr.InstallWintun(r.Context(), tun.WintunInstallOptions{
		BinDir:    s.cfg.BinDir(),
		TmpDir:    s.cfg.TmpDir(),
		MirrorURL: mirror,
		Client:    client,
		OnProgress: func(stage string, dl, total int64) {
			var pct float64
			switch stage {
			case "downloading":
				pct = 20
			case "verifying":
				pct = 75
			case "extracting":
				pct = 90
			case "done":
				pct = 100
			}
			s.hub.Broadcast("download_progress", updater.DownloadProgress{
				Task:            "wintun",
				Stage:           stage,
				Filename:        "wintun.dll",
				FileIndex:       1,
				FileCount:       1,
				DownloadedBytes: dl,
				TotalBytes:      total,
				Percent:         pct,
				FilePercent:     pct,
				Message:         "Installing wintun.dll (" + stage + ")",
			})
		},
	})
	if err != nil {
		s.proc.AppendLog("c2ray", "error", "wintun install failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", "installed wintun.dll at "+destPath)
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"capabilities": s.tunMgr.Capabilities(),
		"active":       s.tunMgr.Active(),
		"settings":     appSettings.TUN,
		"path":         destPath,
	})
}

func (s *Server) handleTUNElevate(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "windows" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Administrator elevation is only supported on Windows"})
		return
	}

	clientIP := strings.TrimSpace(s.clientIP(r))
	ip := net.ParseIP(clientIP)
	if ip == nil || !ip.IsLoopback() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator elevation can only be triggered from localhost (127.0.0.1)"})
		return
	}

	if s.tunMgr.Capabilities().AdminPrivileges {
		writeJSON(w, http.StatusOK, map[string]any{
			"already_elevated": true,
			"restarting":       false,
		})
		return
	}

	if err := tun.ElevateSelf(s.cfg.DataDir); err != nil {
		s.log.Warn("windows UAC self-elevation failed", "err", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.log.Info("launching elevated c2ray instance; shutting down current instance")
	s.proc.AppendLog("c2ray", "info", "restarting as Windows Administrator...")
	writeJSON(w, http.StatusOK, map[string]any{
		"restarting": true,
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	go func() {
		time.Sleep(150 * time.Millisecond)
		s.triggerShutdown()
	}()
}

func (s *Server) rollbackTUN(ctx context.Context, _ interface{}) {
	_ = s.tunMgr.Cleanup()
	s.firefoxvpn.SyncDaemonBypass(ctx, "")
	appSettings, err := s.settings.GetAll(ctx)
	if err == nil {
		appSettings.TUN.Enabled = false
		if raw, mErr := json.Marshal(appSettings.TUN); mErr == nil {
			_ = s.settings.SetRaw(ctx, "tun", raw)
		}
	}
}

func (s *Server) applyTUNForSettings(ctx context.Context, tunCfg model.TUNSettings, bypassIPs []string) error {
	if err := s.tunMgr.Setup(ctx, tunCfg, bypassIPs); err != nil {
		s.log.Error("TUN setup failed", "err", err)
		s.proc.AppendLog("c2ray", "error", "TUN setup failed: "+err.Error())
		_ = s.tunMgr.Cleanup()
		return &tunSetupError{err: err}
	}
	iface := tun.NormalizeInterfaceName(runtime.GOOS, tunCfg.InterfaceName)
	addr := tunCfg.Address
	if addr == "" {
		addr = "172.19.0.1/30"
	}
	if runtime.GOOS == "linux" {
		table := tunCfg.RouteTable
		if table <= 0 {
			table = 100
		}
		s.proc.AppendLog("c2ray", "info", fmt.Sprintf("Container TUN active on %s (%s, table %d)", iface, addr, table))
	} else {
		s.proc.AppendLog("c2ray", "info", fmt.Sprintf("Native TUN active on %s (%s, os=%s)", iface, addr, runtime.GOOS))
	}
	return nil
}

func (s *Server) reapplyTUNAfterAutoRestart() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	appSettings, err := s.settings.GetAll(ctx)
	if err != nil || !appSettings.TUN.Enabled {
		return
	}
	if !s.tunMgr.Capabilities().Supported {
		return
	}

	allProfiles := s.loadProfileMap(ctx)
	extraInbounds := s.loadExtraInbounds(ctx)
	opts := config.GenerateOptions{
		AllProfiles:   allProfiles,
		ExtraInbounds: extraInbounds,
	}

	s.mu.Lock()
	balID := s.activeBalancerID
	s.mu.Unlock()

	var target model.Profile
	if balID > 0 {
		if bg, bErr := s.balancers.Get(ctx, balID); bErr == nil {
			if members := s.loadBalancerMembers(ctx, bg.MemberIDs); len(members) > 0 {
				opts.Balancer = &bg
				opts.BalancerMembers = members
			}
		}
	}
	if opts.Balancer == nil {
		active, pErr := s.profiles.GetActive(ctx)
		if pErr != nil || active == nil {
			return
		}
		target = *active
	}

	_, _ = s.tunMgr.Prepare(ctx, appSettings.TUN)
	aetherProf, upstreamProf := config.FindActiveAetherProfile(target, opts)
	bypassIPs := s.resolveTUNBypassIPs(ctx, target, opts, aetherProf)
	if runtime.GOOS != "linux" && aetherProf != nil && upstreamProf == nil {
		bypassIPs = append(bypassIPs, tun.AetherBypassCIDRs()...)
	}
	if err := s.applyTUNForSettings(ctx, appSettings.TUN, bypassIPs); err == nil {
		s.tunMgr.SetBypassPort(selectTUNBypassPort(appSettings, s.proc.APIPort(), extraInbounds))
		_, _ = s.tunMgr.StartBypassProxy(appSettings.DNS.DirectServers)
		s.firefoxvpn.SyncDaemonBypass(ctx, s.tunBypassSOCKSURL())
	}
}

func (s *Server) resolveTUNBypassIPs(ctx context.Context, target model.Profile, opts config.GenerateOptions, aetherProf *model.Profile) []string {
	var roots []model.Profile
	if opts.Balancer != nil {
		roots = append(roots, opts.BalancerMembers...)
		if opts.Balancer.FallbackProfileID != nil && *opts.Balancer.FallbackProfileID > 0 {
			if fb, ok := opts.AllProfiles[*opts.Balancer.FallbackProfileID]; ok {
				roots = append(roots, fb)
			}
		}
	} else if target.ID > 0 || target.Address != "" {
		roots = append(roots, target)
	}
	for _, ex := range opts.ExtraInbounds {
		if !ex.Enabled || ex.TargetProfileID == nil || *ex.TargetProfileID <= 0 {
			continue
		}
		if pinned, ok := opts.AllProfiles[*ex.TargetProfileID]; ok {
			roots = append(roots, pinned)
		}
	}

	candidates := make([]string, 0, 8)
	seenHosts := map[string]bool{}
	addHost := func(raw string) {
		h := strings.TrimSpace(raw)
		if h == "" {
			return
		}
		if hostOnly, _, err := net.SplitHostPort(h); err == nil && hostOnly != "" {
			h = hostOnly
		}
		h = strings.Trim(h, "[]")
		if h == "" || seenHosts[h] {
			return
		}
		seenHosts[h] = true
		candidates = append(candidates, h)
	}

	visitedProfiles := map[int64]bool{}
	collectChain := func(root model.Profile) {
		cur := root
		for depth := 0; depth < 6; depth++ {
			if cur.ID > 0 {
				if visitedProfiles[cur.ID] {
					break
				}
				visitedProfiles[cur.ID] = true
			}
			addHost(cur.Address)
			if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
				break
			}
			next, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]
			if !ok {
				break
			}
			cur = next
		}
	}

	for _, r := range roots {
		collectChain(r)
	}
	if aetherProf != nil && aetherProf.Settings.Aether != nil {
		addHost(aetherProf.Settings.Aether.OuterEndpoint)
		addHost(aetherProf.Settings.Aether.InnerEndpoint)
	}

	var ips []string
	seenIPs := map[string]bool{}
	addIP := func(ipStr string) {
		if !seenIPs[ipStr] {
			seenIPs[ipStr] = true
			ips = append(ips, ipStr)
		}
	}

	for _, host := range candidates {
		if ip := net.ParseIP(host); ip != nil {
			addIP(ip.String())
			continue
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		resolved, err := net.DefaultResolver.LookupHost(lookupCtx, host)
		cancel()
		if err == nil {
			for _, rIP := range resolved {
				if ip := net.ParseIP(rIP); ip != nil {
					addIP(ip.String())
				}
			}
		}
	}
	return ips
}

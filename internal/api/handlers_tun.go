package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"c2ray/internal/model"
	"c2ray/internal/xray/config"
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

func (s *Server) rollbackTUN(ctx context.Context, _ interface{}) {
	_ = s.tunMgr.Cleanup()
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
	iface := tunCfg.InterfaceName
	if iface == "" {
		iface = "c2ray0"
	}
	addr := tunCfg.Address
	if addr == "" {
		addr = "172.19.0.1/30"
	}
	table := tunCfg.RouteTable
	if table <= 0 {
		table = 100
	}
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("Container TUN active on %s (%s, table %d)", iface, addr, table))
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
	opts := config.GenerateOptions{AllProfiles: allProfiles}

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

	aetherProf, _ := config.FindActiveAetherProfile(target, opts)
	bypassIPs := s.resolveTUNBypassIPs(ctx, target, opts, aetherProf)
	_ = s.applyTUNForSettings(ctx, appSettings.TUN, bypassIPs)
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

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"c2ray/internal/aether"
	"c2ray/internal/auth"
	"c2ray/internal/config"
	"c2ray/internal/dnstunnel"
	"c2ray/internal/firefoxvpn"
	"c2ray/internal/hysteria"
	"c2ray/internal/model"
	"c2ray/internal/psiphon"
	"c2ray/internal/snispoof"
	sniproxyctrl "c2ray/internal/snispoofproxy/controller"
	"c2ray/internal/store"
	"c2ray/internal/subscription"
	"c2ray/internal/tester"
	"c2ray/internal/tun"
	"c2ray/internal/version"
	"c2ray/internal/xray/process"
	"c2ray/internal/xray/updater"
)

// Server wires HTTP routes, auth middleware, WebSocket hub, and embedded SPA static serving.
type Server struct {
	store       *store.Store
	settings    *store.SettingsRepo
	subs        *store.SubscriptionRepo
	profiles    *store.ProfileRepo
	testRepo    *store.TestResultRepo
	routing     *store.RoutingRepo
	routingSets *store.RoutingSetRepo
	inbounds     *store.InboundRepo
	balancers    *store.BalancerRepo
	dnsResolvers *store.DNSResolverRepo
	traffic      *store.TrafficRepo
	tokens      *store.TokenRepo
	tester        *tester.Runner
	tunMgr        *tun.Manager
	auth          *auth.Service
	proc          *process.Manager
	aether        *aether.Manager
	aetherScanner *aether.Scanner
	psiphon       *psiphon.Manager
	hysteria      *hysteria.Manager
	dnstunnel     *dnstunnel.Manager
	dnsScanner    *dnstunnel.Scanner
	sniScanner    *snispoof.Scanner
	sniSpoofProxy *sniproxyctrl.Controller
	firefoxvpn    *firefoxvpn.Manager
	hub           *WSHub
	cfg            config.Config
	trustedProxies []netip.Prefix
	log            *slog.Logger
	startedAt      time.Time
	staticFS       fs.FS

	mu               sync.Mutex
	activeBalancerID int64
	ffPingCancel     context.CancelFunc
	onShutdown       func()
}

// NewServer creates a configured HTTP API and UI Server.
func NewServer(
	st *store.Store,
	authSvc *auth.Service,
	procMgr *process.Manager,
	hub *WSHub,
	cfg config.Config,
	log *slog.Logger,
	staticFS fs.FS,
) *Server {
	aetherMgr := aether.NewManager(cfg.BinDir(), cfg.AetherDir(), cfg.TmpDir(), log)
	aetherMgr.SetCallbacks(
		func(source, level, message string) {
			procMgr.AppendLog(source, level, message)
		},
		func(st aether.StatusSnapshot) {
			hub.Broadcast("aether_status", st)
		},
	)
	aetherScanner := aether.NewScanner(aetherMgr.BinPath, cfg.AetherDir(), func(ev aether.ScanEvent) {
		hub.Broadcast("aether_scan", ev)
	})

	psiphonMgr := psiphon.NewManager(cfg.BinDir(), cfg.PsiphonDir(), cfg.TmpDir(), log)
	psiphonMgr.SetCallbacks(
		func(source, level, message string) {
			procMgr.AppendLog(source, level, message)
		},
		func(st psiphon.StatusSnapshot) {
			hub.Broadcast("psiphon_status", st)
		},
	)

	hysteriaMgr := hysteria.NewManager(cfg.BinDir(), cfg.HysteriaDir(), cfg.TmpDir(), log)
	hysteriaMgr.SetCallbacks(
		func(source, level, message string) {
			procMgr.AppendLog(source, level, message)
		},
		func(st hysteria.StatusSnapshot) {
			hub.Broadcast("hysteria_status", st)
		},
	)

	dnsTunnelMgr := dnstunnel.NewManager(cfg.BinDir(), cfg.DNSTunnelDir(), cfg.TmpDir(), log)
	dnsTunnelMgr.SetCallbacks(
		func(source, level, message string) {
			procMgr.AppendLog(source, level, message)
		},
		func(st dnstunnel.StatusSnapshot) {
			hub.Broadcast("dnstunnel_status", st)
		},
	)
	dnsScanner := dnstunnel.NewScanner(dnsTunnelMgr.BinPath, cfg.DNSTunnelDir(), cfg.TmpDir(), func(ev dnstunnel.ScanEvent) {
		hub.Broadcast("dnstunnel_scan", ev)
	})
	sniScanner := snispoof.NewScanner(func(ev snispoof.ScanEvent) {
		hub.Broadcast("snispoof_scan", ev)
	})

	ffvpnMgr := firefoxvpn.NewManager(cfg.BinDir(), cfg.FirefoxVPNDir(), cfg.TmpDir(), log)
	ffvpnMgr.SetCallbacks(
		func(source, level, message string) {
			procMgr.AppendLog(source, level, message)
		},
		func(st firefoxvpn.StatusSnapshot) {
			hub.Broadcast("firefoxvpn_status", st)
		},
	)

	hub.SetDevMode(cfg.DevMode)
	trustedProxies := parseTrustedProxies(cfg.TrustedProxies, log)

	testRepo := store.NewTestResultRepo(st)
	runner := tester.NewRunner(
		testRepo,
		procMgr.BinPath,
		cfg.AssetsDir(),
		cfg.TmpDir(),
		func(ev tester.ProgressEvent) {
			hub.Broadcast("test_progress", ev)
		},
	)
	runner.ConfigureAether(aetherMgr.BinPath, cfg.AetherDir(), aetherMgr.ActiveSession)
	runner.ConfigurePsiphon(psiphonMgr.BinPath, cfg.PsiphonDir(), psiphonMgr.ActiveSession)
	runner.ConfigureHysteria(hysteriaMgr.BinPath, cfg.HysteriaDir(), hysteriaMgr.ActiveSession)
	runner.ConfigureDNSTunnel(dnsTunnelMgr.BinPath, cfg.DNSTunnelDir(), dnsTunnelMgr.ActiveSession)
	runner.ConfigureFirefoxVPN(ffvpnMgr.BinPath, cfg.FirefoxVPNDir(), ffvpnMgr.ActiveSession)
	tunMgr := tun.NewManager()
	tunMgr.Configure(cfg.BinDir(), cfg.TmpDir(), func() string { return procMgr.Status().Version })
	runner.ConfigureTUNBypass(tunMgr.BypassInfo)

	sniLogLevel := slog.LevelInfo
	if log.Enabled(context.Background(), slog.LevelDebug) {
		sniLogLevel = slog.LevelDebug
	}
	sniProxyHub := sniproxyctrl.NewEventHub(500, sniLogLevel, nil)
	settingsRepo := store.NewSettingsRepo(st)
	sniSpoofProxyCtrl, sniCtrlErr := sniproxyctrl.NewWithOptions(sniproxyctrl.ControllerOptions{
		ConfigPath: filepath.Join(cfg.SNISpoofDir(), "config.json"),
		BinDir:     cfg.BinDir(),
		TmpDir:     cfg.TmpDir(),
		MirrorURL:  cfg.MirrorURL,
		DefaultSocks5Fn: func() string {
			port := 1088
			if appSet, err := settingsRepo.GetAll(context.Background()); err == nil && appSet.Inbounds.SocksPort > 0 {
				port = appSet.Inbounds.SocksPort
			}
			return "127.0.0.1:" + strconv.Itoa(port)
		},
		BypassInfoFn: tunMgr.BypassInfo,
		DownloadClientFn: func() *http.Client {
			socksPort := 1088
			if appSet, err := settingsRepo.GetAll(context.Background()); err == nil && appSet.Inbounds.SocksPort > 0 {
				socksPort = appSet.Inbounds.SocksPort
			}
			return updater.HTTPClient(procMgr.Status().Running, socksPort, 2*time.Minute)
		},
		OnDownloadProgress: func(stage string, downloaded, total int64) {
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
			hub.Broadcast("download_progress", updater.DownloadProgress{
				Task:            "windivert",
				Stage:           stage,
				Filename:        "WinDivert-2.2.2-A.zip",
				FileIndex:       1,
				FileCount:       1,
				DownloadedBytes: downloaded,
				TotalBytes:      total,
				Percent:         pct,
				FilePercent:     pct,
				Message:         "Installing WinDivert (" + stage + ")",
			})
		},
		OnCoreLog: func(level, msg string) {
			procMgr.AppendLog("snispoof", level, msg)
		},
	}, sniProxyHub)
	if sniCtrlErr != nil {
		log.Warn("failed to initialize sni-spoof proxy controller", "err", sniCtrlErr)
	} else {
		evCh := sniProxyHub.Subscribe()
		go func() {
			for ev := range evCh {
				switch ev.Type {
				case "status":
					hub.Broadcast("snispoof_proxy_status", ev.Data)
				case "log":
					hub.Broadcast("snispoof_proxy_log", ev.Data)
				case "probe_done":
					hub.Broadcast("snispoof_proxy_probe_done", ev.Data)
				case "scan_row":
					hub.Broadcast("snispoof_proxy_scan_row", ev.Data)
				case "scan_done":
					hub.Broadcast("snispoof_proxy_scan_done", ev.Data)
				}
			}
		}()
	}

	srv := &Server{
		store:          st,
		settings:       settingsRepo,
		subs:           store.NewSubscriptionRepo(st),
		profiles:       store.NewProfileRepo(st),
		testRepo:       testRepo,
		routing:        store.NewRoutingRepo(st),
		routingSets:    store.NewRoutingSetRepo(st),
		inbounds:       store.NewInboundRepo(st),
		balancers:      store.NewBalancerRepo(st),
		dnsResolvers:   store.NewDNSResolverRepo(st),
		traffic:        store.NewTrafficRepo(st),
		tokens:         store.NewTokenRepo(st),
		tester:         runner,
		tunMgr:         tunMgr,
		auth:           authSvc,
		proc:           procMgr,
		aether:         aetherMgr,
		aetherScanner:  aetherScanner,
		psiphon:        psiphonMgr,
		hysteria:       hysteriaMgr,
		dnstunnel:      dnsTunnelMgr,
		dnsScanner:     dnsScanner,
		sniScanner:     sniScanner,
		sniSpoofProxy:  sniSpoofProxyCtrl,
		firefoxvpn:     ffvpnMgr,
		hub:            hub,
		cfg:            cfg,
		trustedProxies: trustedProxies,
		log:            log,
		startedAt:      time.Now().UTC(),
		staticFS:       staticFS,
	}
	procMgr.SetAutoRestartCallback(srv.reapplyTUNAfterAutoRestart)
	return srv
}

func parseTrustedProxies(raw string, log *slog.Logger) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if p, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		if log != nil {
			log.Warn("ignoring invalid trusted proxy entry", "entry", entry)
		}
	}
	return prefixes
}

// AetherManager exposes the companion Aether subprocess manager for graceful shutdown.
func (s *Server) AetherManager() *aether.Manager {
	return s.aether
}

// PsiphonManager exposes the companion Psiphon subprocess manager for graceful shutdown.
func (s *Server) PsiphonManager() *psiphon.Manager {
	return s.psiphon
}

// HysteriaManager exposes the Hysteria 2 subprocess manager for graceful shutdown.
func (s *Server) HysteriaManager() *hysteria.Manager {
	return s.hysteria
}

// DNSTunnelManager exposes the DNS tunnel manager for graceful shutdown.
func (s *Server) DNSTunnelManager() *dnstunnel.Manager {
	return s.dnstunnel
}

// FirefoxVPNManager exposes the companion Firefox VPN manager for graceful shutdown.
func (s *Server) FirefoxVPNManager() *firefoxvpn.Manager {
	return s.firefoxvpn
}

func (s *Server) isProxyRunning() bool {
	return s.proc.Status().Running || s.hysteria.Status().Running || s.psiphon.Status().Running
}

// TUNManager exposes the TUN lifecycle manager for startup/shutdown cleanup.
func (s *Server) TUNManager() *tun.Manager {
	return s.tunMgr
}

// SNISpoofProxy exposes the integrated SNI-spoof proxy controller for lifecycle management.
func (s *Server) SNISpoofProxy() *sniproxyctrl.Controller {
	return s.sniSpoofProxy
}

// SetShutdownFunc registers a callback to gracefully terminate the process (used for Windows UAC elevation).
func (s *Server) SetShutdownFunc(fn func()) {
	s.mu.Lock()
	s.onShutdown = fn
	s.mu.Unlock()
}

func (s *Server) triggerShutdown() {
	s.mu.Lock()
	fn := s.onShutdown
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// StartActiveIfReady auto-starts Xray or Standalone Hysteria on boot if an active profile exists and the required binary is installed.
func (s *Server) StartActiveIfReady(ctx context.Context) error {
	active, err := s.profiles.GetActive(ctx)
	if err != nil || active == nil {
		return err
	}
	xrayOK := s.proc.Status().Installed
	if !xrayOK && !(model.IsNativeHysteriaProfile(*active) && s.hysteria.Status().Installed) && !(model.IsPsiphonProtocol(active.Protocol) && s.psiphon.Status().Installed) {
		return nil
	}
	return s.startActiveConfiguration(ctx)
}

// ActivateProfileByID switches the active profile and restarts Xray (used by Auto-Failover).
func (s *Server) ActivateProfileByID(ctx context.Context, id int64) error {
	if _, err := s.profiles.SetActive(ctx, id); err != nil {
		return err
	}
	s.mu.Lock()
	s.activeBalancerID = 0
	s.mu.Unlock()
	return s.startActiveConfiguration(ctx)
}

// RefreshSubscriptionByID fetches and syncs a subscription by ID (used by Scheduler).
func (s *Server) RefreshSubscriptionByID(ctx context.Context, id int64) error {
	sub, err := s.subs.Get(ctx, id)
	if err != nil {
		return err
	}
	socksPort := s.currentSocksPort(ctx)
	client := updater.HTTPClient(sub.UseProxy && s.isProxyRunning(), socksPort, 45*time.Second)
	res, err := subscription.Fetch(ctx, sub, client)
	if err != nil {
		return err
	}
	if appSettings, err := s.settings.GetAll(ctx); err == nil {
		applyDefaultHysteriaCore(res.Profiles, "", appSettings.Core.HysteriaDefaultCore)
	}
	if _, _, _, err := s.profiles.SyncSubscriptionProfiles(ctx, sub.ID, res.Profiles); err != nil {
		return err
	}
	return s.subs.UpdateSyncMeta(ctx, sub.ID, res.UploadUsed, res.DownloadUsed, res.TotalBytes, res.ExpireAt)
}

// Handler returns the root http.Handler with all routes and middlewares applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public endpoints
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)

	// Protected endpoints
	mux.Handle("POST /api/v1/auth/logout", s.requireAuth(http.HandlerFunc(s.handleAuthLogout)))
	mux.Handle("POST /api/v1/auth/password", s.requireAuth(http.HandlerFunc(s.handleAuthChangePassword)))

	mux.Handle("GET /api/v1/bootstrap", s.requireAuth(http.HandlerFunc(s.handleBootstrap)))

	mux.Handle("GET /api/v1/core/status", s.requireAuth(http.HandlerFunc(s.handleCoreStatus)))
	mux.Handle("GET /api/v1/core/releases", s.requireAuth(http.HandlerFunc(s.handleCoreReleases)))
	mux.Handle("POST /api/v1/core/install", s.requireAuth(http.HandlerFunc(s.handleCoreInstall)))
	mux.Handle("POST /api/v1/core/upload", s.requireAuth(http.HandlerFunc(s.handleCoreUpload)))
	mux.Handle("POST /api/v1/core/start", s.requireAuth(http.HandlerFunc(s.handleCoreStart)))
	mux.Handle("POST /api/v1/core/stop", s.requireAuth(http.HandlerFunc(s.handleCoreStop)))
	mux.Handle("POST /api/v1/core/restart", s.requireAuth(http.HandlerFunc(s.handleCoreRestart)))
	mux.Handle("POST /api/v1/core/geo/update", s.requireAuth(http.HandlerFunc(s.handleGeoUpdate)))
	mux.Handle("GET /api/v1/aether/status", s.requireAuth(http.HandlerFunc(s.handleAetherStatus)))
	mux.Handle("GET /api/v1/aether/releases", s.requireAuth(http.HandlerFunc(s.handleAetherReleases)))
	mux.Handle("POST /api/v1/aether/install", s.requireAuth(http.HandlerFunc(s.handleAetherInstall)))
	mux.Handle("POST /api/v1/aether/upload", s.requireAuth(http.HandlerFunc(s.handleAetherUpload)))
	mux.Handle("POST /api/v1/aether/stop", s.requireAuth(http.HandlerFunc(s.handleAetherStop)))
	mux.Handle("GET /api/v1/aether/keys", s.requireAuth(http.HandlerFunc(s.handleAetherKeysList)))
	mux.Handle("POST /api/v1/aether/keys/register", s.requireAuth(http.HandlerFunc(s.handleAetherKeysRegister)))
	mux.Handle("DELETE /api/v1/aether/keys/{file}", s.requireAuth(http.HandlerFunc(s.handleAetherKeyDelete)))
	mux.Handle("POST /api/v1/aether/scan", s.requireAuth(http.HandlerFunc(s.handleAetherScan)))
	mux.Handle("POST /api/v1/aether/scan/cancel", s.requireAuth(http.HandlerFunc(s.handleAetherScanCancel)))
	mux.Handle("POST /api/v1/snispoof/scan", s.requireAuth(http.HandlerFunc(s.handleSNISpoofScan)))
	mux.Handle("POST /api/v1/snispoof/scan/cancel", s.requireAuth(http.HandlerFunc(s.handleSNISpoofScanCancel)))
	mux.Handle("GET /api/v1/snispoof-proxy/status", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyStatus)))
	mux.Handle("GET /api/v1/snispoof-proxy/meta", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyMeta)))
	mux.Handle("POST /api/v1/snispoof-proxy/driver/install", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyDriverInstall)))
	mux.Handle("POST /api/v1/snispoof-proxy/service/start", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyStart)))
	mux.Handle("POST /api/v1/snispoof-proxy/service/stop", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyStop)))
	mux.Handle("POST /api/v1/snispoof-proxy/service/restart", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyRestart)))
	mux.Handle("POST /api/v1/snispoof-proxy/rotator/reset", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyRotatorReset)))
	mux.Handle("GET /api/v1/snispoof-proxy/config", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyConfigGet)))
	mux.Handle("PUT /api/v1/snispoof-proxy/config", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyConfigUpdate)))
	mux.Handle("GET /api/v1/snispoof-proxy/logs", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyLogsGet)))
	mux.Handle("DELETE /api/v1/snispoof-proxy/logs", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyLogsClear)))
	mux.Handle("GET /api/v1/snispoof-proxy/profiles", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyProfilesList)))
	mux.Handle("POST /api/v1/snispoof-proxy/profiles/save", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyProfileSave)))
	mux.Handle("POST /api/v1/snispoof-proxy/profiles/load", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyProfileLoad)))
	mux.Handle("POST /api/v1/snispoof-proxy/profiles/delete", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyProfileDelete)))
	mux.Handle("POST /api/v1/snispoof-proxy/probe/run", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyProbeRun)))
	mux.Handle("POST /api/v1/snispoof-proxy/probe/cancel", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyProbeCancel)))
	mux.Handle("POST /api/v1/snispoof-proxy/scan-sni/run", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyScanRun)))
	mux.Handle("POST /api/v1/snispoof-proxy/scan-sni/cancel", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyScanCancel)))
	mux.Handle("POST /api/v1/snispoof-proxy/apply-profile", s.requireAuth(http.HandlerFunc(s.handleSNISpoofProxyApplyProfile)))
	mux.Handle("POST /api/v1/aether/preview-command", s.requireAuth(http.HandlerFunc(s.handleAetherPreviewCommand)))
	mux.Handle("GET /api/v1/psiphon/status", s.requireAuth(http.HandlerFunc(s.handlePsiphonStatus)))
	mux.Handle("GET /api/v1/psiphon/releases", s.requireAuth(http.HandlerFunc(s.handlePsiphonReleases)))
	mux.Handle("POST /api/v1/psiphon/install", s.requireAuth(http.HandlerFunc(s.handlePsiphonInstall)))
	mux.Handle("POST /api/v1/psiphon/upload", s.requireAuth(http.HandlerFunc(s.handlePsiphonUpload)))
	mux.Handle("POST /api/v1/psiphon/stop", s.requireAuth(http.HandlerFunc(s.handlePsiphonStop)))
	mux.Handle("POST /api/v1/psiphon/preview-config", s.requireAuth(http.HandlerFunc(s.handlePsiphonPreviewConfig)))
	mux.Handle("GET /api/v1/hysteria/status", s.requireAuth(http.HandlerFunc(s.handleHysteriaStatus)))
	mux.Handle("GET /api/v1/hysteria/releases", s.requireAuth(http.HandlerFunc(s.handleHysteriaReleases)))
	mux.Handle("POST /api/v1/hysteria/install", s.requireAuth(http.HandlerFunc(s.handleHysteriaInstall)))
	mux.Handle("POST /api/v1/hysteria/upload", s.requireAuth(http.HandlerFunc(s.handleHysteriaUpload)))
	mux.Handle("POST /api/v1/hysteria/stop", s.requireAuth(http.HandlerFunc(s.handleHysteriaStop)))
	mux.Handle("POST /api/v1/hysteria/preview-config", s.requireAuth(http.HandlerFunc(s.handleHysteriaPreviewConfig)))
	mux.Handle("GET /api/v1/dnstunnel/status", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelStatus)))
	mux.Handle("GET /api/v1/dnstunnel/releases", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelReleases)))
	mux.Handle("POST /api/v1/dnstunnel/install", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelInstall)))
	mux.Handle("POST /api/v1/dnstunnel/upload", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelUpload)))
	mux.Handle("POST /api/v1/dnstunnel/stop", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelStop)))
	mux.Handle("POST /api/v1/dnstunnel/preview-config", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelPreviewConfig)))
	mux.Handle("GET /api/v1/dnstunnel/resolvers", s.requireAuth(http.HandlerFunc(s.handleDNSResolversList)))
	mux.Handle("POST /api/v1/dnstunnel/resolvers", s.requireAuth(http.HandlerFunc(s.handleDNSResolverCreate)))
	mux.Handle("PUT /api/v1/dnstunnel/resolvers/{id}", s.requireAuth(http.HandlerFunc(s.handleDNSResolverUpdate)))
	mux.Handle("DELETE /api/v1/dnstunnel/resolvers/{id}", s.requireAuth(http.HandlerFunc(s.handleDNSResolverDelete)))
	mux.Handle("POST /api/v1/dnstunnel/resolvers/kevinnet/update", s.requireAuth(http.HandlerFunc(s.handleKevinNetUpdate)))
	mux.Handle("POST /api/v1/dnstunnel/scan", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelScan)))
	mux.Handle("POST /api/v1/dnstunnel/scan/cancel", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelScanCancel)))
	mux.Handle("GET /api/v1/dnstunnel/scan/status", s.requireAuth(http.HandlerFunc(s.handleDNSTunnelScanStatus)))
	mux.Handle("GET /api/v1/firefoxvpn/status", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNStatus)))
	mux.Handle("GET /api/v1/firefoxvpn/releases", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNReleases)))
	mux.Handle("POST /api/v1/firefoxvpn/install", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNInstall)))
	mux.Handle("POST /api/v1/firefoxvpn/upload", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNUpload)))
	mux.Handle("POST /api/v1/firefoxvpn/stop", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNStop)))
	mux.Handle("POST /api/v1/firefoxvpn/preview-config", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNPreviewConfig)))
	mux.Handle("GET /api/v1/firefoxvpn/accounts", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNAccounts)))
	mux.Handle("PUT /api/v1/firefoxvpn/accounts/threshold", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNThreshold)))
	mux.Handle("POST /api/v1/firefoxvpn/accounts/order", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNAccountOrder)))
	mux.Handle("POST /api/v1/firefoxvpn/accounts/{id}/activate", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNAccountActivate)))
	mux.Handle("POST /api/v1/firefoxvpn/accounts/{id}/enabled", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNAccountEnabled)))
	mux.Handle("POST /api/v1/firefoxvpn/accounts/{id}/refresh", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNAccountRefresh)))
	mux.Handle("DELETE /api/v1/firefoxvpn/accounts/{id}", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNAccountDelete)))
	mux.Handle("POST /api/v1/firefoxvpn/signin", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNSignInStart)))
	mux.Handle("POST /api/v1/firefoxvpn/signin/browser", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNSignInBrowser)))
	mux.Handle("GET /api/v1/firefoxvpn/signin/{id}", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNSignInGet)))
	mux.Handle("POST /api/v1/firefoxvpn/signin/{id}", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNSignInAnswer)))
	mux.Handle("DELETE /api/v1/firefoxvpn/signin/{id}", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNSignInCancel)))
	mux.Handle("GET /api/v1/firefoxvpn/backup", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNBackupExport)))
	mux.Handle("POST /api/v1/firefoxvpn/backup/inspect", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNBackupInspect)))
	mux.Handle("POST /api/v1/firefoxvpn/backup/import", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNBackupImport)))
	mux.Handle("GET /api/v1/firefoxvpn/locations", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNLocations)))
	mux.Handle("POST /api/v1/firefoxvpn/locations/ping", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNLocationsPing)))
	mux.Handle("POST /api/v1/firefoxvpn/locations/ping/cancel", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNLocationsPingCancel)))
	mux.Handle("POST /api/v1/firefoxvpn/test", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNConnectionTest)))
	mux.Handle("POST /api/v1/firefoxvpn/relay/test", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNRelayTest)))
	mux.Handle("POST /api/v1/firefoxvpn/dns/test", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNDNSTest)))
	mux.Handle("GET /api/v1/firefoxvpn/warp", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNWarp)))
	mux.Handle("POST /api/v1/firefoxvpn/warp/test", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNWarpTest)))
	mux.Handle("POST /api/v1/firefoxvpn/warp/clear", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNWarpClear)))
	mux.Handle("GET /api/v1/firefoxvpn/edges", s.requireAuth(http.HandlerFunc(s.handleFirefoxVPNEdges)))
	mux.Handle("GET /api/v1/logs", s.requireAuth(http.HandlerFunc(s.handleLogsGet)))
	mux.Handle("DELETE /api/v1/logs", s.requireAuth(http.HandlerFunc(s.handleLogsClear)))

	mux.Handle("GET /api/v1/subscriptions", s.requireAuth(http.HandlerFunc(s.handleSubscriptionsList)))
	mux.Handle("POST /api/v1/subscriptions", s.requireAuth(http.HandlerFunc(s.handleSubscriptionCreate)))
	mux.Handle("PUT /api/v1/subscriptions/{id}", s.requireAuth(http.HandlerFunc(s.handleSubscriptionUpdate)))
	mux.Handle("DELETE /api/v1/subscriptions/{id}", s.requireAuth(http.HandlerFunc(s.handleSubscriptionDelete)))
	mux.Handle("POST /api/v1/subscriptions/{id}/refresh", s.requireAuth(http.HandlerFunc(s.handleSubscriptionRefresh)))

	mux.Handle("GET /api/v1/profiles", s.requireAuth(http.HandlerFunc(s.handleProfilesList)))
	mux.Handle("POST /api/v1/profiles/import", s.requireAuth(http.HandlerFunc(s.handleProfilesImport)))
	mux.Handle("POST /api/v1/profiles", s.requireAuth(http.HandlerFunc(s.handleProfileCreate)))
	mux.Handle("PUT /api/v1/profiles/{id}", s.requireAuth(http.HandlerFunc(s.handleProfileUpdate)))
	mux.Handle("DELETE /api/v1/profiles/{id}", s.requireAuth(http.HandlerFunc(s.handleProfileDelete)))
	mux.Handle("POST /api/v1/profiles/bulk-delete", s.requireAuth(http.HandlerFunc(s.handleProfilesBulkDelete)))
	mux.Handle("POST /api/v1/profiles/prune-timeouts", s.requireAuth(http.HandlerFunc(s.handlePruneTimeouts)))
	mux.Handle("POST /api/v1/profiles/deduplicate", s.requireAuth(http.HandlerFunc(s.handleProfilesDeduplicate)))
	mux.Handle("POST /api/v1/profiles/select-fastest", s.requireAuth(http.HandlerFunc(s.handleProfilesSelectFastest)))
	mux.Handle("POST /api/v1/profiles/reorder", s.requireAuth(http.HandlerFunc(s.handleProfilesReorder)))
	mux.Handle("POST /api/v1/profiles/move", s.requireAuth(http.HandlerFunc(s.handleProfilesMove)))
	mux.Handle("POST /api/v1/profiles/{id}/clone", s.requireAuth(http.HandlerFunc(s.handleProfileClone)))
	mux.Handle("POST /api/v1/profiles/{id}/activate", s.requireAuth(http.HandlerFunc(s.handleProfileActivate)))
	mux.Handle("GET /api/v1/profiles/{id}/share", s.requireAuth(http.HandlerFunc(s.handleProfileShare)))
	mux.Handle("POST /api/v1/profiles/preview-outbound", s.requireAuth(http.HandlerFunc(s.handleProfilePreviewOutbound)))

	mux.Handle("POST /api/v1/tests/run", s.requireAuth(http.HandlerFunc(s.handleTestsRun)))
	mux.Handle("POST /api/v1/tests/cancel", s.requireAuth(http.HandlerFunc(s.handleTestsCancel)))
	mux.Handle("GET /api/v1/tests/status", s.requireAuth(http.HandlerFunc(s.handleTestsStatus)))
	mux.Handle("POST /api/v1/tests/exit-ip", s.requireAuth(http.HandlerFunc(s.handleTestsExitIP)))

	mux.Handle("GET /api/v1/settings", s.requireAuth(http.HandlerFunc(s.handleSettingsGet)))
	mux.Handle("PUT /api/v1/settings", s.requireAuth(http.HandlerFunc(s.handleSettingsUpdate)))
	mux.Handle("GET /api/v1/config/preview", s.requireAuth(http.HandlerFunc(s.handleConfigPreview)))
	mux.Handle("GET /api/v1/traffic/daily", s.requireAuth(http.HandlerFunc(s.handleTrafficDaily)))

	mux.Handle("GET /api/v1/routing/rules", s.requireAuth(http.HandlerFunc(s.handleRoutingRulesList)))
	mux.Handle("POST /api/v1/routing/rules", s.requireAuth(http.HandlerFunc(s.handleRoutingRuleCreate)))
	mux.Handle("PUT /api/v1/routing/rules/{id}", s.requireAuth(http.HandlerFunc(s.handleRoutingRuleUpdate)))
	mux.Handle("DELETE /api/v1/routing/rules/{id}", s.requireAuth(http.HandlerFunc(s.handleRoutingRuleDelete)))
	mux.Handle("POST /api/v1/routing/rules/reorder", s.requireAuth(http.HandlerFunc(s.handleRoutingRulesReorder)))
	mux.Handle("POST /api/v1/routing/presets/{name}", s.requireAuth(http.HandlerFunc(s.handleRoutingPreset)))
	mux.Handle("POST /api/v1/routing/test", s.requireAuth(http.HandlerFunc(s.handleRoutingTest)))
	mux.Handle("GET /api/v1/routing/sets", s.requireAuth(http.HandlerFunc(s.handleRoutingSetsList)))
	mux.Handle("POST /api/v1/routing/sets", s.requireAuth(http.HandlerFunc(s.handleRoutingSetSave)))
	mux.Handle("DELETE /api/v1/routing/sets/{id}", s.requireAuth(http.HandlerFunc(s.handleRoutingSetDelete)))
	mux.Handle("POST /api/v1/routing/sets/{id}/activate", s.requireAuth(http.HandlerFunc(s.handleRoutingSetActivate)))

	mux.Handle("GET /api/v1/inbounds", s.requireAuth(http.HandlerFunc(s.handleInboundsList)))
	mux.Handle("POST /api/v1/inbounds", s.requireAuth(http.HandlerFunc(s.handleInboundCreate)))
	mux.Handle("PUT /api/v1/inbounds/{id}", s.requireAuth(http.HandlerFunc(s.handleInboundUpdate)))
	mux.Handle("DELETE /api/v1/inbounds/{id}", s.requireAuth(http.HandlerFunc(s.handleInboundDelete)))

	mux.Handle("GET /api/v1/connections", s.requireAuth(http.HandlerFunc(s.handleConnectionsList)))
	mux.Handle("DELETE /api/v1/connections", s.requireAuth(http.HandlerFunc(s.handleConnectionsClear)))
	mux.Handle("POST /api/v1/connections/toggle", s.requireAuth(http.HandlerFunc(s.handleConnectionsToggle)))

	mux.Handle("GET /api/v1/balancers", s.requireAuth(http.HandlerFunc(s.handleBalancersList)))
	mux.Handle("POST /api/v1/balancers", s.requireAuth(http.HandlerFunc(s.handleBalancerCreate)))
	mux.Handle("PUT /api/v1/balancers/{id}", s.requireAuth(http.HandlerFunc(s.handleBalancerUpdate)))
	mux.Handle("DELETE /api/v1/balancers/{id}", s.requireAuth(http.HandlerFunc(s.handleBalancerDelete)))
	mux.Handle("POST /api/v1/balancers/{id}/activate", s.requireAuth(http.HandlerFunc(s.handleBalancerActivate)))

	// Wave 3: TUN, Backup/Restore, API Tokens
	mux.Handle("GET /api/v1/tun/status", s.requireAuth(http.HandlerFunc(s.handleTUNStatus)))
	mux.Handle("POST /api/v1/tun/toggle", s.requireAuth(http.HandlerFunc(s.handleTUNToggle)))
	mux.Handle("POST /api/v1/tun/wintun/install", s.requireAuth(http.HandlerFunc(s.handleTUNInstallWintun)))
	mux.Handle("POST /api/v1/tun/elevate", s.requireAuth(http.HandlerFunc(s.handleTUNElevate)))
	mux.Handle("GET /api/v1/backup/export", s.requireAuth(http.HandlerFunc(s.handleBackupExport)))
	mux.Handle("POST /api/v1/backup/import", s.requireAuth(http.HandlerFunc(s.handleBackupImport)))
	mux.Handle("GET /api/v1/tokens", s.requireAuth(http.HandlerFunc(s.handleTokensList)))
	mux.Handle("POST /api/v1/tokens", s.requireAuth(http.HandlerFunc(s.handleTokenCreate)))
	mux.Handle("DELETE /api/v1/tokens/{id}", s.requireAuth(http.HandlerFunc(s.handleTokenDelete)))

	mux.Handle("GET /ws", s.requireAuth(http.HandlerFunc(s.handleWS)))

	mux.HandleFunc("/", s.handleStaticOrAPI404)

	var handler http.Handler = mux
	if s.cfg.DevMode {
		handler = s.withDevCORS(handler)
	}
	handler = s.withSecurityHeaders(handler)
	handler = s.withLogging(handler)
	handler = s.withRecovery(handler)
	return handler
}

func (s *Server) isRequestAuthenticated(r *http.Request) bool {
	if s.isLoopbackBypass(r) {
		return true
	}
	if authHdr := r.Header.Get("Authorization"); strings.HasPrefix(authHdr, "Bearer ") {
		rawToken := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		if rawToken != "" {
			if ok, err := s.tokens.Validate(r.Context(), rawToken); err == nil && ok {
				return true
			}
		}
	}
	_, ok := s.sessionTokenFromRequest(r)
	return ok
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow Bearer API token auth for external automation.
		if authHdr := r.Header.Get("Authorization"); strings.HasPrefix(authHdr, "Bearer ") {
			ip := s.clientIP(r)
			if err := s.auth.CheckRateLimit(ip); err != nil {
				var rlErr *auth.RateLimitError
				if errors.As(err, &rlErr) {
					writeRateLimitError(w, rlErr)
					return
				}
			}
			rawToken := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
			if rawToken != "" {
				if ok, err := s.tokens.Validate(r.Context(), rawToken); err == nil && ok {
					next.ServeHTTP(w, r)
					return
				}
			}
			rem := s.auth.RecordFailure(ip)
			s.log.Warn("auth_failed", "reason", "invalid_bearer_token", "client_ip", ip, "path", r.URL.Path)
			if rem > 0 {
				writeRateLimitError(w, &auth.RateLimitError{RetryAfter: rem})
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		if s.isLoopbackBypass(r) {
			next.ServeHTTP(w, r)
			return
		}

		configured, err := s.auth.IsConfigured(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "auth check failed"})
			return
		}
		if !configured {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "setup_required"})
			return
		}
		if _, ok := s.sessionTokenFromRequest(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	s.hub.ServeWS(w, r, func(send func(string, any)) {
		send("core_status", s.proc.Status())
		send("aether_status", s.aether.Status())
		send("psiphon_status", s.psiphon.Status())
		send("hysteria_status", s.hysteria.Status())
		send("dnstunnel_status", s.dnstunnel.Status())
		send("firefoxvpn_status", s.firefoxvpn.Status())
		if s.sniSpoofProxy != nil {
			send("snispoof_proxy_status", s.sniSpoofProxy.Status())
		}
		for _, entry := range s.proc.Logs() {
			send("log", entry)
		}
	})
}

type healthResponse struct {
	Status    string       `json:"status"`
	DB        string       `json:"db"`
	UptimeSec int64        `json:"uptime_sec"`
	StartedAt string       `json:"started_at"`
	Version   version.Info `json:"version"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	dbStatus := "ok"
	status := "ok"
	code := http.StatusOK

	if err := s.store.Ping(r.Context()); err != nil {
		dbStatus = "error"
		status = "degraded"
		code = http.StatusServiceUnavailable
		s.log.Error("database health check failed", "err", err)
	}

	if !s.isRequestAuthenticated(r) {
		writeJSON(w, code, map[string]string{"status": status})
		return
	}

	writeJSON(w, code, healthResponse{
		Status:    status,
		DB:        dbStatus,
		UptimeSec: int64(time.Since(s.startedAt).Seconds()),
		StartedAt: s.startedAt.Format(time.RFC3339),
		Version:   version.Current(),
	})
}

type authStatus struct {
	Configured bool `json:"configured"`
	Required   bool `json:"required"`
}

type bootstrapResponse struct {
	Version        version.Info           `json:"version"`
	DataDir        string                 `json:"data_dir"`
	Settings       model.AppSettings      `json:"settings"`
	Core           process.StatusSnapshot  `json:"core"`
	Aether         aether.StatusSnapshot    `json:"aether"`
	Psiphon        psiphon.StatusSnapshot   `json:"psiphon"`
	Hysteria       hysteria.StatusSnapshot   `json:"hysteria"`
	DNSTunnel      dnstunnel.StatusSnapshot       `json:"dnstunnel"`
	FirefoxVPN     firefoxvpn.StatusSnapshot      `json:"firefoxvpn"`
	SNISpoofProxy  *sniproxyctrl.StatusSnapshot `json:"snispoof_proxy,omitempty"`
	Geo            updater.GeoStatus              `json:"geo"`
	Auth           authStatus             `json:"auth"`
	ClientIsPublic bool                   `json:"client_is_public"`
	Phase          int                    `json:"phase"`
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		s.log.Error("failed to load bootstrap settings", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load settings"})
		return
	}
	configured, _ := s.auth.IsConfigured(r.Context())

	var sniProxySnap *sniproxyctrl.StatusSnapshot
	if s.sniSpoofProxy != nil {
		stSnap := s.sniSpoofProxy.Status()
		sniProxySnap = &stSnap
	}

	writeJSON(w, http.StatusOK, bootstrapResponse{
		Version:  version.Current(),
		DataDir:  s.cfg.DataDir,
		Settings: appSettings,
		Core:      s.proc.Status(),
		Aether:    s.aether.Status(),
		Psiphon:   s.psiphon.Status(),
		Hysteria:   s.hysteria.Status(),
		DNSTunnel:  s.dnstunnel.Status(),
		FirefoxVPN: s.firefoxvpn.Status(),
		SNISpoofProxy: sniProxySnap,
		Geo:        updater.GetGeoStatus(s.cfg.AssetsDir()),
		Auth: authStatus{
			Configured: configured,
			Required:   true,
		},
		ClientIsPublic: !auth.IsPrivateIP(s.clientIP(r)),
		Phase:          9,
	})
}

func (s *Server) handleStaticOrAPI404(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}

	if s.staticFS == nil {
		http.NotFound(w, r)
		return
	}

	cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if cleanPath == "" || cleanPath == "." {
		cleanPath = "index.html"
	}

	if f, err := s.staticFS.Open(cleanPath); err == nil {
		info, statErr := f.Stat()
		_ = f.Close()
		if statErr == nil && !info.IsDir() {
			if strings.HasPrefix(cleanPath, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else if cleanPath == "index.html" {
				w.Header().Set("Cache-Control", "no-cache")
			}
			http.ServeFileFS(w, r, s.staticFS, cleanPath)
			return
		}
	}

	indexFile, err := s.staticFS.Open("index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer indexFile.Close()

	content, err := io.ReadAll(indexFile)
	if err != nil {
		http.Error(w, "failed to read index.html", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Hijack forwards connection hijacking so WebSocket upgrades work through logging middleware.
func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not implement http.Hijacker")
	}
	return hj.Hijack()
}

// Flush forwards streaming flushes to the underlying ResponseWriter when supported.
func (sr *statusRecorder) Flush() {
	if fl, ok := sr.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// Unwrap allows http.ResponseController to inspect the underlying ResponseWriter.
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func (s *Server) withRecovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("http handler panic", "panic", rec, "stack", string(debug.Stack()))
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		lvl := slog.LevelDebug
		isRoutinePoll := r.Method == http.MethodGet && (r.URL.Path == "/api/v1/health" ||
			r.URL.Path == "/api/v1/tests/status" ||
			r.URL.Path == "/api/v1/logs" ||
			r.URL.Path == "/api/v1/core/status" ||
			r.URL.Path == "/api/v1/aether/status" ||
			r.URL.Path == "/api/v1/hysteria/status")
		if (!isRoutinePoll && strings.HasPrefix(r.URL.Path, "/api/")) || rec.status >= 400 {
			lvl = slog.LevelInfo
		}
		s.log.Log(r.Context(), lvl, "http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"remote", r.RemoteAddr,
		)
	})
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withDevCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

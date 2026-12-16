package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"c2ray/internal/snispoofproxy/config"
	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/driver"
	"c2ray/internal/snispoofproxy/packet"
	"c2ray/internal/snispoofproxy/proxy"
	"c2ray/internal/snispoofproxy/route"
	"c2ray/internal/snispoofproxy/spoof"
	"c2ray/internal/tun"
)

// StatusSnapshot is returned by GET /api/v1/snispoof-proxy/status and broadcast over WebSocket.
type StatusSnapshot struct {
	Running      bool                      `json:"running"`
	Starting     bool                      `json:"starting"`
	Listen       string                    `json:"listen"`
	Target       string                    `json:"target"`
	DropMode     string                    `json:"drop_mode"`
	ActiveSpec   string                    `json:"active_spec"`
	UptimeSec    int64                     `json:"uptime_sec"`
	LastError    string                    `json:"last_error,omitempty"`
	Stats        proxy.ServerStats         `json:"stats"`
	Rotator      []spoof.RotatorEntryStats `json:"rotator,omitempty"`
	ProbeRunning bool                      `json:"probe_running"`
	ScanRunning  bool                      `json:"scan_running"`
	ConfigPath   string                    `json:"config_path"`
	Capabilities driver.Capabilities       `json:"capabilities"`
}

// ControllerOptions configures C2Ray-integrated controller dependencies.
type ControllerOptions struct {
	ConfigPath         string
	BinDir             string
	TmpDir             string
	MirrorURL          string
	DefaultSocks5Fn    func() string
	BypassInfoFn       func() tun.BypassInfo
	DownloadClientFn   func() *http.Client
	OnDownloadProgress func(stage string, downloaded, total int64)
	OnCoreLog          func(level, msg string)
}

// ProbeRequest configures an interactive DPI probe run from the GUI.
type ProbeRequest struct {
	TargetIP    string `json:"target_ip"`
	TargetPort  int    `json:"target_port"`
	SNITarget   string `json:"sni_target"`
	SNIDecoy    string `json:"sni_decoy"`
	Suite       string `json:"suite"`
	Repeat      int    `json:"repeat"`
	PayloadMode string `json:"payload_mode"`
	HexPayload  string `json:"hex_payload"`
	InjectDelay int    `json:"inject_delay_ms"`
	TimeoutMs   int    `json:"timeout_ms"`
}

// ScanSNIRequest configures a Stage-2 SNI survival scan run from the GUI.
type ScanSNIRequest struct {
	ListenAddr  string   `json:"listen"`
	Socks5Addr  string   `json:"socks5"`
	TargetIP    string   `json:"target_ip"`
	TargetPort  int      `json:"target_port"`
	ResolveEach *bool    `json:"resolve_each,omitempty"`
	DropMode    string   `json:"drop_mode"`
	PayloadMode string   `json:"payload_mode"`
	Candidates  []string `json:"candidates"`
	DownBytes   int64    `json:"down_bytes"`
	DownURL     string   `json:"down_url"`
	UpBytes     int64    `json:"up_bytes"`
	UpURL       string   `json:"up_url"`
	TimeoutMs   int      `json:"timeout_ms"`
}

// Controller owns the in-process sni-spoof proxy, WinDivert engine, config persistence,
// profiles, and diagnostic job runners (probe & scan-sni).
type Controller struct {
	mu          sync.Mutex
	configPath  string
	profilesDir string
	binDir      string
	tmpDir      string
	mirrorURL   string
	cfg         config.Config
	hub         *EventHub
	logger      *slog.Logger

	defaultSocks5Fn    func() string
	bypassFn           func() tun.BypassInfo
	downloadClientFn   func() *http.Client
	onDownloadProgress func(stage string, downloaded, total int64)
	onCoreLog          func(level, msg string)

	running    bool
	starting   bool
	startedAt  time.Time
	lastErr    string
	activeSpec string

	srvCancel context.CancelFunc
	srvDone   chan struct{}
	srv       *proxy.Server
	engine    *spoof.Engine
	rotator   *spoof.Rotator

	probeRunning bool
	probeCancel  context.CancelFunc

	scanRunning bool
	scanCancel  context.CancelFunc

	onStatusChange func(StatusSnapshot)
}

// New creates a Controller bound to configPath (creating defaults if the file doesn't exist).
func New(configPath string, hub *EventHub) (*Controller, error) {
	return NewWithOptions(ControllerOptions{ConfigPath: configPath}, hub)
}

// NewWithOptions creates a Controller with C2Ray driver, TUN bypass, and progress callbacks.
func NewWithOptions(opts ControllerOptions, hub *EventHub) (*Controller, error) {
	configPath := opts.ConfigPath
	if strings.TrimSpace(configPath) == "" {
		configPath = "config.json"
	}
	absPath, err := filepath.Abs(configPath)
	if err == nil {
		configPath = absPath
	}

	var cfg config.Config
	if _, statErr := os.Stat(configPath); statErr == nil {
		loaded, lerr := config.LoadFile(configPath)
		if lerr != nil {
			return nil, fmt.Errorf("load config %s: %w", configPath, lerr)
		}
		cfg = loaded
	} else {
		cfg = config.Default()
		cfg.Spoof.DropMode = "rotate"
		cfg.Spoof.D222SplitMode = "sni"
		cfg.Spoof.PayloadPool = []string{"clienthello", "hex", "http"}
	}

	hub.SetLevel(cfg.Log.Level)
	c := &Controller{
		configPath:         configPath,
		profilesDir:        filepath.Join(filepath.Dir(configPath), "profiles"),
		binDir:             opts.BinDir,
		tmpDir:             opts.TmpDir,
		mirrorURL:          opts.MirrorURL,
		cfg:                cfg,
		hub:                hub,
		logger:             hub.Logger(),
		defaultSocks5Fn:    opts.DefaultSocks5Fn,
		bypassFn:           opts.BypassInfoFn,
		downloadClientFn:   opts.DownloadClientFn,
		onDownloadProgress: opts.OnDownloadProgress,
		onCoreLog:          opts.OnCoreLog,
	}
	return c, nil
}

// Capabilities returns current OS/driver/privilege readiness for SNI-spoof.
func (c *Controller) Capabilities() driver.Capabilities {
	return driver.Detect(c.binDir)
}

// InstallDriver downloads/installs WinDivert on Windows or verifies/loads NFQUEUE on Linux.
func (c *Controller) InstallDriver(ctx context.Context) (driver.Capabilities, error) {
	var client *http.Client
	if c.downloadClientFn != nil {
		client = c.downloadClientFn()
	}
	if c.onCoreLog != nil {
		c.onCoreLog("info", "SNI-spoof: installing/verifying driver prerequisites...")
	}
	_, err := driver.Install(ctx, driver.InstallOptions{
		BinDir:     c.binDir,
		TmpDir:     c.tmpDir,
		MirrorURL:  c.mirrorURL,
		Client:     client,
		OnProgress: c.onDownloadProgress,
	})
	caps := c.Capabilities()
	c.broadcastStatus()
	if err != nil {
		if c.onCoreLog != nil {
			c.onCoreLog("error", "SNI-spoof driver setup failed: "+err.Error())
		}
		return caps, err
	}
	if c.onCoreLog != nil {
		c.onCoreLog("info", "SNI-spoof driver prerequisites ready ("+caps.Backend+")")
	}
	return caps, nil
}

func (c *Controller) autoEnsureDriver(ctx context.Context) error {
	caps := c.Capabilities()
	if caps.DriverReady {
		return nil
	}
	if caps.CanInstallDriver {
		c.logger.Info("auto-installing WinDivert driver before starting SNI-spoof...")
		_, err := c.InstallDriver(ctx)
		return err
	}
	return nil
}

func (c *Controller) engineOptions(cfg config.Config) spoof.EngineOptions {
	dir, _ := driver.ResolveDriverDir(c.binDir)
	var baseMark int
	if c.bypassFn != nil {
		if bi := c.bypassFn(); bi.Active {
			baseMark = bi.SOMark
		}
	}
	return spoof.EngineOptions{
		DriverDir:  dir,
		QueueNum:   cfg.Spoof.QueueNum,
		BaseSOMark: baseMark,
	}
}

// SetStatusCallback registers an optional hook invoked when Start/Stop state changes (e.g., to update Tray tooltip).
func (c *Controller) SetStatusCallback(fn func(StatusSnapshot)) {
	c.mu.Lock()
	c.onStatusChange = fn
	c.mu.Unlock()
}

// Hub returns the underlying EventHub for SSE subscriptions.
func (c *Controller) Hub() *EventHub {
	return c.hub
}

// GetConfig returns a copy of the current configuration.
func (c *Controller) GetConfig() config.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg
}

// SaveConfig validates, persists, and applies the new configuration. If the service is currently
// running and restartIfRunning is true, it cleanly restarts the proxy with the new config.
func (c *Controller) SaveConfig(newCfg config.Config, restartIfRunning bool) error {
	if err := newCfg.Validate(); err != nil {
		return err
	}
	if err := writeConfigJSON(c.configPath, newCfg); err != nil {
		return err
	}

	c.mu.Lock()
	c.cfg = newCfg
	wasRunning := c.running
	c.mu.Unlock()

	c.hub.SetLevel(newCfg.Log.Level)
	c.logger.Info("configuration saved",
		slog.String("path", c.configPath),
		slog.String("drop_mode", newCfg.Spoof.DropMode),
		slog.String("target", newCfg.Fallback),
	)

	if wasRunning && restartIfRunning {
		if err := c.Restart(); err != nil {
			return fmt.Errorf("saved config, but restart failed: %w", err)
		}
	} else {
		c.broadcastStatus()
	}
	return nil
}

// Status returns a snapshot of current runtime state, counters, and rotator health.
func (c *Controller) Status() StatusSnapshot {
	c.mu.Lock()
	snap := StatusSnapshot{
		Running:      c.running,
		Starting:     c.starting,
		Listen:       c.cfg.Listen,
		Target:       c.cfg.Fallback,
		DropMode:     c.cfg.Spoof.DropMode,
		ActiveSpec:   c.activeSpec,
		LastError:    c.lastErr,
		ProbeRunning: c.probeRunning,
		ScanRunning:  c.scanRunning,
		ConfigPath:   c.configPath,
		Capabilities: driver.Detect(c.binDir),
	}
	if c.running && !c.startedAt.IsZero() {
		snap.UptimeSec = int64(time.Since(c.startedAt).Seconds())
	}
	srv := c.srv
	rot := c.rotator
	c.mu.Unlock()

	if srv != nil {
		snap.Stats = srv.Stats()
	}
	if rot != nil {
		snap.Rotator = rot.Snapshot()
	}
	return snap
}

func (c *Controller) broadcastStatus() {
	snap := c.Status()
	c.hub.Publish("status", snap)
	c.mu.Lock()
	cb := c.onStatusChange
	c.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
}

// Start launches the WinDivert spoof engine and transparent TCP proxy.
func (c *Controller) Start() error {
	c.mu.Lock()
	if c.running || c.starting {
		c.mu.Unlock()
		return nil
	}
	if c.scanRunning {
		c.mu.Unlock()
		return fmt.Errorf("cannot start service while scan-sni is running")
	}
	c.starting = true
	c.lastErr = ""
	cfg := c.cfg
	c.mu.Unlock()
	c.broadcastStatus()

	fail := func(err error) error {
		c.mu.Lock()
		c.starting = false
		c.running = false
		c.lastErr = err.Error()
		c.mu.Unlock()
		c.logger.Error("service start failed", slog.Any("error", err))
		c.broadcastStatus()
		return err
	}

	resolver, err := route.NewResolver(cfg.Destinations, cfg.Fallback, cfg.DNS.Enabled, cfg.DNSTimeout(), nil)
	if err != nil {
		return fail(fmt.Errorf("init resolver: %w", err))
	}

	gen := &decoy.Generator{
		PayloadMode:      cfg.Spoof.PayloadMode,
		HexPayload:       cfg.Spoof.HexPayload,
		SNIPool:          cfg.Spoof.SNIPool,
		RandomizePadding: cfg.Spoof.RandomizePadding,
		MaxExtraPad:      cfg.Spoof.MaxExtraPad,
	}

	ctx, cancel := context.WithCancel(context.Background())

	if !cfg.DryRun {
		if err := c.autoEnsureDriver(context.Background()); err != nil {
			cancel()
			return fail(fmt.Errorf("auto-install driver: %w", err))
		}
	}

	engOpts := c.engineOptions(cfg)
	var initialSpec packet.DropSpec
	var rotator *spoof.Rotator
	dm := cfg.Spoof.DropMode

	switch dm {
	case "rotate", "rotate-ttl":
		pool := cfg.Spoof.RotatePool
		if len(pool) == 0 {
			if dm == "rotate-ttl" {
				pool = config.DefaultRotateTTLPool()
			} else {
				pool = config.DefaultRotatePool()
			}
		}
		rotator, err = spoof.NewRotator(pool, cfg.Spoof.TTL, cfg.Spoof.SettleMinMs, cfg.Spoof.SettleMaxMs)
		if err != nil {
			cancel()
			return fail(fmt.Errorf("init rotator: %w", err))
		}
		initialSpec, _ = rotator.Pick()
	case "auto", "auto-ipopt", "auto-ttl", "auto-hybrid":
		if cfg.DryRun {
			initialSpec, _ = packet.ParseDropMode("ipopt-ra", cfg.Spoof.TTL)
		} else {
			probeHost, probePort, perr := pickCalibrationTarget(ctx, cfg, resolver)
			if perr != nil {
				cancel()
				return fail(fmt.Errorf("pick calibration target: %w", perr))
			}
			c.logger.Info("running startup auto-calibration",
				slog.String("mode", dm),
				slog.String("target_ip", probeHost),
				slog.Int("target_port", int(probePort)),
			)
			winner, _, calErr := spoof.Calibrate(ctx, cfg.Spoof, probeHost, probePort, cfg.Spoof.ProbeTargetSNI, engOpts, c.logger)
			if calErr != nil {
				cancel()
				return fail(fmt.Errorf("auto-calibration failed: %w", calErr))
			}
			initialSpec = winner
		}
	default:
		initialSpec, err = packet.ParseDropMode(dm, cfg.Spoof.TTL)
		if err != nil {
			cancel()
			return fail(fmt.Errorf("parse drop_mode: %w", err))
		}
	}

	engine, err := spoof.NewEngine(ctx, cfg.TargetPorts(), cfg.Spoof, initialSpec, gen, cfg.DryRun, engOpts, c.logger)
	if err != nil {
		cancel()
		return fail(err)
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		_ = engine.Close()
		cancel()
		return fail(fmt.Errorf("listen %s: %w", cfg.Listen, err))
	}

	srv := proxy.NewServer(cfg, resolver, engine, c.logger)
	if rotator != nil {
		srv.SetRotator(rotator)
	}
	if c.bypassFn != nil {
		srv.SetBypassInfoProvider(c.bypassFn)
	}

	doneCh := make(chan struct{})
	c.mu.Lock()
	c.starting = false
	c.running = true
	c.startedAt = time.Now()
	c.activeSpec = initialSpec.Name
	if rotator != nil {
		c.activeSpec = dm
	}
	c.srvCancel = cancel
	c.srvDone = doneCh
	c.srv = srv
	c.engine = engine
	c.rotator = rotator
	c.mu.Unlock()

	c.logger.Info("sni-spoof service started",
		slog.String("listen", cfg.Listen),
		slog.String("target", cfg.Fallback),
		slog.String("drop_mode", dm),
	)
	c.broadcastStatus()

	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-doneCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.broadcastStatus()
			}
		}
	}()

	go func() {
		defer close(doneCh)
		serveErr := srv.ServeListener(ctx, ln)
		_ = engine.Close()

		c.mu.Lock()
		c.running = false
		c.starting = false
		if serveErr != nil && !errors.Is(serveErr, context.Canceled) {
			c.lastErr = serveErr.Error()
		}
		c.mu.Unlock()
		c.logger.Info("sni-spoof service stopped")
		c.broadcastStatus()
	}()

	return nil
}

// Stop gracefully shuts down the proxy and closes WinDivert handles.
func (c *Controller) Stop() error {
	c.mu.Lock()
	cancel := c.srvCancel
	done := c.srvDone
	if !c.running && !c.starting {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	c.broadcastStatus()
	return nil
}

// Restart stops and starts the service with the latest configuration.
func (c *Controller) Restart() error {
	_ = c.Stop()
	return c.Start()
}

// Shutdown stops the service and cancels any active diagnostic jobs.
func (c *Controller) Shutdown() {
	c.CancelProbe()
	c.CancelScanSNI()
	_ = c.Stop()
}

// ResetRotator restores all rotator strategy weights and clears cooldowns.
func (c *Controller) ResetRotator() {
	c.mu.Lock()
	rot := c.rotator
	c.mu.Unlock()
	if rot != nil {
		rot.Reset()
		c.logger.Info("rotator statistics reset")
		c.broadcastStatus()
	}
}

// --- Profiles Management ---

var validProfileRe = regexp.MustCompile(`^[a-zA-Z0-9._\-\p{Arabic} ]{1,48}$`)

func sanitizeProfileName(name string) (string, error) {
	n := strings.TrimSpace(name)
	if n == "" || strings.Contains(n, "..") || strings.ContainsAny(n, `/\:*?"<>|`) {
		return "", fmt.Errorf("invalid profile name %q", name)
	}
	if !validProfileRe.MatchString(n) {
		return "", fmt.Errorf("profile name %q contains unsupported characters", name)
	}
	return n, nil
}

// ListProfiles returns sorted names of saved profiles.
func (c *Controller) ListProfiles() ([]string, error) {
	entries, err := os.ReadDir(c.profilesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		names = append(names, strings.TrimSuffix(e.Name(), ".json"))
	}
	sort.Strings(names)
	return names, nil
}

// SaveProfile saves the given Config under profiles/<name>.json.
func (c *Controller) SaveProfile(name string, cfg config.Config) error {
	clean, err := sanitizeProfileName(name)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(c.profilesDir, 0755); err != nil {
		return err
	}
	return writeConfigJSON(filepath.Join(c.profilesDir, clean+".json"), cfg)
}

// LoadProfile loads profiles/<name>.json as the active config and persists it to config.json.
func (c *Controller) LoadProfile(name string, restartIfRunning bool) (config.Config, error) {
	clean, err := sanitizeProfileName(name)
	if err != nil {
		return config.Config{}, err
	}
	loaded, err := config.LoadFile(filepath.Join(c.profilesDir, clean+".json"))
	if err != nil {
		return config.Config{}, err
	}
	if err := c.SaveConfig(loaded, restartIfRunning); err != nil {
		return config.Config{}, err
	}
	return loaded, nil
}

// DeleteProfile deletes profiles/<name>.json.
func (c *Controller) DeleteProfile(name string) error {
	clean, err := sanitizeProfileName(name)
	if err != nil {
		return err
	}
	return os.Remove(filepath.Join(c.profilesDir, clean+".json"))
}

// --- Interactive Probe Job ---

// RunProbe executes spoof.RunProbeMatrix in the background and publishes results via SSE.
func (c *Controller) RunProbe(req ProbeRequest) error {
	c.mu.Lock()
	if c.probeRunning {
		c.mu.Unlock()
		return fmt.Errorf("probe is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.probeRunning = true
	c.probeCancel = cancel
	cfg := c.cfg
	c.mu.Unlock()

	if strings.TrimSpace(req.TargetIP) == "" {
		if h, _, err := net.SplitHostPort(cfg.Fallback); err == nil && h != "" {
			req.TargetIP = h
		} else {
			req.TargetIP = "104.17.148.22"
		}
	}
	if req.TargetPort <= 0 {
		req.TargetPort = 443
	}
	if strings.TrimSpace(req.SNITarget) == "" {
		req.SNITarget = cfg.Spoof.ProbeTargetSNI
		if req.SNITarget == "" {
			req.SNITarget = "pages.dev"
		}
	}
	if strings.TrimSpace(req.SNIDecoy) == "" {
		if len(cfg.Spoof.SNIPool) > 0 {
			req.SNIDecoy = cfg.Spoof.SNIPool[0]
		} else {
			req.SNIDecoy = "www.speedtest.net"
		}
	}
	if strings.TrimSpace(req.Suite) == "" {
		req.Suite = "default"
	}
	if req.Repeat <= 0 {
		req.Repeat = 1
	}
	if strings.TrimSpace(req.PayloadMode) == "" {
		req.PayloadMode = "clienthello"
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 3000
	}

	c.broadcastStatus()
	c.hub.Publish("probe_start", req)

	go func() {
		defer func() {
			c.mu.Lock()
			c.probeRunning = false
			c.probeCancel = nil
			c.mu.Unlock()
			c.broadcastStatus()
		}()

		if err := c.autoEnsureDriver(ctx); err != nil {
			c.hub.Publish("probe_done", map[string]any{
				"results": []spoof.ProbeResult{},
				"winners": []string{},
				"error":   err.Error(),
			})
			return
		}

		spoofCfg := config.Default().Spoof
		spoofCfg.PayloadMode = strings.ToLower(strings.TrimSpace(req.PayloadMode))
		spoofCfg.HexPayload = strings.TrimSpace(req.HexPayload)
		spoofCfg.SNIPool = []string{strings.TrimSpace(req.SNIDecoy)}
		spoofCfg.InjectDelayMinMs = req.InjectDelay
		spoofCfg.InjectDelayMaxMs = req.InjectDelay

		results, err := spoof.RunProbeMatrix(ctx, spoofCfg, spoof.ProbeOptions{
			TargetIP:   req.TargetIP,
			TargetPort: uint16(req.TargetPort),
			TargetSNI:  req.SNITarget,
			DecoySNI:   req.SNIDecoy,
			Suite:      req.Suite,
			Repeat:     req.Repeat,
			Timeout:    time.Duration(req.TimeoutMs) * time.Millisecond,
			EngineOpts: c.engineOptions(cfg),
		}, c.logger)

		var winners []string
		for _, r := range results {
			isCtrl := strings.HasPrefix(r.Strategy, "ctrl-") || r.Strategy == "direct" || strings.HasPrefix(r.Strategy, "t4-") || r.Strategy == "frag-only"
			if !isCtrl && r.HandshakeOK && r.HostnameOK && !r.DPIReset {
				winners = append(winners, r.Strategy)
			}
		}
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		c.hub.Publish("probe_done", map[string]any{
			"results": results,
			"winners": winners,
			"error":   errMsg,
		})
	}()

	return nil
}

// CancelProbe stops an active probe job.
func (c *Controller) CancelProbe() {
	c.mu.Lock()
	cancel := c.probeCancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// --- Interactive Stage-2 SNI Scanner Job ---

// RunScanSNI runs the Stage-2 survival scanner, streaming each candidate row over SSE.
// If the main service is running on the same listen port, it temporarily pauses it and restarts it afterward.
func (c *Controller) RunScanSNI(req ScanSNIRequest) error {
	c.mu.Lock()
	if c.scanRunning {
		c.mu.Unlock()
		return fmt.Errorf("scan-sni is already running")
	}
	wasRunning := c.running
	cfg := c.cfg
	ctx, cancel := context.WithCancel(context.Background())
	c.scanRunning = true
	c.scanCancel = cancel
	c.mu.Unlock()

	if strings.TrimSpace(req.ListenAddr) == "" {
		req.ListenAddr = cfg.Listen
	}
	if strings.TrimSpace(req.Socks5Addr) == "" {
		if c.defaultSocks5Fn != nil {
			req.Socks5Addr = strings.TrimSpace(c.defaultSocks5Fn())
		}
		if req.Socks5Addr == "" {
			req.Socks5Addr = "127.0.0.1:1088"
		}
	}
	if strings.TrimSpace(req.TargetIP) == "" {
		if h, _, err := net.SplitHostPort(cfg.Fallback); err == nil && h != "" {
			req.TargetIP = h
		} else {
			req.TargetIP = "104.17.148.22"
		}
	}
	if req.TargetPort <= 0 {
		req.TargetPort = 443
	}
	if strings.TrimSpace(req.DropMode) == "" {
		req.DropMode = "md5sig+d222@10ms"
	}
	if strings.TrimSpace(req.PayloadMode) == "" {
		req.PayloadMode = "clienthello"
	}
	if req.DownBytes <= 0 {
		req.DownBytes = 2000000
	}
	if strings.TrimSpace(req.DownURL) == "" {
		req.DownURL = fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", req.DownBytes)
	}
	if req.UpBytes <= 0 {
		req.UpBytes = spoof.DefaultScanUpBytes
	}
	if strings.TrimSpace(req.UpURL) == "" {
		req.UpURL = spoof.DefaultScanUpURL
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 14000
	}

	var list []string
	for _, s := range req.Candidates {
		if ts := strings.TrimSpace(s); ts != "" {
			list = append(list, ts)
		}
	}
	if len(list) == 0 {
		list = spoof.DefaultScanCandidates()
	}

	resolveEach := true
	if req.ResolveEach != nil {
		resolveEach = *req.ResolveEach
	}

	c.broadcastStatus()
	c.hub.Publish("scan_start", map[string]any{
		"target":       net.JoinHostPort(req.TargetIP, strconv.Itoa(req.TargetPort)),
		"resolve_each": resolveEach,
		"drop_mode":    req.DropMode,
		"candidates":   list,
	})

	go func() {
		defer func() {
			c.mu.Lock()
			c.scanRunning = false
			c.scanCancel = nil
			c.mu.Unlock()
			if wasRunning {
				_ = c.Start()
			} else {
				c.broadcastStatus()
			}
		}()

		if wasRunning {
			c.logger.Info("temporarily pausing main proxy for scan-sni")
			_ = c.Stop()
		}

		firstSNI, _ := spoof.ParseScanCandidate(list[0])
		scanCfg := config.Default()
		scanCfg.Listen = req.ListenAddr
		scanCfg.Fallback = net.JoinHostPort(req.TargetIP, strconv.Itoa(req.TargetPort))
		scanCfg.Target = scanCfg.Fallback
		scanCfg.DNS.Enabled = false
		scanCfg.Spoof.DropMode = req.DropMode
		scanCfg.Spoof.PayloadMode = strings.ToLower(strings.TrimSpace(req.PayloadMode))
		scanCfg.Spoof.SNIPool = []string{firstSNI}

		finishErr := func(err error) {
			c.hub.Publish("scan_done", map[string]any{
				"passed":       []string{},
				"passed_pairs": []map[string]string{},
				"error":        err.Error(),
			})
		}

		if err := c.autoEnsureDriver(ctx); err != nil {
			finishErr(err)
			return
		}

		if err := scanCfg.Validate(); err != nil {
			finishErr(err)
			return
		}
		spec, err := packet.ParseDropMode(scanCfg.Spoof.DropMode, scanCfg.Spoof.TTL)
		if err != nil {
			finishErr(err)
			return
		}
		res, err := route.NewResolver(nil, scanCfg.Fallback, false, scanCfg.DNSTimeout(), nil)
		if err != nil {
			finishErr(err)
			return
		}
		gen := &decoy.Generator{
			PayloadMode: scanCfg.Spoof.PayloadMode,
			SNIPool:     scanCfg.Spoof.SNIPool,
		}
		eng, err := spoof.NewEngine(ctx, scanCfg.TargetPorts(), scanCfg.Spoof, spec, gen, false, c.engineOptions(cfg), c.logger)
		if err != nil {
			finishErr(err)
			return
		}
		defer func() { _ = eng.Close() }()

		ln, err := net.Listen("tcp", scanCfg.Listen)
		if err != nil {
			finishErr(err)
			return
		}
		srv := proxy.NewServer(scanCfg, res, eng, c.logger)
		if c.bypassFn != nil {
			srv.SetBypassInfoProvider(c.bypassFn)
		}
		srvCtx, srvCancel := context.WithCancel(ctx)
		srvDone := make(chan error, 1)
		go func() { srvDone <- srv.ServeListener(srvCtx, ln) }()
		defer func() {
			srvCancel()
			<-srvDone
		}()

		time.Sleep(200 * time.Millisecond)

		var passed []string
		var passedPairs []map[string]string
		for idx, rawCand := range list {
			if ctx.Err() != nil {
				break
			}
			candSNI, explicitIP := spoof.ParseScanCandidate(rawCand)
			candIP := explicitIP
			if candIP == "" {
				if resolveEach {
					resolvedIP, rerr := spoof.ResolveCandidateIPv4(ctx, candSNI, 3*time.Second)
					if rerr != nil {
						c.hub.Publish("scan_row", map[string]any{
							"index": idx + 1,
							"total": len(list),
							"result": spoof.SNIScanResult{
								SNI:       candSNI,
								Verdict:   "STAGE1_FAIL",
								WantBytes: req.DownBytes,
								Err:       "DNS resolve: " + rerr.Error(),
							},
						})
						continue
					}
					candIP = resolvedIP
				} else {
					candIP = req.TargetIP
				}
			}

			_ = res.SetFallback(net.JoinHostPort(candIP, strconv.Itoa(req.TargetPort)))
			srv.SetSNIPool([]string{candSNI})
			time.Sleep(120 * time.Millisecond)
			r := spoof.ScanSingleSNIWithUpload(ctx, candSNI, req.Socks5Addr, req.DownURL, req.DownBytes, req.UpURL, req.UpBytes, time.Duration(req.TimeoutMs)*time.Millisecond)
			r.TargetIP = candIP
			if r.Verdict == "STAGE2_PASS" {
				passed = append(passed, candSNI)
				passedPairs = append(passedPairs, map[string]string{
					"sni":       candSNI,
					"target_ip": candIP,
				})
			}
			c.hub.Publish("scan_row", map[string]any{
				"index":  idx + 1,
				"total":  len(list),
				"result": r,
			})
		}
		c.hub.Publish("scan_done", map[string]any{
			"passed":       passed,
			"passed_pairs": passedPairs,
			"error":        "",
		})
	}()

	return nil
}

// CancelScanSNI stops an active scan-sni job.
func (c *Controller) CancelScanSNI() {
	c.mu.Lock()
	cancel := c.scanCancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func pickCalibrationTarget(ctx context.Context, cfg config.Config, resolver *route.Resolver) (string, uint16, error) {
	if len(cfg.Destinations) > 0 {
		for k := range cfg.Destinations {
			res, err := resolver.Resolve(ctx, k)
			if err == nil {
				h, pStr, _ := net.SplitHostPort(res.Address)
				p, _ := strconv.Atoi(pStr)
				return h, uint16(p), nil
			}
		}
	}
	res, err := resolver.Resolve(ctx, cfg.Spoof.ProbeTargetSNI)
	if err != nil {
		return "", 0, err
	}
	h, pStr, _ := net.SplitHostPort(res.Address)
	p, _ := strconv.Atoi(pStr)
	return h, uint16(p), nil
}

// writeConfigJSON persists a clean, minimal JSON representation without redundant default noise.
func writeConfigJSON(path string, cfg config.Config) error {
	// Ensure Target is populated and avoid writing duplicate Fallback when equal.
	out := cfg
	if out.Target == "" && out.Fallback != "" {
		out.Target = out.Fallback
	}
	out.Fallback = ""
	if len(out.Destinations) == 0 {
		out.Destinations = nil
	}

	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

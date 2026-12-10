package firefoxvpn

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"c2ray/internal/model"
)

// StatusSnapshot describes the live runtime state of the arman-vpn-core companion daemon.
type StatusSnapshot struct {
	Installed                   bool                  `json:"installed"`
	Running                     bool                  `json:"running"`
	DaemonOnly                  bool                  `json:"daemon_only,omitempty"`
	Version                     string                `json:"version"`
	PID                         int                   `json:"pid"`
	ListenPort                  int                   `json:"listen_port"`
	APIPort                     int                   `json:"api_port"`
	ActiveProfileID             int64                 `json:"active_profile_id"`
	ActiveRemark                string                `json:"active_remark"`
	Phase                       string                `json:"phase,omitempty"` // idle, starting, running, waiting, error, off
	StateCode                   string                `json:"state_code,omitempty"`
	StateMessage                string                `json:"state_message,omitempty"`
	Sleeping                    bool                  `json:"sleeping,omitempty"`
	CountryCode                 string                `json:"country_code,omitempty"`
	CountryName                 string                `json:"country_name,omitempty"`
	CityName                    string                `json:"city_name,omitempty"`
	Selection                   string                `json:"selection,omitempty"`
	SelectionName               string                `json:"selection_name,omitempty"`
	SelectionSource             string                `json:"selection_source,omitempty"`
	Upstream                    string                `json:"upstream,omitempty"`
	Transport                   string                `json:"transport,omitempty"`
	WakeError                   string                `json:"wake_error,omitempty"`
	WakeErrorCode               string                `json:"wake_error_code,omitempty"`
	ExitIPv4                    string                `json:"exit_ipv4,omitempty"`
	ExitIPv6                    string                `json:"exit_ipv6,omitempty"`
	ExitCountryCode             string                `json:"exit_country_code,omitempty"`
	ExitCountryName             string                `json:"exit_country_name,omitempty"`
	ExitCity                    string                `json:"exit_city,omitempty"`
	ExitNetwork                 string                `json:"exit_network,omitempty"`
	ExitMismatch                *DaemonExitMismatch   `json:"exit_mismatch,omitempty"`
	ActiveAccountEmail          string                `json:"active_account_email,omitempty"`
	ActiveAccountStatus         string                `json:"active_account_status,omitempty"`
	ActiveAccountUsedPct        float64               `json:"active_account_used_pct,omitempty"`
	ActiveAccountRemainingBytes int64                 `json:"active_account_remaining_bytes,omitempty"`
	ActiveAccountLimitBytes     int64                 `json:"active_account_limit_bytes,omitempty"`
	ActiveAccountUnlimited      bool                  `json:"active_account_unlimited,omitempty"`
	AccountsTotal               int                   `json:"accounts_total"`
	AccountsReady               int                   `json:"accounts_ready"`
	WarpAvailable               bool                  `json:"warp_available"`
	WarpActive                  bool                  `json:"warp_active"`
	WarpReady                   bool                  `json:"warp_ready"`
	WarpOnly                    bool                  `json:"warp_only"`
	Notices                     []DaemonNotice        `json:"notices,omitempty"`
	LastTest                    *ConnectionTestResult `json:"last_test,omitempty"`
	UptimeSec                   int64                 `json:"uptime_sec"`
	LastError                   string                `json:"last_error,omitempty"`
}

// Manager owns the arman-vpn-core subprocess lifecycle and local control API client.
type Manager struct {
	binDir     string
	dataDir    string
	tmpDir     string
	log        *slog.Logger

	mu            sync.RWMutex
	opMu          sync.Mutex
	cmd           *exec.Cmd
	cancelRun     context.CancelFunc
	running       bool
	daemonOnly    bool
	stopping      bool
	autoRestart   bool
	pid           int
	listenPort    int
	apiPort       int
	activeID      int64
	activeRem     string
	startedAt     time.Time
	lastError            string
	lastStderrErr        string
	daemonBypassUpstream string
	live                 *DaemonStatusView
	lastCfgPath          string

	onLog    func(source, level, message string)
	onStatus func(StatusSnapshot)
}

// NewManager creates a Firefox VPN subprocess manager.
func NewManager(binDir, dataDir, tmpDir string, log *slog.Logger) *Manager {
	return &Manager{
		binDir:      binDir,
		dataDir:     dataDir,
		tmpDir:      tmpDir,
		log:         log,
		autoRestart: true,
	}
}

// ClearError clears any previous startup/runtime error recorded on Manager.
func (m *Manager) ClearError() {
	m.mu.Lock()
	m.lastError = ""
	m.lastStderrErr = ""
	m.mu.Unlock()
}

// BinPath returns the absolute path to the managed arman-vpn-core binary.
func (m *Manager) BinPath() string {
	p := filepath.Join(m.binDir, BinaryName())
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// DataDir returns the absolute persistent directory for arman-vpn-core (-data-dir).
func (m *Manager) DataDir() string {
	if abs, err := filepath.Abs(m.dataDir); err == nil {
		return abs
	}
	return m.dataDir
}

// SetCallbacks wires log and status notifications to the parent server.
func (m *Manager) SetCallbacks(onLog func(source, level, message string), onStatus func(StatusSnapshot)) {
	m.mu.Lock()
	m.onLog = onLog
	m.onStatus = onStatus
	m.mu.Unlock()
}

// SetAutoRestart controls whether unexpected exits trigger automatic restart.
func (m *Manager) SetAutoRestart(enabled bool) {
	m.mu.Lock()
	m.autoRestart = enabled
	m.mu.Unlock()
}

// ActiveSession reports the currently running Firefox VPN profile ID, SOCKS5 port, and active state.
func (m *Manager) ActiveSession() (profileID int64, port int, running bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.running || m.daemonOnly || m.activeID <= 0 || m.listenPort <= 0 {
		return 0, 0, false
	}
	return m.activeID, m.listenPort, true
}

// Client returns a local API client if the daemon is currently running.
func (m *Manager) Client() (*Client, error) {
	m.mu.RLock()
	running := m.running
	apiPort := m.apiPort
	m.mu.RUnlock()
	if !running || apiPort <= 0 {
		return nil, errors.New("Firefox VPN core is not running")
	}
	return NewClient(apiPort, m.DataDir()), nil
}

// Status returns a snapshot of the arman-vpn-core binary installation and runtime state.
func (m *Manager) Status() StatusSnapshot {
	ver, installed := GetInstalledVersion(context.Background(), m.BinPath())
	m.mu.RLock()
	defer m.mu.RUnlock()

	var uptime int64
	if m.running && !m.startedAt.IsZero() {
		uptime = int64(time.Since(m.startedAt).Seconds())
	}
	snap := StatusSnapshot{
		Installed:       installed,
		Running:         m.running,
		DaemonOnly:      m.daemonOnly,
		Version:         ver,
		PID:             m.pid,
		ListenPort:      m.listenPort,
		APIPort:         m.apiPort,
		ActiveProfileID: m.activeID,
		ActiveRemark:    m.activeRem,
		Phase:           "idle",
		UptimeSec:       uptime,
		LastError:       m.lastError,
	}
	if !m.running {
		return snap
	}
	snap.Phase = "starting"
	if m.live != nil {
		snap.Phase = m.live.State.Phase
		snap.StateCode = m.live.State.Code
		snap.StateMessage = m.live.State.Message
		snap.Selection = m.live.Selection
		snap.SelectionName = m.live.SelectionName
		snap.WarpAvailable = m.live.Warp.Available
		snap.WarpActive = m.live.Warp.Active
		snap.WarpReady = m.live.Warp.Ready
		snap.WarpOnly = m.live.Warp.Only
		snap.Notices = append([]DaemonNotice(nil), m.live.Notices...)
		snap.LastTest = m.live.LastTest
		if m.live.Proxy != nil {
			snap.Sleeping = !m.live.Proxy.SleepingSince.IsZero()
			snap.CountryCode = m.live.Proxy.CountryCode
			snap.CountryName = m.live.Proxy.CountryName
			snap.CityName = m.live.Proxy.CityName
			snap.SelectionSource = m.live.Proxy.SelectionSource
			snap.Upstream = m.live.Proxy.Upstream
			snap.Transport = m.live.Proxy.Transport
			snap.WakeError = m.live.Proxy.WakeError
			snap.WakeErrorCode = m.live.Proxy.WakeErrorCode
		}
		if m.live.Exit != nil {
			snap.ExitIPv4 = m.live.Exit.IPv4
			snap.ExitIPv6 = m.live.Exit.IPv6
			snap.ExitCountryCode = m.live.Exit.CountryCode
			snap.ExitCountryName = m.live.Exit.CountryName
			snap.ExitCity = m.live.Exit.City
			snap.ExitNetwork = m.live.Exit.Network
		}
		snap.ExitMismatch = m.live.ExitMismatch
		if m.live.ActiveAccount != nil {
			snap.ActiveAccountEmail = m.live.ActiveAccount.Email
			if snap.ActiveAccountEmail == "" {
				snap.ActiveAccountEmail = m.live.ActiveAccount.Name
			}
			snap.ActiveAccountStatus = m.live.ActiveAccount.Status
			snap.ActiveAccountUsedPct = m.live.ActiveAccount.UsedPercent
			if m.live.ActiveAccount.Usage != nil {
				snap.ActiveAccountRemainingBytes = m.live.ActiveAccount.Usage.RemainingBytes
				snap.ActiveAccountLimitBytes = m.live.ActiveAccount.Usage.LimitBytes
				snap.ActiveAccountUnlimited = m.live.ActiveAccount.Usage.Unlimited
			}
		}
		if m.live.Accounts != nil {
			snap.AccountsTotal = m.live.Accounts["total"]
			snap.AccountsReady = m.live.Accounts["ready"]
		}
	}
	return snap
}

// EnsureDaemon starts arman-vpn-core on demand (without activating a proxy profile) so account login,
// backup, country listing, and country delay tests work even when another Xray profile is active.
// When bypassUpstreamURL is non-empty (e.g. TUN mode is active), daemon control-plane and location-ping
// traffic is routed through bypassUpstreamURL so it stays isolated on the physical network layer.
func (m *Manager) EnsureDaemon(ctx context.Context, listenPort int, bypassUpstreamURL string) (*Client, error) {
	if _, err := os.Stat(m.BinPath()); err != nil {
		return nil, errors.New("arman-vpn-core binary is not installed; install it in the Core tab first")
	}
	if listenPort <= 0 {
		listenPort = DefaultListenPort
	}
	apiPort := listenPort + DefaultAPIPortOffset
	bypassUpstreamURL = strings.TrimSpace(bypassUpstreamURL)
	wantHostPort := UpstreamHostPort(bypassUpstreamURL)

	m.opMu.Lock()
	defer m.opMu.Unlock()

	if c, liveSt := m.probeExistingAPI(ctx, apiPort); c != nil {
		m.mu.RLock()
		isActiveProfile := m.running && !m.daemonOnly && m.activeID > 0
		prevBypass := m.daemonBypassUpstream
		m.mu.RUnlock()

		if !isActiveProfile {
			curHostPort := strings.TrimSpace(liveSt.UpstreamProxy)
			if curHostPort != wantHostPort || prevBypass != bypassUpstreamURL {
				if sv, err := c.GetSettings(ctx); err == nil {
					ApplyUpstreamProxy(&sv.Config, bypassUpstreamURL)
					if bypassUpstreamURL == "" {
						sv.Config.Network.WarpEnabled = true
					}
					if _, err := c.UpdateSettingsDetail(ctx, sv.Config); err == nil {
						if updatedSt, stErr := c.Status(ctx); stErr == nil {
							liveSt = updatedSt
						}
					}
				}
			}
		}

		m.mu.Lock()
		m.running = true
		m.listenPort = listenPort
		m.apiPort = apiPort
		m.lastError = ""
		m.live = liveSt
		if !isActiveProfile {
			m.daemonOnly = true
			m.daemonBypassUpstream = bypassUpstreamURL
		}
		m.mu.Unlock()
		return c, nil
	}

	dataDir := m.DataDir()
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}

	existing := loadExistingConfig(filepath.Join(dataDir, "config.json"))
	var cfg DaemonConfig
	if existing != nil {
		cfg = *existing
		cfg.Proxy.Listen = fmt.Sprintf("127.0.0.1:%d", listenPort)
		cfg.Dashboard.Enabled = true
		cfg.Dashboard.Listen = fmt.Sprintf("127.0.0.1:%d", apiPort)
		sanitizeDaemonConfig(&cfg)
	} else {
		cfg = DefaultDaemonConfig(listenPort, apiPort)
	}
	ApplyUpstreamProxy(&cfg, bypassUpstreamURL)
	if bypassUpstreamURL == "" && existing == nil {
		cfg.Network.WarpEnabled = true
	}

	if err := m.writeConfig(dataDir, cfg); err != nil {
		return nil, err
	}

	if err := m.stopLocked(); err != nil {
		return nil, err
	}
	waitLoopbackClosed(ctx, apiPort, 2*time.Second)
	_ = os.Remove(filepath.Join(dataDir, "local-api.token"))

	m.mu.Lock()
	m.daemonOnly = true
	m.daemonBypassUpstream = bypassUpstreamURL
	m.activeID = 0
	m.activeRem = ""
	m.listenPort = listenPort
	m.apiPort = apiPort
	m.lastError = ""
	m.live = nil
	m.mu.Unlock()

	cmd, err := m.launch(dataDir, listenPort, apiPort)
	if err != nil {
		return nil, err
	}
	if err := m.waitAPIReady(ctx, cmd, apiPort, 8*time.Second); err != nil {
		return nil, err
	}
	_ = m.refreshLiveStatus(ctx)
	m.emitStatus()
	return NewClient(apiPort, dataDir), nil
}

// SyncDaemonBypass updates network.upstream_proxy on an already-running daemonOnly instance
// when TUN starts or stops so standby Firefox VPN pings/diagnostics stay on the physical layer.
func (m *Manager) SyncDaemonBypass(ctx context.Context, bypassUpstreamURL string) {
	bypassUpstreamURL = strings.TrimSpace(bypassUpstreamURL)

	m.mu.RLock()
	running := m.running
	daemonOnly := m.daemonOnly
	apiPort := m.apiPort
	prev := m.daemonBypassUpstream
	m.mu.RUnlock()
	if !running || !daemonOnly || apiPort <= 0 || prev == bypassUpstreamURL {
		return
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	running = m.running
	daemonOnly = m.daemonOnly
	apiPort = m.apiPort
	prev = m.daemonBypassUpstream
	m.mu.RUnlock()
	if !running || !daemonOnly || apiPort <= 0 || prev == bypassUpstreamURL {
		return
	}

	c := NewClient(apiPort, m.DataDir())
	if c.localToken() == "" {
		return
	}
	sv, err := c.GetSettings(ctx)
	if err != nil {
		return
	}
	ApplyUpstreamProxy(&sv.Config, bypassUpstreamURL)
	if bypassUpstreamURL == "" {
		sv.Config.Network.WarpEnabled = true
	}
	if _, err := c.UpdateSettingsDetail(ctx, sv.Config); err == nil {
		m.mu.Lock()
		m.daemonBypassUpstream = bypassUpstreamURL
		m.mu.Unlock()
		_ = m.refreshLiveStatus(ctx)
		m.emitStatus()
	}
}

// Start configures and runs arman-vpn-core for profile p in Bridge mode.
func (m *Manager) Start(ctx context.Context, p model.Profile, opts RunOptions) error {
	if _, err := os.Stat(m.BinPath()); err != nil {
		return errors.New("arman-vpn-core binary is not installed; install it in the Core tab first")
	}
	dataDir := m.DataDir()
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	if opts.ListenPort <= 0 {
		opts.ListenPort = DefaultListenPort
	}
	if opts.APIPort <= 0 {
		opts.APIPort = opts.ListenPort + DefaultAPIPortOffset
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	cExisting, liveSt := m.probeExistingAPI(ctx, opts.APIPort)

	var existing *DaemonConfig
	if cExisting != nil {
		if sv, err := cExisting.GetSettings(ctx); err == nil {
			existing = &sv.Config
		}
	}
	if existing == nil {
		existing = loadExistingConfig(filepath.Join(dataDir, "config.json"))
	}

	cfg, warnings := BuildDaemonConfig(existing, p, opts)
	for _, w := range warnings {
		m.emitLog("firefoxvpn", "warn", w)
	}

	fc := NormalizeConfig(p)

	// Hot-apply via PUT /api/settings (and explicit SetLocation if selection still differs)
	// whenever an arman-vpn-core instance for this dataDir is already alive on opts.APIPort.
	if cExisting != nil {
		res, err := cExisting.UpdateSettingsDetail(ctx, cfg)
		if err == nil {
			_ = cExisting.SetPower(ctx, true)
			if fc.AccountID != "" {
				_ = cExisting.ActivateAccount(ctx, fc.AccountID)
			}
			if liveAfter, stErr := cExisting.Status(ctx); stErr == nil {
				liveSt = liveAfter
			}
			if cfg.Proxy.Server == "" && !selectionMatches(liveSt, cfg.Proxy) {
				_ = cExisting.SetLocation(ctx, cfg.Proxy.Country)
			} else if !res.ProxyRestarted && !selectionMatches(liveSt, cfg.Proxy) {
				_ = cExisting.RestartProxy(ctx)
			}
			m.mu.Lock()
			m.running = true
			m.daemonOnly = false
			m.daemonBypassUpstream = ""
			m.activeID = p.ID
			m.activeRem = p.Remark
			m.listenPort = opts.ListenPort
			m.apiPort = opts.APIPort
			m.lastError = ""
			m.mu.Unlock()
			waitLoopbackOpen(ctx, opts.ListenPort, 3*time.Second)
			_ = m.refreshLiveStatus(ctx)
			m.emitStatus()
			return nil
		}
	}

	if err := m.writeConfig(dataDir, cfg); err != nil {
		return err
	}

	if err := m.stopLocked(); err != nil {
		return err
	}
	waitLoopbackClosed(ctx, opts.APIPort, 2*time.Second)
	_ = os.Remove(filepath.Join(dataDir, "local-api.token"))

	m.mu.Lock()
	m.daemonOnly = false
	m.daemonBypassUpstream = ""
	m.activeID = p.ID
	m.activeRem = p.Remark
	m.listenPort = opts.ListenPort
	m.apiPort = opts.APIPort
	m.lastError = ""
	m.live = nil
	m.mu.Unlock()

	cmd, err := m.launch(dataDir, opts.ListenPort, opts.APIPort)
	if err != nil {
		return err
	}
	if err := m.waitAPIReady(ctx, cmd, opts.APIPort, 8*time.Second); err != nil {
		return err
	}
	if fc.AccountID != "" {
		c := NewClient(opts.APIPort, dataDir)
		_ = c.ActivateAccount(ctx, fc.AccountID)
	}
	waitLoopbackOpen(ctx, opts.ListenPort, 3*time.Second)
	_ = m.refreshLiveStatus(ctx)
	m.emitStatus()
	return nil
}

func selectionMatches(live *DaemonStatusView, proxy ProxyConfig) bool {
	if live == nil {
		return true
	}
	sel := strings.TrimSpace(live.Selection)
	if strings.TrimSpace(proxy.Server) != "" {
		return strings.EqualFold(sel, strings.TrimSpace(proxy.Server))
	}
	want := strings.TrimSpace(proxy.Country)
	if want == "" {
		return sel == "" || strings.EqualFold(sel, "REC") || strings.EqualFold(sel, "recommended")
	}
	return strings.EqualFold(sel, want)
}

func (m *Manager) probeExistingAPI(ctx context.Context, apiPort int) (*Client, *DaemonStatusView) {
	if apiPort <= 0 {
		return nil, nil
	}
	c := NewClient(apiPort, m.DataDir())
	if c.localToken() == "" {
		return nil, nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	st, err := c.Status(probeCtx)
	if err != nil || st == nil {
		return nil, nil
	}
	if st.DataDir != "" && !strings.EqualFold(filepath.Clean(st.DataDir), filepath.Clean(m.DataDir())) {
		return nil, nil
	}
	return c, st
}

func (m *Manager) writeConfig(dataDir string, cfg DaemonConfig) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dataDir, "config.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		return fmt.Errorf("write firefoxvpn config.json: %w", err)
	}
	m.mu.Lock()
	m.lastCfgPath = cfgPath
	m.mu.Unlock()
	return nil
}

func (m *Manager) launch(dataDir string, listenPort, apiPort int) (*exec.Cmd, error) {
	runCtx, cancel := context.WithCancel(context.Background())
	args := []string{
		"-plain",
		"-data-dir", dataDir,
	}

	cmd := exec.CommandContext(runCtx, m.BinPath(), args...)
	cmd.Dir = dataDir

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		cancel()
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		m.emitLog("firefoxvpn", "error", "failed to start arman-vpn-core: "+err.Error())
		m.emitStatus()
		return nil, fmt.Errorf("start firefoxvpn: %w", err)
	}

	m.mu.Lock()
	m.cmd = cmd
	m.cancelRun = cancel
	m.running = true
	m.stopping = false
	m.lastError = ""
	m.lastStderrErr = ""
	m.pid = cmd.Process.Pid
	m.startedAt = time.Now().UTC()
	m.mu.Unlock()

	m.emitLog("firefoxvpn", "info", fmt.Sprintf("arman-vpn-core started (pid=%d, socks=127.0.0.1:%d, api=127.0.0.1:%d)", cmd.Process.Pid, listenPort, apiPort))
	m.emitStatus()

	go m.pipeOutput(stdout, "info")
	go m.pipeOutput(stderr, "info")
	go m.pollStatusLoop(runCtx, cmd)
	go m.waitProcess(cmd, runCtx, dataDir, listenPort, apiPort)
	return cmd, nil
}

// Stop terminates the running arman-vpn-core subprocess cleanly.
func (m *Manager) Stop() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.stopLocked()
}

func (m *Manager) stopLocked() error {
	m.mu.Lock()
	running := m.running
	cmd := m.cmd
	apiPort := m.apiPort
	if !running && cmd == nil {
		m.live = nil
		m.mu.Unlock()
		return nil
	}
	m.stopping = true
	cancel := m.cancelRun
	m.mu.Unlock()

	if cmd == nil {
		if apiPort > 0 {
			exitCtx, exitCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = NewClient(apiPort, m.DataDir()).ExitApp(exitCtx)
			exitCancel()
			waitLoopbackClosed(context.Background(), apiPort, 2*time.Second)
		}
		m.mu.Lock()
		m.running = false
		m.stopping = false
		m.live = nil
		m.activeID = 0
		m.activeRem = ""
		m.daemonOnly = false
		m.daemonBypassUpstream = ""
		m.pid = 0
		m.mu.Unlock()
		m.emitStatus()
		return nil
	}

	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		for i := 0; i < 30; i++ {
			m.mu.RLock()
			stillRunning := m.running && m.cmd == cmd
			m.mu.RUnlock()
			if !stillRunning {
				close(done)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		close(done)
	}()
	<-done

	m.mu.Lock()
	m.live = nil
	m.activeID = 0
	m.activeRem = ""
	m.daemonOnly = false
	m.daemonBypassUpstream = ""
	m.mu.Unlock()
	m.emitLog("firefoxvpn", "info", "arman-vpn-core stopped")
	m.emitStatus()
	return nil
}

func (m *Manager) waitAPIReady(ctx context.Context, cmd *exec.Cmd, apiPort int, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	c := NewClient(apiPort, m.DataDir())
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		m.mu.RLock()
		running := m.running && (cmd == nil || m.cmd == cmd)
		procErr := m.lastError
		m.mu.RUnlock()
		if !running {
			if procErr != "" {
				return fmt.Errorf("arman-vpn-core exited during startup: %s", procErr)
			}
			return errors.New("arman-vpn-core exited during startup")
		}
		if c.localToken() != "" {
			probeCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
			_, err := c.Status(probeCtx)
			cancel()
			if err == nil {
				return nil
			}
			lastErr = err
		}
		time.Sleep(120 * time.Millisecond)
	}
	if lastErr != nil {
		return fmt.Errorf("timed out waiting for arman-vpn-core API: %w", lastErr)
	}
	return errors.New("timed out waiting for arman-vpn-core local API token")
}

func (m *Manager) refreshLiveStatus(ctx context.Context) error {
	m.mu.RLock()
	running := m.running
	apiPort := m.apiPort
	m.mu.RUnlock()
	if !running || apiPort <= 0 {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c := NewClient(apiPort, m.DataDir())
	st, err := c.Status(probeCtx)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.live = st
	m.mu.Unlock()
	return nil
}

func (m *Manager) pollStatusLoop(ctx context.Context, cmd *exec.Cmd) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	var lastKey string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.RLock()
			same := m.running && m.cmd == cmd
			m.mu.RUnlock()
			if !same {
				return
			}
			if err := m.refreshLiveStatus(ctx); err != nil {
				continue
			}
			snap := m.Status()
			key := fmt.Sprintf("%s|%s|%v|%s|%s|%s|%s|%d|%d|%v|%v|%d",
				snap.Phase, snap.StateCode, snap.Sleeping, snap.CountryCode, snap.Upstream,
				snap.ExitIPv4, snap.ActiveAccountEmail, snap.AccountsReady, len(snap.Notices),
				snap.WarpActive, snap.WarpReady, snap.ActiveAccountRemainingBytes)
			if key != lastKey {
				lastKey = key
				m.emitStatus()
			}
		}
	}
}

func (m *Manager) pipeOutput(r io.Reader, defaultLevel string) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lvl := defaultLevel
		lower := strings.ToLower(line)
		if strings.Contains(lower, " error ") || strings.HasPrefix(lower, "error") || strings.Contains(lower, "failed") {
			lvl = "error"
			m.mu.Lock()
			m.lastStderrErr = line
			m.mu.Unlock()
		} else if strings.Contains(lower, " warn ") || strings.HasPrefix(lower, "warn") {
			lvl = "warn"
		}
		m.emitLog("firefoxvpn", lvl, line)
	}
}

func (m *Manager) waitProcess(cmd *exec.Cmd, runCtx context.Context, dataDir string, listenPort, apiPort int) {
	err := cmd.Wait()
	// Give stdout/stderr pipe goroutines a brief moment to capture the final error line.
	time.Sleep(40 * time.Millisecond)

	m.mu.Lock()
	if m.cmd != cmd {
		m.mu.Unlock()
		return
	}
	wasStopping := m.stopping || runCtx.Err() != nil
	autoRestart := m.autoRestart
	daemonOnly := m.daemonOnly
	ranDuration := time.Since(m.startedAt)
	stderrErr := m.lastStderrErr
	m.running = false
	m.pid = 0
	m.cmd = nil
	if !wasStopping {
		if stderrErr != "" {
			m.lastError = stderrErr
		} else if err != nil {
			m.lastError = err.Error()
		} else {
			m.lastError = "arman-vpn-core exited unexpectedly"
		}
	}
	errMsg := m.lastError
	m.mu.Unlock()

	if !wasStopping {
		m.emitLog("firefoxvpn", "error", "arman-vpn-core exited unexpectedly: "+errMsg)
	}
	m.emitStatus()

	if !wasStopping && autoRestart && !daemonOnly && ranDuration >= 5*time.Second {
		time.Sleep(2 * time.Second)
		m.mu.RLock()
		stillIdle := !m.running && !m.stopping
		m.mu.RUnlock()
		if stillIdle {
			m.emitLog("firefoxvpn", "info", "auto-restarting arman-vpn-core...")
			_, _ = m.launch(dataDir, listenPort, apiPort)
		}
	}
}

func sanitizeDaemonConfig(cfg *DaemonConfig) {
	cfg.Version = ConfigSchemaVersion
	cfg.Routing.Enabled = false
	if strings.TrimSpace(cfg.Routing.Region) == "" {
		cfg.Routing.Region = "ir"
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Routing.GeoSiteURL)), "https://") {
		cfg.Routing.GeoSiteURL = DefaultGeoSiteURL
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Routing.GeoIPURL)), "https://") {
		cfg.Routing.GeoIPURL = DefaultGeoIPURL
	}
	if strings.TrimSpace(cfg.Routing.UpdateInterval) == "" {
		cfg.Routing.UpdateInterval = "240h0m0s"
	}
	if cfg.Routing.Direct == nil {
		cfg.Routing.Direct = []string{}
	}
	if cfg.Routing.Block == nil {
		cfg.Routing.Block = []string{}
	}
	if cfg.Routing.Warp == nil {
		cfg.Routing.Warp = []string{}
	}
	if cfg.Accounts.Order == nil {
		cfg.Accounts.Order = []AccountRef{}
	}
	if cfg.Accounts.SwitchThresholdPercent < 50 || cfg.Accounts.SwitchThresholdPercent > 100 {
		cfg.Accounts.SwitchThresholdPercent = 95
	}
	if len(cfg.DNS.Servers) == 0 {
		cfg.DNS.Servers = append([]string(nil), DefaultDNSServers...)
	}
	if cfg.Tun.Programs == nil {
		cfg.Tun.Programs = []any{}
	}
	cfg.SystemProxy.Mode = "clear"
}

func (m *Manager) emitLog(source, level, message string) {
	if m.onLog != nil {
		m.onLog(source, level, message)
	}
}

func (m *Manager) emitStatus() {
	if m.onStatus != nil {
		m.onStatus(m.Status())
	}
}

func loadExistingConfig(path string) *DaemonConfig {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var cfg DaemonConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil
	}
	return &cfg
}

func waitLoopbackOpen(ctx context.Context, port int, maxWait time.Duration) {
	if port <= 0 {
		return
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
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
		time.Sleep(80 * time.Millisecond)
	}
}

func waitLoopbackClosed(ctx context.Context, port int, maxWait time.Duration) {
	if port <= 0 {
		return
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(60 * time.Millisecond)
	}
}

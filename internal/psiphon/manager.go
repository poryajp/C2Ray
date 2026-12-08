package psiphon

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
	"runtime"
	"strings"
	"sync"
	"time"

	"c2ray/internal/model"
)

// StatusSnapshot describes the live runtime state of the standalone psiphon-tunnel-core subprocess.
type StatusSnapshot struct {
	Installed        bool     `json:"installed"`
	Running          bool     `json:"running"`
	Version          string   `json:"version"`
	PID              int      `json:"pid"`
	Mode             string   `json:"mode,omitempty"` // bridge, standalone
	ListenPort       int      `json:"listen_port"`
	HTTPPort         int      `json:"http_port,omitempty"`
	ActiveProfileID  int64    `json:"active_profile_id"`
	ActiveRemark     string   `json:"active_remark"`
	Stage            string   `json:"stage,omitempty"` // idle, connecting, ready, error
	EgressRegion     string   `json:"egress_region,omitempty"`
	ConnectedServer  string   `json:"connected_server,omitempty"`
	TunnelProtocol   string   `json:"tunnel_protocol,omitempty"`
	TunnelCount      int      `json:"tunnel_count,omitempty"`
	AvailableRegions []string `json:"available_regions,omitempty"`
	UptimeSec        int64    `json:"uptime_sec"`
	LastError        string   `json:"last_error,omitempty"`
}

// Manager owns the active standalone psiphon-tunnel-core subprocess lifecycle.
type Manager struct {
	binDir     string
	psiphonDir string
	tmpDir     string
	log        *slog.Logger

	mu               sync.RWMutex
	cmd              *exec.Cmd
	cancelRun        context.CancelFunc
	running          bool
	stopping         bool
	autoRestart      bool
	pid              int
	mode             string
	listenPort       int
	httpPort         int
	activeID         int64
	activeRemark     string
	stage            string
	egressRegion     string
	connectedServer  string
	tunnelProtocol   string
	tunnelCount      int
	availableRegions []string
	startedAt        time.Time
	lastError        string
	readyCh          chan struct{}
	lastConnectLog   time.Time
	loggedCandidates bool

	onLog    func(source, level, message string)
	onStatus func(StatusSnapshot)
}

type psiphonNotice struct {
	NoticeType string         `json:"noticeType"`
	Data       map[string]any `json:"data"`
}

// NewManager creates a Psiphon subprocess manager.
func NewManager(binDir, psiphonDir, tmpDir string, log *slog.Logger) *Manager {
	return &Manager{
		binDir:      binDir,
		psiphonDir:  psiphonDir,
		tmpDir:      tmpDir,
		log:         log,
		autoRestart: true,
		stage:       "idle",
	}
}

// BinPath returns the absolute path to the managed psiphon-tunnel-core binary.
func (m *Manager) BinPath() string {
	p := filepath.Join(m.binDir, BinaryName())
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// PsiphonDir returns the persistent data/state directory for Psiphon.
func (m *Manager) PsiphonDir() string {
	if abs, err := filepath.Abs(m.psiphonDir); err == nil {
		return abs
	}
	return m.psiphonDir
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

// ActiveSession reports the currently running Psiphon profile ID, SOCKS5 port, and ready state.
func (m *Manager) ActiveSession() (profileID int64, port int, running bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeID, m.listenPort, m.running && m.stage == "ready"
}

// Status returns a snapshot of the Psiphon binary installation and runtime state.
func (m *Manager) Status() StatusSnapshot {
	ver, installed := GetInstalledVersion(context.Background(), m.BinPath())
	m.mu.RLock()
	defer m.mu.RUnlock()

	var uptime int64
	if m.running && !m.startedAt.IsZero() {
		uptime = int64(time.Since(m.startedAt).Seconds())
	}
	var regionsCopy []string
	if len(m.availableRegions) > 0 {
		regionsCopy = append([]string(nil), m.availableRegions...)
	}
	return StatusSnapshot{
		Installed:        installed,
		Running:          m.running,
		Version:          ver,
		PID:              m.pid,
		Mode:             m.mode,
		ListenPort:       m.listenPort,
		HTTPPort:         m.httpPort,
		ActiveProfileID:  m.activeID,
		ActiveRemark:     m.activeRemark,
		Stage:            m.stage,
		EgressRegion:     m.egressRegion,
		ConnectedServer:  m.connectedServer,
		TunnelProtocol:   m.tunnelProtocol,
		TunnelCount:      m.tunnelCount,
		AvailableRegions: regionsCopy,
		UptimeSec:        uptime,
		LastError:        m.lastError,
	}
}

// Start stops any prior Psiphon process and launches psiphon-tunnel-core for p.
func (m *Manager) Start(ctx context.Context, p model.Profile, opts RunOptions) error {
	if _, err := os.Stat(m.BinPath()); err != nil {
		return errors.New("psiphon-tunnel-core binary is not installed; install it in the Core tab first")
	}
	psiDir := m.PsiphonDir()
	if err := os.MkdirAll(psiDir, 0o755); err != nil {
		return err
	}
	if opts.PsiphonDir == "" {
		opts.PsiphonDir = psiDir
	}
	opts.MaterializeFiles = true
	if opts.ListenPort <= 0 {
		opts.ListenPort = DefaultListenPort
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode != "standalone" {
		mode = "bridge"
	}
	opts.Mode = mode

	cfgJSON, entriesPath, warnings, err := BuildConfig(p, opts)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		m.emitLog("psiphon", "warn", w)
	}

	cfgPath := filepath.Join(psiDir, "psiphon.json")
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		return fmt.Errorf("write psiphon config: %w", err)
	}

	if err := m.Stop(); err != nil {
		return err
	}

	effectivePort := opts.ListenPort
	httpPort := 0
	if mode == "standalone" {
		if opts.Inbounds.SocksPort > 0 {
			effectivePort = opts.Inbounds.SocksPort
		}
		httpPort = opts.Inbounds.HTTPPort
	}

	pc := NormalizeConfig(p)
	m.mu.Lock()
	m.activeID = p.ID
	m.activeRemark = p.Remark
	m.mode = mode
	m.listenPort = effectivePort
	m.httpPort = httpPort
	m.stage = "connecting"
	m.egressRegion = pc.Region
	m.connectedServer = ""
	m.tunnelProtocol = ""
	m.tunnelCount = 0
	m.lastError = ""
	m.readyCh = make(chan struct{})
	m.lastConnectLog = time.Time{}
	m.loggedCandidates = false
	m.mu.Unlock()

	if err := m.launch(p, opts, cfgPath, entriesPath, effectivePort); err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(450 * time.Millisecond):
	}

	m.mu.RLock()
	stillRunning := m.running
	lastErr := m.lastError
	m.mu.RUnlock()
	if !stillRunning && lastErr != "" {
		return fmt.Errorf("psiphon exited during startup: %s", lastErr)
	}
	return nil
}

// WaitReady blocks until Psiphon has at least 1 active tunnel and listening SOCKS5 port, or times out.
func (m *Manager) WaitReady(ctx context.Context, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	m.mu.RLock()
	if m.running && m.stage == "ready" && m.listenPort > 0 {
		m.mu.RUnlock()
		return nil
	}
	ch := m.readyCh
	m.mu.RUnlock()

	if ch == nil {
		return errors.New("psiphon is not running")
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	case <-timer.C:
		return fmt.Errorf("timed out waiting %s for psiphon tunnel", timeout)
	}
}

func (m *Manager) launch(p model.Profile, opts RunOptions, cfgPath, entriesPath string, effectivePort int) error {
	runCtx, cancel := context.WithCancel(context.Background())
	args := []string{
		"-config", cfgPath,
		"-dataRootDirectory", m.PsiphonDir(),
	}
	if entriesPath != "" {
		args = append(args, "-serverList", entriesPath)
	}

	cmd := exec.CommandContext(runCtx, m.BinPath(), args...)
	cmd.Dir = m.PsiphonDir()
	if envKey, envVal := detectCAStoreEnv(); envKey != "" {
		cmd.Env = append(os.Environ(), envKey+"="+envVal)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return err
	}

	if err := cmd.Start(); err != nil {
		cancel()
		m.mu.Lock()
		m.lastError = err.Error()
		m.stage = "error"
		m.mu.Unlock()
		m.emitLog("psiphon", "error", "failed to start psiphon-tunnel-core: "+err.Error())
		m.emitStatus()
		return fmt.Errorf("start psiphon: %w", err)
	}

	m.mu.Lock()
	m.cmd = cmd
	m.cancelRun = cancel
	m.running = true
	m.stopping = false
	m.pid = cmd.Process.Pid
	m.startedAt = time.Now().UTC()
	m.stage = "connecting"
	m.mu.Unlock()

	m.emitLog("psiphon", "info", fmt.Sprintf("psiphon started (pid=%d, mode=%s, socks=127.0.0.1:%d, profile=%s)", cmd.Process.Pid, opts.Mode, effectivePort, p.Remark))
	m.emitStatus()

	go m.pipeStdout(stdout)
	go m.pipeNotices(stderr, effectivePort)
	go m.waitProcess(cmd, runCtx, p, opts, cfgPath, entriesPath, effectivePort)
	return nil
}

// Stop terminates the running Psiphon subprocess cleanly.
func (m *Manager) Stop() error {
	m.mu.Lock()
	if !m.running || m.cmd == nil {
		m.stage = "idle"
		m.mu.Unlock()
		return nil
	}
	m.stopping = true
	cancel := m.cancelRun
	cmd := m.cmd
	m.mu.Unlock()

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
	m.stage = "idle"
	m.connectedServer = ""
	m.tunnelProtocol = ""
	m.tunnelCount = 0
	m.mu.Unlock()
	m.emitLog("psiphon", "info", "psiphon stopped")
	m.emitStatus()
	return nil
}

func (m *Manager) pipeStdout(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			m.emitLog("psiphon", "debug", line)
		}
	}
}

func (m *Manager) pipeNotices(r io.Reader, effectivePort int) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 32*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var n psiphonNotice
		if err := json.Unmarshal([]byte(line), &n); err != nil || n.NoticeType == "" {
			m.emitLog("psiphon", "info", line)
			continue
		}
		m.handleNotice(n, effectivePort)
	}
}

func (m *Manager) handleNotice(n psiphonNotice, effectivePort int) {
	switch n.NoticeType {
	case "ListeningSocksProxyPort":
		if pFloat, ok := n.Data["port"].(float64); ok && int(pFloat) > 0 {
			m.mu.Lock()
			m.listenPort = int(pFloat)
			m.mu.Unlock()
			m.emitLog("psiphon", "info", fmt.Sprintf("psiphon SOCKS5 listening on 127.0.0.1:%d", int(pFloat)))
			m.emitStatus()
		}
	case "ListeningHttpProxyPort":
		if pFloat, ok := n.Data["port"].(float64); ok && int(pFloat) > 0 {
			m.mu.Lock()
			m.httpPort = int(pFloat)
			m.mu.Unlock()
			m.emitLog("psiphon", "info", fmt.Sprintf("psiphon HTTP proxy listening on 127.0.0.1:%d", int(pFloat)))
			m.emitStatus()
		}
	case "Tunnels":
		count := 0
		if cFloat, ok := n.Data["count"].(float64); ok {
			count = int(cFloat)
		}
		m.mu.Lock()
		prevCount := m.tunnelCount
		m.tunnelCount = count
		if count > 0 {
			m.stage = "ready"
			if m.readyCh != nil {
				select {
				case <-m.readyCh:
				default:
					if isLoopbackOpen(effectivePort) {
						close(m.readyCh)
					} else {
						ch := m.readyCh
						go func() {
							for i := 0; i < 20; i++ {
								if isLoopbackOpen(effectivePort) {
									m.mu.Lock()
									if m.readyCh == ch {
										select {
										case <-ch:
										default:
											close(ch)
										}
									}
									m.mu.Unlock()
									return
								}
								time.Sleep(100 * time.Millisecond)
							}
						}()
					}
				}
			}
		} else if prevCount > 0 {
			m.stage = "connecting"
		}
		m.mu.Unlock()
		if count > 0 && prevCount == 0 {
			m.emitLog("psiphon", "info", fmt.Sprintf("psiphon tunnel ready (tunnels=%d, socks=127.0.0.1:%d)", count, effectivePort))
		} else if count == 0 && prevCount > 0 {
			m.emitLog("psiphon", "warn", "psiphon lost tunnel; reconnecting...")
		}
		m.emitStatus()
	case "ConnectedServer":
		ip, _ := n.Data["ipAddress"].(string)
		if ip == "" {
			if rawBypass, ok := n.Data["routeBypassIPAddress"].(string); ok && rawBypass != "" {
				ip = strings.ReplaceAll(rawBypass, `\.`, ".")
			}
		}
		diagID, _ := n.Data["diagnosticID"].(string)
		serverLabel := ip
		if serverLabel == "" {
			serverLabel = diagID
		}
		proto, _ := n.Data["protocol"].(string)
		region, _ := n.Data["region"].(string)
		m.mu.Lock()
		if serverLabel != "" {
			m.connectedServer = serverLabel
		}
		if proto != "" {
			m.tunnelProtocol = proto
		}
		if region != "" {
			m.egressRegion = strings.ToUpper(region)
		}
		m.mu.Unlock()
		if serverLabel != "" || proto != "" || region != "" {
			msg := "psiphon connected to server"
			if serverLabel != "" {
				msg += " " + serverLabel
			}
			var details []string
			if proto != "" {
				details = append(details, proto)
			}
			if region != "" {
				details = append(details, "region="+strings.ToUpper(region))
			}
			if len(details) > 0 {
				msg += " (" + strings.Join(details, ", ") + ")"
			}
			m.emitLog("psiphon", "info", msg)
		}
		m.emitStatus()
	case "ConnectedServerRegion":
		if cc, ok := n.Data["serverRegion"].(string); ok && strings.TrimSpace(cc) != "" {
			cc = strings.ToUpper(strings.TrimSpace(cc))
			m.mu.Lock()
			m.egressRegion = cc
			m.mu.Unlock()
			m.emitLog("psiphon", "info", "psiphon egress region: "+cc)
			m.emitStatus()
		}
	case "ActiveTunnel":
		proto, _ := n.Data["protocol"].(string)
		diagID, _ := n.Data["diagnosticID"].(string)
		changed := false
		m.mu.Lock()
		if proto != "" && m.tunnelProtocol == "" {
			m.tunnelProtocol = proto
			changed = true
		}
		if diagID != "" && m.connectedServer == "" {
			m.connectedServer = diagID
			changed = true
		}
		m.mu.Unlock()
		if changed {
			m.emitStatus()
		}
	case "RemoteServerListResourceDownloaded":
		m.emitLog("psiphon", "info", "psiphon downloaded remote server list")
	case "CandidateServers":
		if cFloat, ok := n.Data["count"].(float64); ok && int(cFloat) > 0 {
			m.mu.Lock()
			first := !m.loggedCandidates
			if first {
				m.loggedCandidates = true
			}
			m.mu.Unlock()
			if first {
				m.emitLog("psiphon", "info", fmt.Sprintf("psiphon loaded %d candidate servers", int(cFloat)))
			}
		}
	case "ConnectingServer":
		proto, _ := n.Data["protocol"].(string)
		region, _ := n.Data["region"].(string)
		shouldLog := false
		m.mu.Lock()
		if m.stage != "ready" && time.Since(m.lastConnectLog) >= 3*time.Second {
			m.lastConnectLog = time.Now()
			shouldLog = true
		}
		m.mu.Unlock()
		if shouldLog && proto != "" {
			if region != "" {
				m.emitLog("psiphon", "info", fmt.Sprintf("psiphon connecting via %s (region=%s)...", proto, strings.ToUpper(region)))
			} else {
				m.emitLog("psiphon", "info", fmt.Sprintf("psiphon connecting via %s...", proto))
			}
		}
	case "Info":
		if msg, _ := n.Data["message"].(string); msg != "" {
			if strings.Contains(msg, "fetching common remote server list") ||
				strings.Contains(msg, "cdn fronting scan active") ||
				strings.Contains(msg, "start establishing") {
				m.emitLog("psiphon", "info", msg)
			}
		}
	case "AvailableEgressRegions":
		if rawList, ok := n.Data["regions"].([]any); ok {
			regions := make([]string, 0, len(rawList))
			for _, item := range rawList {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					regions = append(regions, strings.ToUpper(strings.TrimSpace(s)))
				}
			}
			if len(regions) > 0 {
				m.mu.Lock()
				m.availableRegions = regions
				m.mu.Unlock()
				m.emitLog("psiphon", "info", "psiphon available egress regions: "+strings.Join(regions, " "))
				m.emitStatus()
			}
		}
	case "UpstreamProxyError", "SocksProxyPortInUse", "HttpProxyPortInUse", "Exiting":
		msg, _ := n.Data["message"].(string)
		if msg == "" {
			b, _ := json.Marshal(n.Data)
			msg = string(b)
		}
		m.mu.Lock()
		m.lastError = msg
		m.mu.Unlock()
		m.emitLog("psiphon", "error", n.NoticeType+": "+msg)
		m.emitStatus()
	case "Warning", "Alert", "Error", "InternalError":
		msg, _ := n.Data["message"].(string)
		if msg == "" {
			b, _ := json.Marshal(n.Data)
			msg = string(b)
		}
		if isExpectedNonInproxyNoise(msg) {
			return
		}
		lvl := "warn"
		if n.NoticeType == "Error" || n.NoticeType == "InternalError" {
			lvl = "error"
			m.mu.Lock()
			m.lastError = msg
			m.mu.Unlock()
		}
		m.emitLog("psiphon", lvl, msg)
	}
}

func isExpectedNonInproxyNoise(text string) bool {
	return strings.Contains(text, "DSL fetch failed") ||
		strings.Contains(text, "no broker specs") ||
		strings.Contains(text, "tactics request aborted: no capable servers") ||
		strings.Contains(text, "old path does not exist")
}

func isLoopbackOpen(port int) bool {
	if port <= 0 {
		return false
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func detectCAStoreEnv() (string, string) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return "", ""
	}
	if os.Getenv("SSL_CERT_FILE") != "" || os.Getenv("SSL_CERT_DIR") != "" {
		return "", ""
	}
	candidates := []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/cert.pem",
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return "SSL_CERT_FILE", p
		}
	}
	return "", ""
}

func (m *Manager) waitProcess(cmd *exec.Cmd, runCtx context.Context, p model.Profile, opts RunOptions, cfgPath, entriesPath string, effectivePort int) {
	err := cmd.Wait()

	m.mu.Lock()
	if m.cmd != cmd {
		m.mu.Unlock()
		return
	}
	wasStopping := m.stopping || runCtx.Err() != nil
	autoRestart := m.autoRestart
	m.running = false
	m.pid = 0
	m.cmd = nil
	if !wasStopping {
		m.stage = "error"
		if err != nil {
			m.lastError = err.Error()
		} else {
			m.lastError = "psiphon exited unexpectedly"
		}
	}
	m.mu.Unlock()

	if !wasStopping {
		m.emitLog("psiphon", "error", "psiphon process exited unexpectedly: "+m.lastError)
	}
	m.emitStatus()

	if !wasStopping && autoRestart {
		time.Sleep(2 * time.Second)
		m.mu.RLock()
		stillIdle := !m.running && !m.stopping
		m.mu.RUnlock()
		if stillIdle {
			m.emitLog("psiphon", "info", "auto-restarting psiphon...")
			_ = m.launch(p, opts, cfgPath, entriesPath, effectivePort)
		}
	}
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

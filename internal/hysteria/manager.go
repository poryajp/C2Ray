package hysteria

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"c2ray/internal/model"
)

// StatusSnapshot describes the live runtime state of the Hysteria 2 client subprocess.
type StatusSnapshot struct {
	Installed       bool   `json:"installed"`
	Running         bool   `json:"running"`
	Version         string `json:"version"`
	PID             int    `json:"pid"`
	Mode            string `json:"mode,omitempty"` // bridge, standalone
	ListenPort      int    `json:"listen_port"`
	HTTPPort        int    `json:"http_port,omitempty"`
	ActiveProfileID int64  `json:"active_profile_id"`
	ActiveRemark    string `json:"active_remark"`
	Server          string `json:"server,omitempty"`
	Stage           string `json:"stage,omitempty"` // idle, connecting, ready, error
	UDPEnabled      bool   `json:"udp_enabled,omitempty"`
	UptimeSec       int64  `json:"uptime_sec"`
	LastError       string `json:"last_error,omitempty"`
}

// Manager owns the active Hysteria 2 client subprocess lifecycle.
type Manager struct {
	binDir      string
	hysteriaDir string
	tmpDir      string
	log         *slog.Logger

	mu           sync.RWMutex
	cmd          *exec.Cmd
	cancelRun    context.CancelFunc
	running      bool
	stopping     bool
	autoRestart  bool
	pid          int
	mode         string
	listenPort   int
	httpPort     int
	activeID     int64
	activeRemark string
	server       string
	stage        string
	udpEnabled   bool
	startedAt    time.Time
	lastError    string

	onLog    func(source, level, message string)
	onStatus func(StatusSnapshot)
}

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// NewManager creates a Hysteria 2 subprocess manager.
func NewManager(binDir, hysteriaDir, tmpDir string, log *slog.Logger) *Manager {
	return &Manager{
		binDir:      binDir,
		hysteriaDir: hysteriaDir,
		tmpDir:      tmpDir,
		log:         log,
		autoRestart: true,
		stage:       "idle",
	}
}

// BinPath returns the absolute path to the managed hysteria binary.
func (m *Manager) BinPath() string {
	p := filepath.Join(m.binDir, BinaryName())
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// HysteriaDir returns the persistent working/certificate directory for Hysteria 2.
func (m *Manager) HysteriaDir() string {
	if abs, err := filepath.Abs(m.hysteriaDir); err == nil {
		return abs
	}
	return m.hysteriaDir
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

// ActiveSession reports the currently running Hysteria profile ID, SOCKS5 port, and running state.
func (m *Manager) ActiveSession() (profileID int64, port int, running bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeID, m.listenPort, m.running
}

// Status returns a snapshot of the Hysteria 2 binary installation and runtime state.
func (m *Manager) Status() StatusSnapshot {
	ver, installed := GetInstalledVersion(context.Background(), m.BinPath())
	m.mu.RLock()
	defer m.mu.RUnlock()

	var uptime int64
	if m.running && !m.startedAt.IsZero() {
		uptime = int64(time.Since(m.startedAt).Seconds())
	}
	return StatusSnapshot{
		Installed:       installed,
		Running:         m.running,
		Version:         ver,
		PID:             m.pid,
		Mode:            m.mode,
		ListenPort:      m.listenPort,
		HTTPPort:        m.httpPort,
		ActiveProfileID: m.activeID,
		ActiveRemark:    m.activeRemark,
		Server:          m.server,
		Stage:           m.stage,
		UDPEnabled:      m.udpEnabled,
		UptimeSec:       uptime,
		LastError:       m.lastError,
	}
}

func mapLogLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return "debug"
	case "info":
		return "info"
	case "warn", "warning":
		return "warn"
	case "error", "none":
		return "error"
	default:
		return "info"
	}
}

// Start stops any prior Hysteria process and launches a new Hysteria 2 client instance for p.
func (m *Manager) Start(ctx context.Context, p model.Profile, opts RunOptions) error {
	if _, err := os.Stat(m.BinPath()); err != nil {
		return errors.New("hysteria binary is not installed; install it in the Core tab first")
	}
	hyDir := m.HysteriaDir()
	if err := os.MkdirAll(hyDir, 0o755); err != nil {
		return err
	}
	tmpDir := m.tmpDir
	if abs, err := filepath.Abs(tmpDir); err == nil {
		tmpDir = abs
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return err
	}

	opts.HysteriaDir = hyDir
	opts.MaterializeCerts = true
	if opts.Mode == "" {
		if p.Settings.Hysteria != nil && strings.EqualFold(p.Settings.Hysteria.RunMode, "standalone") {
			opts.Mode = "standalone"
		} else {
			opts.Mode = "bridge"
		}
	}
	if opts.Mode == "bridge" && opts.ListenPort <= 0 {
		opts.ListenPort = DefaultListenPort
	}

	yamlStr, warnings, err := BuildYAML(p, opts)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		m.emitLog("hysteria", "warn", w)
	}

	cfgPath := filepath.Join(tmpDir, "hysteria-active.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlStr), 0o600); err != nil {
		return fmt.Errorf("write hysteria config: %w", err)
	}

	if err := m.Stop(); err != nil {
		return err
	}

	socksPort := opts.ListenPort
	httpPort := 0
	if opts.Mode == "standalone" {
		socksPort = opts.Inbounds.SocksPort
		if socksPort <= 0 {
			socksPort = 1088
		}
		httpPort = opts.Inbounds.HTTPPort
		if httpPort <= 0 {
			httpPort = 1089
		}
	}

	args := []string{
		"client",
		"-c", cfgPath,
		"-l", mapLogLevel(opts.LogLevel),
		"-f", "console",
		"--disable-update-check",
	}

	serverLabel := ResolveServerString(p)
	m.mu.Lock()
	m.activeID = p.ID
	m.activeRemark = p.Remark
	m.mode = opts.Mode
	m.listenPort = socksPort
	m.httpPort = httpPort
	m.server = serverLabel
	m.stage = "connecting"
	m.udpEnabled = false
	m.lastError = ""
	m.mu.Unlock()

	if err := m.launch(args, p.ID, p.Remark, opts.Mode, socksPort); err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(500 * time.Millisecond):
	}
	m.mu.RLock()
	stillRunning := m.running
	lastErr := m.lastError
	m.mu.RUnlock()
	if !stillRunning && lastErr != "" {
		return fmt.Errorf("hysteria exited during startup: %s", lastErr)
	}
	return nil
}

func (m *Manager) launch(args []string, profileID int64, remark, mode string, port int) error {
	runCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(runCtx, m.BinPath(), args...)
	cmd.Dir = m.HysteriaDir()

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
		m.emitLog("hysteria", "error", "failed to start hysteria: "+err.Error())
		m.emitStatus()
		return fmt.Errorf("start hysteria: %w", err)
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

	m.emitLog("hysteria", "info", fmt.Sprintf("hysteria started (pid=%d, mode=%s, socks=127.0.0.1:%d, profile=%s)", cmd.Process.Pid, mode, port, remark))
	m.emitStatus()

	go m.pipeOutput(stdout, "info")
	go m.pipeOutput(stderr, "info")
	if port > 0 {
		go m.probeLoopbackReady(runCtx, cmd, port)
	}
	go m.waitProcess(cmd, runCtx, args, profileID, remark, mode, port)
	return nil
}

// Stop terminates the running Hysteria subprocess cleanly.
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
	m.udpEnabled = false
	m.mu.Unlock()
	m.emitLog("hysteria", "info", "hysteria stopped")
	m.emitStatus()
	return nil
}

func (m *Manager) probeLoopbackReady(ctx context.Context, cmd *exec.Cmd, port int) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.RLock()
			same := m.running && m.cmd == cmd
			stage := m.stage
			m.mu.RUnlock()
			if !same || stage == "ready" {
				return
			}
			conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				m.mu.Lock()
				if m.running && m.cmd == cmd && m.stage != "ready" {
					m.stage = "ready"
					m.mu.Unlock()
					m.emitStatus()
					return
				}
				m.mu.Unlock()
				return
			}
		}
	}
}

func (m *Manager) pipeOutput(r io.Reader, defaultLevel string) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(sc.Text(), ""))
		if line == "" {
			continue
		}
		lvl := defaultLevel
		low := strings.ToLower(line)
		switch {
		case strings.Contains(low, "\tfatal\t") || strings.Contains(low, " fatal ") || strings.Contains(low, "\terror\t") || strings.Contains(low, " error ") || strings.HasPrefix(low, "error:"):
			lvl = "error"
		case strings.Contains(low, "\twarn\t") || strings.Contains(low, " warn "):
			lvl = "warn"
		case strings.Contains(low, "\tdebug\t") || strings.Contains(low, " debug "):
			lvl = "debug"
		case strings.Contains(low, "\tinfo\t") || strings.Contains(low, " info "):
			lvl = "info"
		}

		changed := false
		m.mu.Lock()
		if strings.Contains(low, `"udpenabled": true`) || strings.Contains(low, `"udpenabled":true`) {
			if !m.udpEnabled {
				m.udpEnabled = true
				changed = true
			}
		}
		if (strings.Contains(low, "connected to server") || strings.Contains(low, "socks5 server listening")) && m.stage != "ready" {
			m.stage = "ready"
			changed = true
		}
		if lvl == "error" {
			m.lastError = line
		}
		m.mu.Unlock()

		m.emitLog("hysteria", lvl, line)
		if changed {
			m.emitStatus()
		}
	}
}

func (m *Manager) waitProcess(cmd *exec.Cmd, runCtx context.Context, args []string, profileID int64, remark, mode string, port int) {
	err := cmd.Wait()

	m.mu.Lock()
	if m.cmd != cmd {
		m.mu.Unlock()
		return
	}
	wasStopping := m.stopping || runCtx.Err() != nil
	shouldRestart := m.autoRestart && !wasStopping
	m.running = false
	m.pid = 0
	if !wasStopping {
		m.stage = "error"
		if err != nil && m.lastError == "" {
			m.lastError = err.Error()
		}
	} else {
		m.stage = "idle"
	}
	m.mu.Unlock()

	if !wasStopping {
		msg := "hysteria exited unexpectedly"
		if err != nil {
			msg += ": " + err.Error()
		}
		m.emitLog("hysteria", "error", msg)
		if m.log != nil {
			m.log.Warn("hysteria subprocess exited unexpectedly", "err", err)
		}
	}
	m.emitStatus()

	if shouldRestart {
		time.Sleep(3 * time.Second)
		m.mu.RLock()
		stillInactive := !m.running && !m.stopping && m.cmd == cmd
		m.mu.RUnlock()
		if stillInactive {
			m.emitLog("hysteria", "info", "auto-restarting hysteria subprocess...")
			_ = m.launch(args, profileID, remark, mode, port)
		}
	}
}

func (m *Manager) emitLog(source, level, message string) {
	m.mu.RLock()
	cb := m.onLog
	m.mu.RUnlock()
	if cb != nil {
		cb(source, level, message)
	}
}

func (m *Manager) emitStatus() {
	m.mu.RLock()
	cb := m.onStatus
	m.mu.RUnlock()
	if cb != nil {
		cb(m.Status())
	}
}

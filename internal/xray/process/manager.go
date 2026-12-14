package process

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"c2ray/internal/xray/stats"
	"c2ray/internal/xray/updater"
)

// TrafficSample carries live throughput (bytes/sec) and cumulative session bytes.
type TrafficSample struct {
	UplinkBps     int64 `json:"uplink_bps"`
	DownlinkBps   int64 `json:"downlink_bps"`
	TotalUplink   int64 `json:"total_uplink"`
	TotalDownlink int64 `json:"total_downlink"`
	ActiveProfile int64 `json:"active_profile_id"`
}

// StatusSnapshot describes the live state of the Xray subprocess.
type StatusSnapshot struct {
	Installed       bool          `json:"installed"`
	Running         bool          `json:"running"`
	Version         string        `json:"version"`
	Source          string        `json:"source,omitempty"`
	PID             int           `json:"pid"`
	ActiveProfileID int64         `json:"active_profile_id"`
	ActiveRemark    string        `json:"active_remark"`
	UptimeSec       int64         `json:"uptime_sec"`
	LastError       string        `json:"last_error,omitempty"`
	Traffic         TrafficSample `json:"traffic"`
}

// Manager supervises the Xray-core subprocess, config validation, logs, and stats polling.
type Manager struct {
	mu            sync.RWMutex
	binDir        string
	assetsDir     string
	tmpDir        string
	apiPort       int
	autoRestart   bool
	log           *slog.Logger
	ring          *RingBuffer
	conns         *ConnectionRing
	cmd           *exec.Cmd
	cancelRun     context.CancelFunc
	running       bool
	stopping      bool
	pid           int
	startedAt     time.Time
	activeID      int64
	activeRemark  string
	lastError     string
	lastConfig    []byte
	totalUp       int64
	totalDown     int64
	uplinkBps     int64
	downlinkBps   int64
	onLog         func(LogEntry)
	onConn        func(ConnectionEntry)
	onStatus      func(StatusSnapshot)
	onTraffic     func(TrafficSample)
	onDailyTotals func(profileID int64, uplink, downlink int64)
	onAutoRestart func()
}

// NewManager creates a subprocess manager for Xray-core.
func NewManager(binDir, assetsDir, tmpDir string, apiPort int, log *slog.Logger) *Manager {
	if apiPort <= 0 {
		apiPort = 10085
	}
	return &Manager{
		binDir:      binDir,
		assetsDir:   assetsDir,
		tmpDir:      tmpDir,
		apiPort:     apiPort,
		autoRestart: true,
		log:         log,
		ring:        NewRingBuffer(500),
		conns:       NewConnectionRing(200),
	}
}

// SetConnectionCallback wires a live WebSocket callback for parsed Xray accepted connections.
func (m *Manager) SetConnectionCallback(onConn func(ConnectionEntry)) {
	m.mu.Lock()
	m.onConn = onConn
	m.mu.Unlock()
}

// Connections returns recent live connections captured in RAM (newest first).
func (m *Manager) Connections() []ConnectionEntry {
	return m.conns.List()
}

// ClearConnections empties the in-memory connection ring buffer.
func (m *Manager) ClearConnections() {
	m.conns.Clear()
}

// SetCallbacks wires optional event hooks for WebSocket broadcasting and daily traffic accounting.
func (m *Manager) SetCallbacks(
	onLog func(LogEntry),
	onStatus func(StatusSnapshot),
	onTraffic func(TrafficSample),
	onDailyTotals func(profileID int64, uplink, downlink int64),
) {
	m.mu.Lock()
	m.onLog = onLog
	m.onStatus = onStatus
	m.onTraffic = onTraffic
	m.onDailyTotals = onDailyTotals
	m.mu.Unlock()
}

// SetAutoRestart updates whether unexpected Xray exits trigger an automatic restart.
func (m *Manager) SetAutoRestart(enabled bool) {
	m.mu.Lock()
	m.autoRestart = enabled
	m.mu.Unlock()
}

// SetAutoRestartCallback registers a hook invoked after Xray automatically restarts from an unexpected exit.
func (m *Manager) SetAutoRestartCallback(fn func()) {
	m.mu.Lock()
	m.onAutoRestart = fn
	m.mu.Unlock()
}

// APIPort returns the local gRPC StatsService port used by Xray.
func (m *Manager) APIPort() int {
	return m.apiPort
}

// BinPath returns the full absolute path to the managed Xray executable.
func (m *Manager) BinPath() string {
	p := filepath.Join(m.binDir, updater.BinaryName())
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// ValidateConfig checks a generated JSON configuration using `xray run -test`.
func (m *Manager) ValidateConfig(ctx context.Context, configJSON []byte) error {
	binPath := m.BinPath()
	if _, err := os.Stat(binPath); err != nil {
		return fmt.Errorf("xray binary not installed at %s", binPath)
	}
	if err := os.MkdirAll(m.tmpDir, 0o755); err != nil {
		return err
	}
	testPath := filepath.Join(m.tmpDir, fmt.Sprintf("test-%d.json", time.Now().UnixNano()))
	if err := os.WriteFile(testPath, configJSON, 0o600); err != nil {
		return err
	}
	defer os.Remove(testPath)

	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, "run", "-test", "-c", testPath)
	if absBin, err := filepath.Abs(m.binDir); err == nil {
		cmd.Dir = absBin
	}
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+m.assetsDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := formatXrayTestError(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("xray config test failed: %s", msg)
	}
	return nil
}

func formatXrayTestError(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var filtered []string
	errorIdx := -1
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "(Xray, Penetrates Everything.)") ||
			trimmed == "A unified platform for anti-censorship." ||
			strings.Contains(trimmed, "infra/conf/serial: Reading config:") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if errorIdx == -1 && (strings.Contains(lower, "failed to start:") || strings.Contains(lower, "[error]")) {
			errorIdx = len(filtered)
		}
		filtered = append(filtered, trimmed)
	}
	if len(filtered) == 0 {
		return strings.TrimSpace(raw)
	}
	if errorIdx >= 0 {
		filtered = filtered[errorIdx:]
	}
	msg := strings.Join(filtered, " ")
	const maxLen = 500
	if len(msg) > maxLen {
		msg = "..." + msg[len(msg)-maxLen:]
	}
	return msg
}

// Start validates configJSON, stops any previous Xray instance, and launches a fresh subprocess.
func (m *Manager) Start(ctx context.Context, configJSON []byte, profileID int64, remark string) error {
	if err := m.ValidateConfig(ctx, configJSON); err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		m.AppendLog("c2ray", "error", err.Error())
		m.emitStatus()
		return err
	}

	if err := m.Stop(); err != nil {
		return err
	}

	if err := os.MkdirAll(m.tmpDir, 0o755); err != nil {
		return err
	}
	cfgPath := filepath.Join(m.tmpDir, "config.json")
	if err := os.WriteFile(cfgPath, configJSON, 0o600); err != nil {
		return fmt.Errorf("write xray config: %w", err)
	}

	m.mu.Lock()
	m.lastConfig = append([]byte(nil), configJSON...)
	m.activeID = profileID
	m.activeRemark = remark
	m.lastError = ""
	m.mu.Unlock()

	return m.launch(cfgPath, profileID, remark)
}

func (m *Manager) launch(cfgPath string, profileID int64, remark string) error {
	binPath := m.BinPath()
	runCtx, cancel := context.WithCancel(context.Background())

	cmd := exec.CommandContext(runCtx, binPath, "run", "-c", cfgPath)
	if absBin, err := filepath.Abs(m.binDir); err == nil {
		cmd.Dir = absBin
	}
	configureCmdForGracefulStop(cmd)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+m.assetsDir)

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
		m.mu.Unlock()
		m.AppendLog("c2ray", "error", "failed to start xray: "+err.Error())
		m.emitStatus()
		return fmt.Errorf("start xray: %w", err)
	}

	m.mu.Lock()
	m.cmd = cmd
	m.cancelRun = cancel
	m.running = true
	m.stopping = false
	m.pid = cmd.Process.Pid
	m.startedAt = time.Now().UTC()
	m.uplinkBps = 0
	m.downlinkBps = 0
	m.mu.Unlock()

	m.AppendLog("c2ray", "info", fmt.Sprintf("xray started (pid=%d, profile=%s)", cmd.Process.Pid, remark))
	m.emitStatus()

	go m.pipeLogs(stdout, "info")
	go m.pipeLogs(stderr, "warn")
	go m.pollStatsLoop(runCtx, profileID)
	go m.waitProcess(cmd, runCtx, cfgPath, profileID, remark)

	return nil
}

// Stop terminates the running Xray subprocess cleanly.
func (m *Manager) Stop() error {
	m.mu.Lock()
	if !m.running || m.cmd == nil {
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
		// Wait briefly for graceful TUN/WFP teardown before forcing process kill.
		for i := 0; i < 40; i++ {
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

	m.AppendLog("c2ray", "info", "xray stopped")
	return nil
}

// Restart restarts the currently loaded Xray configuration.
func (m *Manager) Restart(ctx context.Context) error {
	m.mu.RLock()
	cfg := append([]byte(nil), m.lastConfig...)
	id := m.activeID
	remark := m.activeRemark
	m.mu.RUnlock()

	if len(cfg) == 0 {
		return errors.New("no active configuration loaded to restart")
	}
	return m.Start(ctx, cfg, id, remark)
}

// Status returns a snapshot of the Xray runtime state and live traffic.
func (m *Manager) Status() StatusSnapshot {
	ver, installed := updater.GetInstalledVersion(context.Background(), m.BinPath())
	var src string
	if installed {
		src = updater.GetInstalledSource(m.binDir)
	}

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
		Source:          src,
		PID:             m.pid,
		ActiveProfileID: m.activeID,
		ActiveRemark:    m.activeRemark,
		UptimeSec:       uptime,
		LastError:       m.lastError,
		Traffic: TrafficSample{
			UplinkBps:     m.uplinkBps,
			DownlinkBps:   m.downlinkBps,
			TotalUplink:   m.totalUp,
			TotalDownlink: m.totalDown,
			ActiveProfile: m.activeID,
		},
	}
}

// Logs returns all buffered log entries.
func (m *Manager) Logs() []LogEntry {
	return m.ring.List()
}

// ClearLogs resets the in-memory log buffer.
func (m *Manager) ClearLogs() {
	m.ring.Clear()
}

// AppendLog writes a log entry into the ring buffer and broadcasts it.
func (m *Manager) AppendLog(source, level, message string) {
	entry := m.ring.Append(source, level, message)
	m.mu.RLock()
	cb := m.onLog
	m.mu.RUnlock()
	if cb != nil {
		cb(entry)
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

func (m *Manager) pipeLogs(r io.Reader, defaultLevel string) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lvl := defaultLevel
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "[error]") || strings.Contains(lower, "failed"):
			lvl = "error"
		case strings.Contains(lower, "[warning]") || strings.Contains(lower, "[warn]"):
			lvl = "warn"
		case strings.Contains(lower, "[debug]"):
			lvl = "debug"
		case strings.Contains(lower, "[info]"):
			lvl = "info"
		}
		if IsInternalAPIAccessLine(line) {
			continue
		}
		if conn, ok := ParseAccessLogLine(line); ok {
			recorded := m.conns.Append(conn)
			m.mu.RLock()
			connCB := m.onConn
			m.mu.RUnlock()
			if connCB != nil {
				connCB(recorded)
			}
		}
		m.AppendLog("xray", lvl, line)
	}
}

func (m *Manager) pollStatsLoop(ctx context.Context, profileID int64) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	addr := fmt.Sprintf("127.0.0.1:%d", m.apiPort)
	var accumUp, accumDown int64
	ticks := 0

	for {
		select {
		case <-ctx.Done():
			if (accumUp > 0 || accumDown > 0) && m.onDailyTotals != nil {
				m.onDailyTotals(profileID, accumUp, accumDown)
			}
			return
		case <-ticker.C:
			delta, err := stats.QueryTraffic(ctx, addr, true)
			if err != nil {
				continue
			}

			m.mu.Lock()
			m.uplinkBps = delta.Uplink
			m.downlinkBps = delta.Downlink
			m.totalUp += delta.Uplink
			m.totalDown += delta.Downlink
			sample := TrafficSample{
				UplinkBps:     m.uplinkBps,
				DownlinkBps:   m.downlinkBps,
				TotalUplink:   m.totalUp,
				TotalDownlink: m.totalDown,
				ActiveProfile: profileID,
			}
			cb := m.onTraffic
			dailyCB := m.onDailyTotals
			m.mu.Unlock()

			if cb != nil {
				cb(sample)
			}

			accumUp += delta.Uplink
			accumDown += delta.Downlink
			ticks++
			if ticks >= 15 && (accumUp > 0 || accumDown > 0) {
				if dailyCB != nil {
					dailyCB(profileID, accumUp, accumDown)
				}
				accumUp = 0
				accumDown = 0
				ticks = 0
			}
		}
	}
}

func (m *Manager) waitProcess(cmd *exec.Cmd, runCtx context.Context, cfgPath string, profileID int64, remark string) {
	err := cmd.Wait()

	m.mu.Lock()
	// Ignore if another instance replaced this one.
	if m.cmd != cmd {
		m.mu.Unlock()
		return
	}
	wasStopping := m.stopping || runCtx.Err() != nil
	shouldRestart := m.autoRestart && !wasStopping
	m.running = false
	m.pid = 0
	m.uplinkBps = 0
	m.downlinkBps = 0
	if err != nil && !wasStopping {
		m.lastError = err.Error()
	}
	m.mu.Unlock()

	if err != nil && !wasStopping {
		m.AppendLog("c2ray", "error", "xray exited unexpectedly: "+err.Error())
		if m.log != nil {
			m.log.Warn("xray subprocess exited unexpectedly", "err", err)
		}
	}
	m.emitStatus()

	if shouldRestart {
		time.Sleep(2 * time.Second)
		m.mu.RLock()
		stillInactive := !m.running && !m.stopping && m.cmd == cmd
		cb := m.onAutoRestart
		m.mu.RUnlock()
		if stillInactive {
			m.AppendLog("c2ray", "info", "auto-restarting xray subprocess...")
			if err := m.launch(cfgPath, profileID, remark); err == nil && cb != nil {
				go cb()
			}
		}
	}
}

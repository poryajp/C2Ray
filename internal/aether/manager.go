package aether

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"c2ray/internal/model"
)

// StatusSnapshot describes the live runtime state of the companion Aether engine.
type StatusSnapshot struct {
	Installed        bool     `json:"installed"`
	Running          bool     `json:"running"`
	Version          string   `json:"version"`
	PID              int      `json:"pid"`
	ListenPort       int      `json:"listen_port"`
	ActiveProfileID  int64    `json:"active_profile_id"`
	ActiveRemark     string   `json:"active_remark"`
	Protocol         string   `json:"protocol,omitempty"`
	Stage            string   `json:"stage,omitempty"` // idle, connecting, scanning, ready, error
	Endpoint         string   `json:"endpoint,omitempty"`
	InnerEndpoint    string   `json:"inner_endpoint,omitempty"`
	ExitCountry      string   `json:"exit_country,omitempty"`
	HandshakeVia     string   `json:"handshake_via,omitempty"`
	NAT64            string   `json:"nat64,omitempty"`
	PsiphonMode      string   `json:"psiphon_mode,omitempty"`
	AvailableRegions []string `json:"available_regions,omitempty"`
	UptimeSec        int64    `json:"uptime_sec"`
	LastError        string   `json:"last_error,omitempty"`
}

// Manager owns the active companion Aether subprocess lifecycle.
type Manager struct {
	binDir    string
	aetherDir string
	tmpDir    string
	log       *slog.Logger

	mu               sync.RWMutex
	cmd              *exec.Cmd
	cancelRun        context.CancelFunc
	running          bool
	stopping         bool
	autoRestart      bool
	pid              int
	listenPort       int
	activeID         int64
	activeRemark     string
	protocol         string
	stage            string
	endpoint         string
	innerEP          string
	exitCountry      string
	handshakeVia     string
	nat64            string
	psiphonMode      string
	availableRegions []string
	startedAt        time.Time
	lastError        string
	lastProfile      *model.Profile
	lastOpts         RunOptions

	onLog    func(source, level, message string)
	onStatus func(StatusSnapshot)
}

var (
	socksReadyRe     = regexp.MustCompile(`(?i)socks5.*listening|proxy listening|listening on|psiphon is ready`)
	exitAcceptedCCRe = regexp.MustCompile(`exit location\s+(\S+)\s+accepted`)
	exitSummaryCCRe  = regexp.MustCompile(`(?i)\bexit:\s+[^,]+,\s+([A-Z]{2})\b`)
	psiRegionsRe     = regexp.MustCompile(`(?i)psiphon can leave from:\s*(.+)$`)
	goolNAT64Re      = regexp.MustCompile(`through the NAT64 (\S+(?: \([A-Z]{2}\))?)`)
)

// NewManager creates an Aether subprocess manager.
func NewManager(binDir, aetherDir, tmpDir string, log *slog.Logger) *Manager {
	return &Manager{
		binDir:      binDir,
		aetherDir:   aetherDir,
		tmpDir:      tmpDir,
		log:         log,
		autoRestart: true,
		stage:       "idle",
	}
}

// BinPath returns the full path to the managed aether binary.
func (m *Manager) BinPath() string {
	p := filepath.Join(m.binDir, BinaryName())
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// AetherDir returns the persistent identity folder for Aether.
func (m *Manager) AetherDir() string {
	if abs, err := filepath.Abs(m.aetherDir); err == nil {
		return abs
	}
	return m.aetherDir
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

// ActiveSession reports the currently running Aether profile ID, effective SOCKS5 port, and running state.
// When Psiphon is running in chain mode (--psiphon), the effective SOCKS5 port is the Psiphon bind port (listenPort+1).
func (m *Manager) ActiveSession() (profileID int64, port int, running bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	effectivePort := m.listenPort
	if m.psiphonMode == "chain" && m.listenPort > 0 {
		effectivePort = m.listenPort + 1
	}
	return m.activeID, effectivePort, m.running
}

// Status returns a snapshot of the Aether binary installation and runtime state.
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
		ListenPort:       m.listenPort,
		ActiveProfileID:  m.activeID,
		ActiveRemark:     m.activeRemark,
		Protocol:         m.protocol,
		Stage:            m.stage,
		Endpoint:         m.endpoint,
		InnerEndpoint:    m.innerEP,
		ExitCountry:      m.exitCountry,
		HandshakeVia:     m.handshakeVia,
		NAT64:            m.nat64,
		PsiphonMode:      m.psiphonMode,
		AvailableRegions: regionsCopy,
		UptimeSec:        uptime,
		LastError:        m.lastError,
	}
}

func maskHandshakeVia(raw string) string {
	kind, norm := HandshakeViaKind(raw)
	switch kind {
	case "region":
		return norm
	case "proxy":
		if u, err := url.Parse(norm); err == nil {
			u.User = nil
			return u.String()
		}
	}
	return ""
}

// Start stops any prior Aether process and launches a new Aether instance for p.
func (m *Manager) Start(ctx context.Context, p model.Profile, opts RunOptions) error {
	if _, err := os.Stat(m.BinPath()); err != nil {
		return errors.New("aether binary is not installed; install it in the Core tab first")
	}
	aetherDir := m.AetherDir()
	if err := os.MkdirAll(aetherDir, 0o755); err != nil {
		return err
	}
	if opts.ConfigPath == "" {
		opts.ConfigPath = filepath.Join(aetherDir, BaseConfigFile)
	} else if abs, err := filepath.Abs(opts.ConfigPath); err == nil {
		opts.ConfigPath = abs
	}
	if opts.ListenPort <= 0 {
		opts.ListenPort = DefaultListenPort
	}

	ac := NormalizeConfig(p)
	if NeedsPsiphon(ac) && ac.Psiphon != nil {
		if raw := strings.TrimSpace(ac.Psiphon.CustomConfigJSON); raw != "" {
			cfgPath := filepath.Join(aetherDir, "aether-psiphon-overlay.json")
			if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
				return fmt.Errorf("write aether psiphon overlay: %w", err)
			}
			opts.PsiphonConfigPath = cfgPath
		}
		if entries := strings.TrimSpace(ac.Psiphon.ServerEntries); entries != "" {
			entriesPath := filepath.Join(aetherDir, "aether-psiphon-entries.txt")
			if err := os.WriteFile(entriesPath, []byte(entries+"\n"), 0o600); err != nil {
				return fmt.Errorf("write aether psiphon entries: %w", err)
			}
			opts.PsiphonServerEntriesPath = entriesPath
		}
	}

	args, err := BuildArgs(p, opts)
	if err != nil {
		return err
	}

	if err := m.Stop(); err != nil {
		return err
	}

	pCopy := p
	m.mu.Lock()
	m.lastProfile = &pCopy
	m.lastOpts = opts
	m.activeID = p.ID
	m.activeRemark = p.Remark
	m.protocol = ac.Protocol
	m.listenPort = opts.ListenPort
	m.stage = "connecting"
	m.endpoint = ""
	m.innerEP = ""
	m.exitCountry = ""
	m.handshakeVia = maskHandshakeVia(ac.HandshakeVia)
	m.nat64 = ""
	m.psiphonMode = ac.PsiphonMode
	m.availableRegions = nil
	m.lastError = ""
	m.mu.Unlock()

	if err := m.launch(args, p.ID, p.Remark, ac.Protocol, opts.ListenPort); err != nil {
		return err
	}

	// Wait briefly to catch immediate CLI/config startup errors while keeping scans non-blocking.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(600 * time.Millisecond):
	}
	m.mu.RLock()
	stillRunning := m.running
	lastErr := m.lastError
	m.mu.RUnlock()
	if !stillRunning && lastErr != "" {
		return fmt.Errorf("aether exited during startup: %s", lastErr)
	}
	return nil
}

func (m *Manager) launch(args []string, profileID int64, remark, protocol string, port int) error {
	runCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(runCtx, m.BinPath(), args...)
	cmd.Dir = m.AetherDir()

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
		m.emitLog("aether", "error", "failed to start aether: "+err.Error())
		m.emitStatus()
		return fmt.Errorf("start aether: %w", err)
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

	m.emitLog("aether", "info", fmt.Sprintf("aether started (pid=%d, proto=%s, socks=127.0.0.1:%d, profile=%s)", cmd.Process.Pid, protocol, port, remark))
	m.emitStatus()

	go m.pipeOutput(stdout, "info", protocol)
	go m.pipeOutput(stderr, "warn", protocol)
	go m.probeLoopbackReady(runCtx, cmd, port)
	go m.waitProcess(cmd, runCtx, args, profileID, remark, protocol, port)
	return nil
}

// Stop terminates the running Aether subprocess cleanly.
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
	m.endpoint = ""
	m.innerEP = ""
	m.exitCountry = ""
	m.handshakeVia = ""
	m.nat64 = ""
	m.mu.Unlock()
	m.emitLog("aether", "info", "aether stopped")
	m.emitStatus()
	return nil
}

// ProbeSOCKS5Ready verifies that a local SOCKS5 listener completes a 3-byte NO-AUTH greeting,
// avoiding false positives on Aether v2.5.0 pre-bound listeners before tunnel readiness.
func ProbeSOCKS5Ready(addr string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 400 * time.Millisecond
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return false
	}
	return resp[0] == 0x05 && resp[1] == 0x00
}

func (m *Manager) probeLoopbackReady(ctx context.Context, cmd *exec.Cmd, port int) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ticker := time.NewTicker(600 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.RLock()
			same := m.running && m.cmd == cmd
			stage := m.stage
			psiMode := m.psiphonMode
			m.mu.RUnlock()
			if !same || stage == "ready" || psiMode != "" {
				return
			}
			if ProbeSOCKS5Ready(addr, 450*time.Millisecond) {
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

func (m *Manager) pipeOutput(r io.Reader, defaultLevel, protocol string) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lvl := defaultLevel
		low := strings.ToLower(line)
		switch {
		case strings.Contains(low, " error ") || strings.Contains(low, "[error]") || strings.HasPrefix(low, "error:"):
			lvl = "error"
		case strings.Contains(low, " warn ") || strings.Contains(low, "[warn"):
			lvl = "warn"
		case strings.Contains(low, " debug ") || strings.Contains(low, "[debug]"):
			lvl = "debug"
		case strings.Contains(low, " info ") || strings.Contains(low, "[info]"):
			lvl = "info"
		}

		changed := false
		m.mu.Lock()
		if res, ok := ParseScanLine(protocol, line); ok {
			if res.Endpoint != "" && m.endpoint != res.Endpoint {
				m.endpoint = res.Endpoint
				changed = true
			}
			if res.InnerEndpoint != "" && m.innerEP != res.InnerEndpoint {
				m.innerEP = res.InnerEndpoint
				changed = true
			}
		}
		if match := exitAcceptedCCRe.FindStringSubmatch(line); len(match) == 2 {
			if m.exitCountry != match[1] {
				m.exitCountry = match[1]
				changed = true
			}
		} else if match := exitSummaryCCRe.FindStringSubmatch(line); len(match) == 2 {
			cc := strings.ToUpper(match[1])
			if m.exitCountry != cc {
				m.exitCountry = cc
				changed = true
			}
		}
		if match := psiRegionsRe.FindStringSubmatch(line); len(match) == 2 {
			fields := strings.Fields(match[1])
			if len(fields) > 0 {
				m.availableRegions = fields
				changed = true
			}
		}
		if match := goolNAT64Re.FindStringSubmatch(line); len(match) == 2 {
			if m.nat64 != match[1] {
				m.nat64 = match[1]
				changed = true
			}
		}
		if (strings.Contains(low, "[handoff] starting psiphon") || strings.Contains(low, "handshake through")) && m.stage != "ready" {
			if m.stage != "connecting" {
				m.stage = "connecting"
				changed = true
			}
		}
		if (strings.Contains(low, "scanning") || strings.Contains(low, "scan mode=") || strings.Contains(low, "hunting for")) && m.stage == "connecting" {
			m.stage = "scanning"
			changed = true
		}
		if socksReadyRe.MatchString(line) && m.stage != "ready" {
			m.stage = "ready"
			changed = true
		}
		if lvl == "error" {
			m.lastError = line
		}
		m.mu.Unlock()

		m.emitLog("aether", lvl, line)
		if changed {
			m.emitStatus()
		}
	}
}

func (m *Manager) waitProcess(cmd *exec.Cmd, runCtx context.Context, args []string, profileID int64, remark, protocol string, port int) {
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
		msg := "aether exited unexpectedly"
		if err != nil {
			msg += ": " + err.Error()
		}
		m.emitLog("aether", "error", msg)
		if m.log != nil {
			m.log.Warn("aether subprocess exited unexpectedly", "err", err)
		}
	}
	m.emitStatus()

	if shouldRestart {
		time.Sleep(3 * time.Second)
		m.mu.RLock()
		stillInactive := !m.running && !m.stopping && m.cmd == cmd
		m.mu.RUnlock()
		if stillInactive {
			m.emitLog("aether", "info", "auto-restarting aether subprocess...")
			_ = m.launch(args, profileID, remark, protocol, port)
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

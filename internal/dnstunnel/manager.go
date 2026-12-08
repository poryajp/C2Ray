package dnstunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"c2ray/internal/model"
)

// EngineInfo reports installation status for a single DNS tunnel engine.
type EngineInfo struct {
	Engine    string `json:"engine"`
	Installed bool   `json:"installed"`
	Native    bool   `json:"native"`
	Version   string `json:"version"`
	BinPath   string `json:"bin_path,omitempty"`
}

// PathStat describes live resolver path telemetry.
type PathStat struct {
	Resolver    string  `json:"resolver"`
	Transport   string  `json:"transport"`
	Verified    bool    `json:"verified"`
	Suspended   bool    `json:"suspended"`
	RTTMs       int     `json:"rtt_ms"`
	LossRate    float64 `json:"loss_rate"`
	QNameBudget int     `json:"qname_budget,omitempty"`
	CWnd        int     `json:"cwnd,omitempty"`
}

// StatusSnapshot describes the live runtime state of the DNS tunnel subsystem.
type StatusSnapshot struct {
	Running         bool                  `json:"running"`
	ActiveEngine    string                `json:"active_engine,omitempty"`
	ActiveMode      string                `json:"active_mode,omitempty"` // normal, cottenmax, native
	PID             int                   `json:"pid,omitempty"`
	ListenPort      int                   `json:"listen_port"`
	ActiveProfileID int64                 `json:"active_profile_id"`
	ActiveRemark    string                `json:"active_remark,omitempty"`
	Stage           string                `json:"stage"` // idle, starting, scanning, authenticating, ready, error
	ReadinessPct    int                   `json:"readiness_pct"`
	HealthyPaths    int                   `json:"healthy_paths"`
	TotalPaths      int                   `json:"total_paths"`
	Paths           []PathStat            `json:"paths,omitempty"`
	UptimeSec       int64                 `json:"uptime_sec"`
	LastError       string                `json:"last_error,omitempty"`
	Engines         map[string]EngineInfo `json:"engines"`
}

// RunOptions configures how a DNS tunnel session is started.
type RunOptions struct {
	ListenPort int
	LogLevel   string
	SOMark     int
}

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// Manager owns the active DNS tunnel engine (native Soar or external binary subprocess).
type Manager struct {
	binDir string
	dnsDir string
	tmpDir string
	log    *slog.Logger

	mu           sync.RWMutex
	cmd          *exec.Cmd
	soarRun      *soarRunner
	cancelRun    context.CancelFunc
	running      bool
	stopping     bool
	autoRestart  bool
	activeEngine string
	activeMode   string
	pid          int
	listenPort   int
	activeID     int64
	activeRemark string
	stage        string
	readinessPct int
	healthyPaths int
	totalPaths   int
	paths        []PathStat
	startedAt    time.Time
	lastError    string

	onLog    func(source, level, message string)
	onStatus func(StatusSnapshot)
}

// NewManager creates a DNS tunnel manager.
func NewManager(binDir, dnsDir, tmpDir string, log *slog.Logger) *Manager {
	return &Manager{
		binDir:      binDir,
		dnsDir:      dnsDir,
		tmpDir:      tmpDir,
		log:         log,
		autoRestart: true,
		stage:       "idle",
	}
}

// BinPath returns the absolute path for an external DNS tunnel binary.
func (m *Manager) BinPath(engine string) string {
	bin := BinaryName(engine)
	if bin == "" {
		return ""
	}
	p := filepath.Join(m.binDir, bin)
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// DNSDir returns the persistent working directory for DNS tunnel configs and caches.
func (m *Manager) DNSDir() string {
	if abs, err := filepath.Abs(m.dnsDir); err == nil {
		return abs
	}
	return m.dnsDir
}

// IsEngineInstalled reports whether the given engine is ready to run.
func (m *Manager) IsEngineInstalled(engine string) bool {
	norm := NormalizeEngine(engine)
	if norm == EngineSoar {
		return true
	}
	info, err := os.Stat(m.BinPath(norm))
	return err == nil && !info.IsDir()
}

// SetCallbacks wires log and status notifications to the parent server.
func (m *Manager) SetCallbacks(onLog func(source, level, message string), onStatus func(StatusSnapshot)) {
	m.mu.Lock()
	m.onLog = onLog
	m.onStatus = onStatus
	m.mu.Unlock()
}

// SetAutoRestart controls whether unexpected subprocess exits trigger automatic restart.
func (m *Manager) SetAutoRestart(enabled bool) {
	m.mu.Lock()
	m.autoRestart = enabled
	m.mu.Unlock()
}

// ActiveSession reports the currently running DNS tunnel profile ID, SOCKS5 port, and running state.
func (m *Manager) ActiveSession() (profileID int64, port int, running bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeID, m.listenPort, m.running
}

// Status returns a snapshot of all engines and the active DNS tunnel session.
func (m *Manager) Status() StatusSnapshot {
	engines := make(map[string]EngineInfo, 4)
	for _, id := range AllEngineIDs() {
		meta, _ := GetEngineMeta(id)
		bp := m.BinPath(id)
		ver, ok := GetInstalledVersion(context.Background(), id, bp)
		engines[id] = EngineInfo{
			Engine:    id,
			Installed: ok,
			Native:    meta.Native,
			Version:   ver,
			BinPath:   bp,
		}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	var uptime int64
	if m.running && !m.startedAt.IsZero() {
		uptime = int64(time.Since(m.startedAt).Seconds())
	}
	pathsCopy := make([]PathStat, len(m.paths))
	copy(pathsCopy, m.paths)

	return StatusSnapshot{
		Running:         m.running,
		ActiveEngine:    m.activeEngine,
		ActiveMode:      m.activeMode,
		PID:             m.pid,
		ListenPort:      m.listenPort,
		ActiveProfileID: m.activeID,
		ActiveRemark:    m.activeRemark,
		Stage:           m.stage,
		ReadinessPct:    m.readinessPct,
		HealthyPaths:    m.healthyPaths,
		TotalPaths:      m.totalPaths,
		Paths:           pathsCopy,
		UptimeSec:       uptime,
		LastError:       m.lastError,
		Engines:         engines,
	}
}

// Start launches the configured DNS tunnel engine for the given profile.
func (m *Manager) Start(ctx context.Context, p model.Profile, opts RunOptions) error {
	if p.Settings.DNSTunnel == nil {
		return fmt.Errorf("profile %q has no dnstunnel settings", p.Remark)
	}
	if err := m.Stop(); err != nil {
		return err
	}

	engine := NormalizeEngine(p.Settings.DNSTunnel.Engine)
	if !m.IsEngineInstalled(engine) {
		return fmt.Errorf("%s binary is not installed; install or upload it in the Core tab first", engine)
	}

	port := opts.ListenPort
	if port <= 0 {
		port = DefaultListenPort
	}

	mode := "normal"
	if engine == EngineSoar {
		mode = "native"
	} else if engine == EngineCottenDNS && p.Settings.DNSTunnel.Cotten != nil &&
		strings.EqualFold(p.Settings.DNSTunnel.Cotten.TunnelMode, "cottenmax") {
		mode = "cottenmax"
	}

	if engine == EngineSoar {
		return m.startNativeSoar(ctx, p, port, mode, opts)
	}
	return m.startExternalBinary(ctx, p, engine, port, mode, opts)
}

func (m *Manager) startNativeSoar(_ context.Context, p model.Profile, port int, mode string, opts RunOptions) error {
	dnsDir := m.DNSDir()
	if err := os.MkdirAll(dnsDir, 0o755); err != nil {
		return err
	}

	sr, err := startSoarRunner(context.Background(), p, port, dnsDir, opts.SOMark, m.log, func(established bool, paths []PathStat) {
		healthy := 0
		for _, ps := range paths {
			if ps.Verified && !ps.Suspended {
				healthy++
			}
		}
		m.mu.Lock()
		if !m.running {
			m.mu.Unlock()
			return
		}
		m.paths = paths
		m.totalPaths = len(paths)
		m.healthyPaths = healthy
		if established {
			m.stage = "ready"
			m.readinessPct = 100
		} else if len(paths) > 0 {
			m.stage = "scanning"
			m.readinessPct = 40
		} else {
			m.stage = "starting"
			m.readinessPct = 15
		}
		m.mu.Unlock()
		m.emitStatus()
	})
	if err != nil {
		m.mu.Lock()
		m.stage = "error"
		m.lastError = err.Error()
		m.mu.Unlock()
		m.emitStatus()
		return err
	}

	m.mu.Lock()
	m.soarRun = sr
	m.running = true
	m.stopping = false
	m.activeEngine = EngineSoar
	m.activeMode = mode
	m.pid = os.Getpid()
	m.listenPort = port
	m.activeID = p.ID
	m.activeRemark = p.Remark
	m.stage = "starting"
	m.readinessPct = 15
	m.healthyPaths = 0
	m.totalPaths = 0
	m.paths = nil
	m.startedAt = time.Now()
	m.lastError = ""
	m.mu.Unlock()

	m.emitLog(EngineSoar, "info", fmt.Sprintf("started native Soar bridge on 127.0.0.1:%d (%s)", port, p.Remark))
	m.emitStatus()

	if p.Settings.DNSTunnel.TrafficWarmup {
		go m.runTrafficWarmup(port)
	}
	return nil
}

func (m *Manager) startExternalBinary(ctx context.Context, p model.Profile, engine string, port int, mode string, opts RunOptions) error {
	runDir := filepath.Join(m.DNSDir(), "run", engine)
	if abs, err := filepath.Abs(runDir); err == nil {
		runDir = abs
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return fmt.Errorf("create dnstunnel run dir: %w", err)
	}

	rendered, err := RenderConfig(p, port, runDir, opts.LogLevel)
	if err != nil {
		return err
	}

	cfgPath := filepath.Join(runDir, "client_config.toml")
	resPath := filepath.Join(runDir, "client_resolvers.txt")
	if err := os.WriteFile(cfgPath, []byte(rendered.Config), 0o600); err != nil {
		return fmt.Errorf("write client_config.toml: %w", err)
	}
	if err := os.WriteFile(resPath, []byte(rendered.Resolvers), 0o600); err != nil {
		return fmt.Errorf("write client_resolvers.txt: %w", err)
	}

	binPath := m.BinPath(engine)
	runCtx, cancelRun := context.WithCancel(context.Background())

	m.mu.Lock()
	m.cancelRun = cancelRun
	m.stopping = false
	m.activeEngine = engine
	m.activeMode = mode
	m.listenPort = port
	m.activeID = p.ID
	m.activeRemark = p.Remark
	m.stage = "starting"
	m.readinessPct = 10
	m.healthyPaths = 0
	m.totalPaths = 0
	m.paths = nil
	m.lastError = ""
	m.mu.Unlock()

	if err := m.launchProcess(runCtx, p, engine, binPath, runDir, cfgPath, resPath); err != nil {
		cancelRun()
		m.mu.Lock()
		m.stage = "error"
		m.lastError = err.Error()
		m.running = false
		m.mu.Unlock()
		m.emitStatus()
		return err
	}

	if p.Settings.DNSTunnel.TrafficWarmup {
		go m.runTrafficWarmup(port)
	}
	_ = ctx
	return nil
}

func (m *Manager) launchProcess(runCtx context.Context, p model.Profile, engine, binPath, runDir, cfgPath, resPath string) error {
	args := []string{"-config", cfgPath, "-resolvers", resPath}
	cmd := exec.Command(binPath, args...)
	cmd.Dir = runDir

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", engine, err)
	}

	m.mu.Lock()
	m.cmd = cmd
	m.running = true
	m.pid = cmd.Process.Pid
	m.startedAt = time.Now()
	m.stage = "scanning"
	m.readinessPct = 25
	m.mu.Unlock()

	m.emitLog(engine, "info", fmt.Sprintf("started %s (pid %d) on 127.0.0.1:%d", engine, cmd.Process.Pid, m.listenPort))
	m.emitStatus()

	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		m.readOutput(engine, stdout)
	}()
	go func() {
		defer ioWG.Done()
		m.readOutput(engine, stderr)
	}()

	go func() {
		ioWG.Wait()
		waitErr := cmd.Wait()

		m.mu.Lock()
		wasStopping := m.stopping || runCtx.Err() != nil
		shouldRestart := !wasStopping && m.autoRestart
		m.running = false
		m.pid = 0
		m.cmd = nil
		if waitErr != nil && !wasStopping {
			m.stage = "error"
			m.lastError = waitErr.Error()
		} else {
			m.stage = "idle"
		}
		m.mu.Unlock()

		m.emitStatus()

		if shouldRestart {
			m.emitLog(engine, "warn", fmt.Sprintf("%s exited unexpectedly (%v); restarting in 2s", engine, waitErr))
			select {
			case <-runCtx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			m.mu.RLock()
			stillStopped := m.stopping
			m.mu.RUnlock()
			if !stillStopped && runCtx.Err() == nil {
				if err := m.launchProcess(runCtx, p, engine, binPath, runDir, cfgPath, resPath); err != nil {
					m.emitLog(engine, "error", fmt.Sprintf("%s restart failed: %v", engine, err))
				}
			}
		}
	}()

	return nil
}

func (m *Manager) readOutput(engine string, r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(scanner.Text(), ""))
		if line == "" {
			continue
		}
		level := "info"
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "error") || strings.Contains(lower, "fatal"):
			level = "error"
		case strings.Contains(lower, "warn"):
			level = "warn"
		}
		m.emitLog(engine, level, line)
		m.updateStageFromLine(lower)
	}
}

func (m *Manager) updateStageFromLine(lower string) {
	m.mu.Lock()
	changed := false
	switch {
	case strings.Contains(lower, "tunnel transfer") || strings.Contains(lower, "socks5") && strings.Contains(lower, "listening") ||
		strings.Contains(lower, "tunnel ready") || strings.Contains(lower, "connected"):
		if m.stage != "ready" {
			m.stage = "ready"
			m.readinessPct = 100
			changed = true
		}
	case strings.Contains(lower, "authenticating") || strings.Contains(lower, "handshake"):
		if m.readinessPct < 75 {
			m.stage = "authenticating"
			m.readinessPct = 75
			changed = true
		}
	case strings.Contains(lower, "scanning") || strings.Contains(lower, "probing"):
		if m.readinessPct < 45 {
			m.stage = "scanning"
			m.readinessPct = 45
			changed = true
		}
	}
	m.mu.Unlock()
	if changed {
		m.emitStatus()
	}
}

// Stop terminates the active DNS tunnel session (Soar or external subprocess).
func (m *Manager) Stop() error {
	m.mu.Lock()
	m.stopping = true
	if m.cancelRun != nil {
		m.cancelRun()
		m.cancelRun = nil
	}
	sr := m.soarRun
	m.soarRun = nil
	cmd := m.cmd
	m.cmd = nil
	wasRunning := m.running
	engine := m.activeEngine
	m.running = false
	m.pid = 0
	m.stage = "idle"
	m.readinessPct = 0
	m.healthyPaths = 0
	m.totalPaths = 0
	m.paths = nil
	m.mu.Unlock()

	var errs []error
	if sr != nil {
		if err := sr.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}

	if wasRunning {
		if engine == "" {
			engine = "dnstunnel"
		}
		m.emitLog(engine, "info", "stopped DNS tunnel")
	}
	m.emitStatus()
	return errors.Join(errs...)
}

func (m *Manager) runTrafficWarmup(socksPort int) {
	time.Sleep(3 * time.Second)
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		return
	}
	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			},
		},
	}
	resp, err := client.Get("https://www.gstatic.com/generate_204")
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (m *Manager) emitLog(source, level, message string) {
	m.mu.RLock()
	fn := m.onLog
	m.mu.RUnlock()
	if fn != nil {
		fn(source, level, message)
	}
}

func (m *Manager) emitStatus() {
	m.mu.RLock()
	fn := m.onStatus
	m.mu.RUnlock()
	if fn != nil {
		fn(m.Status())
	}
}

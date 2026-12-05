package tester

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"c2ray/internal/aether"
	"c2ray/internal/model"
	"c2ray/internal/store"
	"c2ray/internal/tun"
	xraycfg "c2ray/internal/xray/config"
)

type TestMode string

const (
	ModeTCPing TestMode = "tcping"
	ModeDelay  TestMode = "delay"
	ModeSpeed  TestMode = "speed"
)

// ProgressEvent is broadcast over WebSocket as individual servers complete testing or stream live speed.
type ProgressEvent struct {
	JobID      string            `json:"job_id"`
	Mode       TestMode          `json:"mode"`
	Completed  int               `json:"completed"`
	Total      int               `json:"total"`
	Done       bool              `json:"done"`
	Cancelled  bool              `json:"cancelled"`
	Live       bool              `json:"live,omitempty"`
	ClearedIDs []int64           `json:"cleared_ids,omitempty"`
	Result     *model.TestResult `json:"result,omitempty"`
}

// JobStatus summarizes whether a batch test job is currently running.
type JobStatus struct {
	Running   bool     `json:"running"`
	JobID     string   `json:"job_id,omitempty"`
	Mode      TestMode `json:"mode,omitempty"`
	Completed int      `json:"completed"`
	Total     int      `json:"total"`
}

// ExitIPResult holds active proxy egress inspection details.
type ExitIPResult struct {
	IP          string `json:"ip"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	ISP         string `json:"isp"`
	LatencyMS   int    `json:"latency_ms"`
}

// Runner executes concurrent TCPing, Real Delay, and Speed tests without interrupting the main Xray core.
type Runner struct {
	mu             sync.Mutex
	repo           *store.TestResultRepo
	binPathFn      func() string
	assetsDir      string
	tmpDir         string
	onEvent        func(ProgressEvent)
	aetherBinFn    func() string
	aetherDir      string
	aetherActiveFn func() (int64, int, bool)
	tunBypassFn    func() tun.BypassInfo

	cancel  context.CancelFunc
	running bool
	jobID   string
	mode    TestMode
	doneCnt atomic.Int32
	total   int
}

// ConfigureAether enables Real Delay & Speed testing for Aether profiles.
func (r *Runner) ConfigureAether(binPathFn func() string, aetherDir string, activeSessionFn func() (int64, int, bool)) {
	r.mu.Lock()
	r.aetherBinFn = binPathFn
	r.aetherDir = aetherDir
	r.aetherActiveFn = activeSessionFn
	r.mu.Unlock()
}

// ConfigureTUNBypass wires a callback returning active TUN bypass parameters for out-of-band tests.
func (r *Runner) ConfigureTUNBypass(fn func() tun.BypassInfo) {
	r.mu.Lock()
	r.tunBypassFn = fn
	r.mu.Unlock()
}

func (r *Runner) currentTUNBypass() tun.BypassInfo {
	r.mu.Lock()
	fn := r.tunBypassFn
	r.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return tun.BypassInfo{}
}

func aetherBypassRunOpts(bypass tun.BypassInfo) (upstreamURL string, soMark int) {
	if !bypass.Active {
		return "", 0
	}
	if runtime.GOOS == "linux" {
		return "", bypass.SOMark
	}
	if bypass.SOCKSPort > 0 {
		return fmt.Sprintf("socks5://127.0.0.1:%d", bypass.SOCKSPort), 0
	}
	return "", 0
}

// NewRunner creates a batch test runner.
func NewRunner(
	repo *store.TestResultRepo,
	binPathFn func() string,
	assetsDir, tmpDir string,
	onEvent func(ProgressEvent),
) *Runner {
	return &Runner{
		repo:      repo,
		binPathFn: binPathFn,
		assetsDir: assetsDir,
		tmpDir:    tmpDir,
		onEvent:   onEvent,
	}
}

// Status returns the active test job status.
func (r *Runner) Status() JobStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return JobStatus{
		Running:   r.running,
		JobID:     r.jobID,
		Mode:      r.mode,
		Completed: int(r.doneCnt.Load()),
		Total:     r.total,
	}
}

// Cancel aborts any active batch test job.
func (r *Runner) Cancel() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running || r.cancel == nil {
		return false
	}
	r.cancel()
	return true
}

// StartJob launches a batch test asynchronously across profiles.
// Optional allProfiles map resolves Chain Proxy (dialerProxy) relay hops during Real Delay & Speed tests.
func (r *Runner) StartJob(mode TestMode, profiles []model.Profile, settings model.AppSettings, allProfiles ...map[int64]model.Profile) (string, error) {
	if len(profiles) == 0 {
		return "", errors.New("no servers selected for testing")
	}

	var profMap map[int64]model.Profile
	if len(allProfiles) > 0 {
		profMap = allProfiles[0]
	}

	if mode == ModeDelay || mode == ModeSpeed {
		hasXray := false
		hasAether := false
		for _, p := range profiles {
			if p.IsCustom {
				continue
			}
			if strings.EqualFold(p.Protocol, "aether") {
				hasAether = true
				if p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0 {
					if up, ok := profMap[*p.Settings.DialerProxyID]; ok && !up.IsCustom && !strings.EqualFold(up.Protocol, "aether") {
						hasXray = true
					}
				}
			} else {
				hasXray = true
				if findAetherRelayHop(p, profMap) != nil {
					hasAether = true
				}
			}
		}
		if hasXray {
			if r.binPathFn == nil {
				return "", errors.New("xray binary path unavailable")
			}
			if _, err := os.Stat(r.binPathFn()); err != nil {
				return "", errors.New("xray binary is not installed; install it in Core tab first")
			}
		}
		if hasAether {
			r.mu.Lock()
			aBinFn := r.aetherBinFn
			r.mu.Unlock()
			if aBinFn == nil {
				return "", errors.New("aether binary path unavailable")
			}
			if _, err := os.Stat(aBinFn()); err != nil {
				return "", errors.New("aether binary is not installed; install it in Core tab first")
			}
		}
	}

	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return "", errors.New("another test job is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	jobID := fmt.Sprintf("job-%d", time.Now().UnixNano())
	r.running = true
	r.cancel = cancel
	r.jobID = jobID
	r.mode = mode
	r.total = len(profiles)
	r.doneCnt.Store(0)
	r.mu.Unlock()

	targetIDs := make([]int64, len(profiles))
	for i, p := range profiles {
		targetIDs[i] = p.ID
	}
	// Synchronously clear previous results for this mode before spawning workers so
	// old values are never mixed with fresh results (and broadcast the clear event first).
	if r.repo != nil {
		_ = r.repo.ClearMode(context.Background(), string(mode), targetIDs)
	}
	if r.onEvent != nil {
		r.onEvent(ProgressEvent{
			JobID:      jobID,
			Mode:       mode,
			Completed:  0,
			Total:      len(profiles),
			ClearedIDs: targetIDs,
		})
	}

	go r.executeJob(ctx, jobID, mode, profiles, settings, profMap)
	return jobID, nil
}

func findAetherRelayHop(p model.Profile, allProfiles map[int64]model.Profile) *model.Profile {
	if len(allProfiles) == 0 || p.IsCustom || strings.EqualFold(p.Protocol, "aether") {
		return nil
	}
	visited := map[int64]bool{p.ID: true}
	cur := p
	for depth := 0; depth < 4; depth++ {
		if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
			return nil
		}
		nextID := *cur.Settings.DialerProxyID
		if visited[nextID] {
			return nil
		}
		visited[nextID] = true
		next, ok := allProfiles[nextID]
		if !ok || next.IsCustom {
			return nil
		}
		if strings.EqualFold(next.Protocol, "aether") {
			cp := next
			return &cp
		}
		cur = next
	}
	return nil
}

func (r *Runner) executeJob(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	defer func() {
		r.mu.Lock()
		r.running = false
		r.cancel = nil
		r.mu.Unlock()
	}()

	switch mode {
	case ModeTCPing:
		r.runTCPingBatch(ctx, jobID, profiles, settings)
	case ModeDelay, ModeSpeed:
		var xrayProfiles []model.Profile
		var xrayOverAether []model.Profile
		var aetherProfiles []model.Profile
		for _, p := range profiles {
			if !p.IsCustom && strings.EqualFold(p.Protocol, "aether") {
				aetherProfiles = append(aetherProfiles, p)
			} else if !p.IsCustom && findAetherRelayHop(p, allProfiles) != nil {
				xrayOverAether = append(xrayOverAether, p)
			} else {
				xrayProfiles = append(xrayProfiles, p)
			}
		}
		if len(xrayProfiles) > 0 {
			r.runXrayBatch(ctx, jobID, mode, xrayProfiles, len(profiles), settings, allProfiles)
		}
		if len(xrayOverAether) > 0 {
			r.runXrayOverAetherBatch(ctx, jobID, mode, xrayOverAether, len(profiles), settings, allProfiles)
		}
		if len(aetherProfiles) > 0 {
			r.runAetherBatch(ctx, jobID, mode, aetherProfiles, len(profiles), settings, allProfiles)
		}
	}

	cancelled := ctx.Err() != nil
	r.emit(ProgressEvent{
		JobID:     jobID,
		Mode:      mode,
		Completed: int(r.doneCnt.Load()),
		Total:     len(profiles),
		Done:      true,
		Cancelled: cancelled,
	})
}

func (r *Runner) runTCPingBatch(ctx context.Context, jobID string, profiles []model.Profile, settings model.AppSettings) {
	conc := settings.Test.DelayConcurrency
	if conc <= 0 {
		conc = 20
	}
	timeout := time.Duration(maxInt(settings.Test.TimeoutSec, 2)) * time.Second
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup

	for i := range profiles {
		if ctx.Err() != nil {
			break
		}
		p := profiles[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}

			tr := model.TestResult{ProfileID: p.ID, TestedAt: time.Now().UTC()}
			bypass := r.currentTUNBypass()
			if strings.EqualFold(p.Protocol, "aether") {
				addr, errMsg := resolveAetherTCPingTarget(p)
				if errMsg != "" {
					fail := -1
					tr.TCPingMS = &fail
					tr.TCPingError = errMsg
					tr.Error = errMsg
				} else {
					conn, rtt, err := tun.DialBypassTCP(ctx, addr, timeout, bypass, settings.DNS.DirectServers)
					if err != nil {
						fail := -1
						tr.TCPingMS = &fail
						tr.TCPingError = shortErr(err)
						tr.Error = tr.TCPingError
					} else {
						_ = conn.Close()
						ms := maxInt(int(rtt.Milliseconds()), 1)
						tr.TCPingMS = &ms
					}
				}
			} else if p.IsCustom || p.Address == "" || p.Port <= 0 {
				fail := -1
				tr.TCPingMS = &fail
				tr.TCPingError = "custom/invalid address"
				tr.Error = tr.TCPingError
			} else {
				addr := net.JoinHostPort(p.Address, strconv.Itoa(p.Port))
				conn, rtt, err := tun.DialBypassTCP(ctx, addr, timeout, bypass, settings.DNS.DirectServers)
				if err != nil {
					fail := -1
					tr.TCPingMS = &fail
					tr.TCPingError = shortErr(err)
					tr.Error = tr.TCPingError
				} else {
					_ = conn.Close()
					ms := maxInt(int(rtt.Milliseconds()), 1)
					tr.TCPingMS = &ms
				}
			}

			r.saveAndEmit(jobID, ModeTCPing, len(profiles), tr)
		}()
	}
	wg.Wait()
}

func failedResult(profileID int64, mode TestMode, msg string) model.TestResult {
	tr := model.TestResult{
		ProfileID: profileID,
		Error:     msg,
		TestedAt:  time.Now().UTC(),
	}
	switch mode {
	case ModeTCPing:
		fail := -1
		tr.TCPingMS = &fail
		tr.TCPingError = msg
	case ModeDelay:
		fail := -1
		tr.DelayMS = &fail
		tr.DelayError = msg
	case ModeSpeed:
		fail := -1.0
		tr.SpeedMbps = &fail
		tr.SpeedError = msg
	}
	return tr
}

func (r *Runner) runXrayBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	const chunkSize = 32
	for start := 0; start < len(profiles); start += chunkSize {
		if ctx.Err() != nil {
			return
		}
		end := start + chunkSize
		if end > len(profiles) {
			end = len(profiles)
		}
		r.runXrayChunk(ctx, jobID, mode, profiles[start:end], total, settings, allProfiles)
	}
}

func (r *Runner) runXrayChunk(ctx context.Context, jobID string, mode TestMode, chunk []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	testSettings := settings
	testSettings.Fragment.Enabled = false

	var testable []model.Profile
	for _, p := range chunk {
		if p.IsCustom {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "custom JSON skipped in batch test"))
			continue
		}
		if _, err := xraycfg.BuildOutboundChain(p, testSettings, "out-check", allProfiles); err != nil {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, shortErr(err)))
			continue
		}
		testable = append(testable, p)
	}

	for len(testable) > 0 {
		if ctx.Err() != nil {
			return
		}

		ports, err := allocateFreePorts(len(testable))
		if err != nil {
			for _, p := range testable {
				r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, err.Error()))
			}
			return
		}

		cfgBytes, err := xraycfg.GenerateTestConfigWithBypass(testable, settings, ports, r.currentTUNBypass(), allProfiles)
		if err != nil {
			for _, p := range testable {
				r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, err.Error()))
			}
			return
		}

		_ = os.MkdirAll(r.tmpDir, 0o755)
		cfgPath := filepath.Join(r.tmpDir, fmt.Sprintf("batch-test-%d.json", time.Now().UnixNano()))
		if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
			for _, p := range testable {
				r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "write test config failed: "+shortErr(err)))
			}
			return
		}

		cmdCtx, cmdCancel := context.WithCancel(ctx)
		cmd := exec.CommandContext(cmdCtx, r.binPathFn(), "run", "-c", cfgPath)
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+r.assetsDir)
		outBuf := newCappedBuffer(16 * 1024)
		cmd.Stdout = outBuf
		cmd.Stderr = outBuf
		if err := cmd.Start(); err != nil {
			cmdCancel()
			_ = os.Remove(cfgPath)
			for _, p := range testable {
				r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "xray start failed: "+shortErr(err)))
			}
			return
		}

		exitCh := make(chan error, 1)
		go func() {
			exitCh <- cmd.Wait()
		}()

		ready, exited, _ := waitForTCPReadyOrExit(ctx, fmt.Sprintf("127.0.0.1:%d", ports[0]), 2500*time.Millisecond, exitCh)
		if ready && len(ports) > 1 {
			lastReady, lastExited, _ := waitForTCPReadyOrExit(ctx, fmt.Sprintf("127.0.0.1:%d", ports[len(ports)-1]), 500*time.Millisecond, exitCh)
			if lastExited {
				ready = false
				exited = true
			} else if !lastReady {
				ready = false
			}
		}

		if !ready {
			cmdCancel()
			if !exited {
				<-exitCh
			}
			_ = os.Remove(cfgPath)
			if ctx.Err() != nil {
				return
			}

			badIdx, reason := parseXrayStartupFailure(outBuf.String())
			if badIdx >= 0 && badIdx < len(testable) {
				// Surgically isolate the exact offending profile and retry the remaining batch.
				r.saveAndEmit(jobID, mode, total, failedResult(testable[badIdx].ID, mode, reason))
				testable = append(testable[:badIdx], testable[badIdx+1:]...)
				continue
			}
			if len(testable) == 1 {
				r.saveAndEmit(jobID, mode, total, failedResult(testable[0].ID, mode, reason))
				return
			}
			// Fallback when Xray doesn't name a specific outbound tag: bisect to isolate bad profile(s).
			mid := len(testable) / 2
			r.runXrayChunk(ctx, jobID, mode, testable[:mid], total, settings, allProfiles)
			r.runXrayChunk(ctx, jobID, mode, testable[mid:], total, settings, allProfiles)
			return
		}

		conc := settings.Test.DelayConcurrency
		if mode == ModeSpeed {
			conc = settings.Test.SpeedConcurrency
		}
		if conc <= 0 {
			conc = 1
		}

		sem := make(chan struct{}, conc)
		var wg sync.WaitGroup
		for idx := range testable {
			if ctx.Err() != nil {
				break
			}
			p := testable[idx]
			port := ports[idx]
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}

				var tr model.TestResult
				chained := p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0
				if mode == ModeDelay {
					tr = measureRealDelay(ctx, p.ID, port, settings.Test, chained)
				} else {
					tr = measureSpeed(ctx, p.ID, port, settings.Test, func(liveMbps float64) {
						v := liveMbps
						r.emit(ProgressEvent{
							JobID:     jobID,
							Mode:      ModeSpeed,
							Completed: int(r.doneCnt.Load()),
							Total:     total,
							Live:      true,
							Result: &model.TestResult{
								ProfileID: p.ID,
								SpeedMbps: &v,
								TestedAt:  time.Now().UTC(),
							},
						})
					})
				}
				r.saveAndEmit(jobID, mode, total, tr)
			}()
		}
		wg.Wait()

		cmdCancel()
		<-exitCh
		_ = os.Remove(cfgPath)
		return
	}
}

func resolveAetherTCPingTarget(p model.Profile) (string, string) {
	if host := strings.TrimSpace(p.Address); host != "" {
		port := p.Port
		if port <= 0 {
			port = 443
		}
		return net.JoinHostPort(host, strconv.Itoa(port)), ""
	}
	if p.Settings.Aether != nil {
		raw := strings.TrimSpace(p.Settings.Aether.OuterEndpoint)
		if raw == "" {
			raw = strings.TrimSpace(p.Settings.Aether.H2Peer)
		}
		if raw != "" {
			if h, prt, err := net.SplitHostPort(raw); err == nil && h != "" {
				return net.JoinHostPort(h, prt), ""
			}
			return net.JoinHostPort(strings.Trim(raw, "[]"), "443"), ""
		}
	}
	return "", "auto-scan endpoint (use Real Delay)"
}

func (r *Runner) runXrayOverAetherBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	r.mu.Lock()
	aBinFn := r.aetherBinFn
	aDir := r.aetherDir
	aActiveFn := r.aetherActiveFn
	r.mu.Unlock()

	if aBinFn == nil || r.binPathFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "xray/aether binary unavailable"))
		}
		return
	}
	aBinPath := aBinFn()
	if abs, err := filepath.Abs(aBinPath); err == nil {
		aBinPath = abs
	}
	if abs, err := filepath.Abs(aDir); err == nil {
		aDir = abs
	}
	_ = os.MkdirAll(aDir, 0o755)

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testXrayOverAetherProfile(ctx, jobID, mode, p, total, settings, allProfiles, aBinPath, aDir, aActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testXrayOverAetherProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	allProfiles map[int64]model.Profile,
	aBinPath, aetherDir string,
	activeFn func() (int64, int, bool),
) model.TestResult {
	aetherHop := findAetherRelayHop(p, allProfiles)
	if aetherHop == nil {
		return failedResult(p.ID, mode, "aether relay hop not found")
	}

	// Reuse running Aether if it matches this exact Aether relay hop, else launch an ephemeral Aether process.
	var aPort int
	var aCancel context.CancelFunc
	var aDone chan error
	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == aetherHop.ID && activePort > 0 {
			aPort = activePort
		}
	}
	defer func() {
		if aCancel != nil {
			aCancel()
		}
		if aDone != nil {
			<-aDone
		}
	}()

	bypass := r.currentTUNBypass()
	if aPort == 0 {
		ports, err := allocateFreePorts(1)
		if err != nil {
			return failedResult(p.ID, mode, err.Error())
		}
		aPort = ports[0]
		aUpstream, aMark := aetherBypassRunOpts(bypass)
		args, err := aether.BuildArgs(*aetherHop, aether.RunOptions{
			ListenPort:  aPort,
			ConfigPath:  filepath.Join(aetherDir, aether.BaseConfigFile),
			UpstreamURL: aUpstream,
			SOMark:      aMark,
			LogLevel:    "warn",
		})
		if err != nil {
			return failedResult(p.ID, mode, shortErr(err))
		}
		var aCtx context.Context
		aCtx, aCancel = context.WithCancel(ctx)
		aCmd := exec.CommandContext(aCtx, aBinPath, args...)
		aCmd.Dir = aetherDir
		if err := aCmd.Start(); err != nil {
			return failedResult(p.ID, mode, "aether relay start failed: "+shortErr(err))
		}
		aDone = make(chan error, 1)
		go func() { aDone <- aCmd.Wait() }()

		readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*3, 22)) * time.Second
		if !waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", aPort), readyWait, aDone) {
			if ctx.Err() != nil {
				return failedResult(p.ID, mode, "cancelled")
			}
			return failedResult(p.ID, mode, "aether relay startup timed out")
		}
	}

	xPorts, err := allocateFreePorts(1)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	testSettings := settings
	testSettings.Core.AetherListenPort = aPort
	cfgBytes, err := xraycfg.GenerateTestConfigWithBypass([]model.Profile{p}, testSettings, xPorts, bypass, allProfiles)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}

	_ = os.MkdirAll(r.tmpDir, 0o755)
	cfgPath := filepath.Join(r.tmpDir, fmt.Sprintf("chain-test-%d.json", time.Now().UnixNano()))
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	defer os.Remove(cfgPath)

	xCtx, xCancel := context.WithCancel(ctx)
	defer xCancel()
	xCmd := exec.CommandContext(xCtx, r.binPathFn(), "run", "-c", cfgPath)
	xCmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+r.assetsDir)
	if err := xCmd.Start(); err != nil {
		return failedResult(p.ID, mode, "xray start failed: "+shortErr(err))
	}
	defer func() {
		xCancel()
		_ = xCmd.Wait()
	}()

	waitForTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", xPorts[0]), 2500*time.Millisecond)

	if mode == ModeDelay {
		return measureRealDelay(ctx, p.ID, xPorts[0], settings.Test, true)
	}
	return measureSpeed(ctx, p.ID, xPorts[0], settings.Test, func(liveMbps float64) {
		v := liveMbps
		r.emit(ProgressEvent{
			JobID:     jobID,
			Mode:      ModeSpeed,
			Completed: int(r.doneCnt.Load()),
			Total:     total,
			Live:      true,
			Result: &model.TestResult{
				ProfileID: p.ID,
				SpeedMbps: &v,
				TestedAt:  time.Now().UTC(),
			},
		})
	})
}

func (r *Runner) runAetherBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	r.mu.Lock()
	aBinFn := r.aetherBinFn
	aDir := r.aetherDir
	aActiveFn := r.aetherActiveFn
	r.mu.Unlock()

	if aBinFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "aether binary unavailable"))
		}
		return
	}
	binPath := aBinFn()
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	if abs, err := filepath.Abs(aDir); err == nil {
		aDir = abs
	}
	_ = os.MkdirAll(aDir, 0o755)

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testSingleAetherProfile(ctx, jobID, mode, p, total, settings, allProfiles, binPath, aDir, aActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testSingleAetherProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	allProfiles map[int64]model.Profile,
	binPath, aetherDir string,
	activeFn func() (int64, int, bool),
) model.TestResult {
	chained := p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0
	measure := func(port int) model.TestResult {
		if mode == ModeDelay {
			return measureRealDelay(ctx, p.ID, port, settings.Test, chained)
		}
		return measureSpeed(ctx, p.ID, port, settings.Test, func(liveMbps float64) {
			v := liveMbps
			r.emit(ProgressEvent{
				JobID:     jobID,
				Mode:      ModeSpeed,
				Completed: int(r.doneCnt.Load()),
				Total:     total,
				Live:      true,
				Result: &model.TestResult{
					ProfileID: p.ID,
					SpeedMbps: &v,
					TestedAt:  time.Now().UTC(),
				},
			})
		})
	}

	// Fast path: reuse the already-running companion Aether SOCKS port when testing the active Aether profile.
	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == p.ID && activePort > 0 {
			return measure(activePort)
		}
	}

	// Optional upstream Xray relay if this Aether profile chains via dialer_proxy_id.
	var upstreamURL string
	var upCancel context.CancelFunc
	var upCmd *exec.Cmd
	var upCfgPath string
	cleanupUpstream := func() {
		if upCancel != nil {
			upCancel()
		}
		if upCmd != nil {
			_ = upCmd.Wait()
		}
		if upCfgPath != "" {
			_ = os.Remove(upCfgPath)
		}
	}
	defer cleanupUpstream()

	bypass := r.currentTUNBypass()
	if p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0 {
		upProf, ok := allProfiles[*p.Settings.DialerProxyID]
		if ok && !upProf.IsCustom && !strings.EqualFold(upProf.Protocol, "aether") && r.binPathFn != nil {
			if _, err := os.Stat(r.binPathFn()); err == nil {
				if upPorts, err := allocateFreePorts(1); err == nil {
					if upBytes, err := xraycfg.GenerateTestConfigWithBypass([]model.Profile{upProf}, settings, upPorts, bypass, allProfiles); err == nil {
						_ = os.MkdirAll(r.tmpDir, 0o755)
						upCfgPath = filepath.Join(r.tmpDir, fmt.Sprintf("aether-up-test-%d.json", time.Now().UnixNano()))
						if err := os.WriteFile(upCfgPath, upBytes, 0o600); err == nil {
							var upCtx context.Context
							upCtx, upCancel = context.WithCancel(ctx)
							upCmd = exec.CommandContext(upCtx, r.binPathFn(), "run", "-c", upCfgPath)
							upCmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+r.assetsDir)
							if err := upCmd.Start(); err == nil {
								waitForTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", upPorts[0]), 2500*time.Millisecond)
								upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", upPorts[0])
							}
						}
					}
				}
			}
		}
	}

	ports, err := allocateFreePorts(1)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	socksPort := ports[0]

	var soMark int
	if upstreamURL == "" {
		upstreamURL, soMark = aetherBypassRunOpts(bypass)
	}
	args, err := aether.BuildArgs(p, aether.RunOptions{
		ListenPort:  socksPort,
		ConfigPath:  filepath.Join(aetherDir, aether.BaseConfigFile),
		UpstreamURL: upstreamURL,
		SOMark:      soMark,
		LogLevel:    "warn",
	})
	if err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}

	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()

	cmd := exec.CommandContext(cmdCtx, binPath, args...)
	cmd.Dir = aetherDir
	if err := cmd.Start(); err != nil {
		return failedResult(p.ID, mode, "aether start failed: "+shortErr(err))
	}
	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()
	defer func() {
		cmdCancel()
		<-doneCh
	}()

	readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*2, 18)) * time.Second
	if upstreamURL != "" {
		readyWait = time.Duration(maxInt(settings.Test.TimeoutSec*4, 30)) * time.Second
	}
	if !waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", socksPort), readyWait, doneCh) {
		if ctx.Err() != nil {
			return failedResult(p.ID, mode, "cancelled")
		}
		return failedResult(p.ID, mode, "aether startup timed out")
	}

	return measure(socksPort)
}

func waitForAetherTCPReady(ctx context.Context, addr string, maxWait time.Duration, doneCh <-chan error) bool {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false
		case <-doneCh:
			return false
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-doneCh:
			return false
		case <-time.After(150 * time.Millisecond):
		}
	}
	return false
}

func measureRealDelay(ctx context.Context, profileID int64, socksPort int, cfg model.TestSettings, chained bool) model.TestResult {
	sec := maxInt(cfg.TimeoutSec, 3)
	if chained {
		sec = maxInt(cfg.TimeoutSec*2, 12)
	}
	timeout := time.Duration(sec) * time.Second
	targetURL := cfg.RealDelayURL
	if targetURL == "" {
		targetURL = "https://www.gstatic.com/generate_204"
	}

	client, err := socksHTTPClient(socksPort, timeout)
	if err != nil {
		return failedResult(profileID, ModeDelay, shortErr(err))
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return failedResult(profileID, ModeDelay, shortErr(err))
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return failedResult(profileID, ModeDelay, shortErr(err))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode >= 400 {
		return failedResult(profileID, ModeDelay, fmt.Sprintf("HTTP %d", resp.StatusCode))
	}

	ms := maxInt(int(time.Since(start).Milliseconds()), 1)
	return model.TestResult{
		ProfileID: profileID,
		DelayMS:   &ms,
		TestedAt:  time.Now().UTC(),
	}
}

type liveSpeedWriter struct {
	startedAt  time.Time
	lastEmitAt time.Time
	totalBytes int64
	onLive     func(mbps float64)
}

func (w *liveSpeedWriter) Write(p []byte) (int, error) {
	n := len(p)
	w.totalBytes += int64(n)
	if w.onLive != nil {
		now := time.Now()
		if w.lastEmitAt.IsZero() || now.Sub(w.lastEmitAt) >= 250*time.Millisecond {
			elapsed := now.Sub(w.startedAt).Seconds()
			if elapsed >= 0.05 {
				mbps := (float64(w.totalBytes) * 8) / elapsed / 1_000_000.0
				w.lastEmitAt = now
				w.onLive(mbps)
			}
		}
	}
	return n, nil
}

func measureSpeed(ctx context.Context, profileID int64, socksPort int, cfg model.TestSettings, onLive func(mbps float64)) model.TestResult {
	timeout := time.Duration(maxInt(cfg.SpeedTimeoutSec, 10)) * time.Second
	targetURL := cfg.SpeedTestURL
	if targetURL == "" {
		targetURL = "https://speed.cloudflare.com/__down?bytes=25000000"
	}

	client, err := socksHTTPClient(socksPort, timeout)
	if err != nil {
		return failedResult(profileID, ModeSpeed, shortErr(err))
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return failedResult(profileID, ModeSpeed, shortErr(err))
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return failedResult(profileID, ModeSpeed, shortErr(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return failedResult(profileID, ModeSpeed, fmt.Sprintf("HTTP %d", resp.StatusCode))
	}

	// Reset start right before streaming payload so handshake doesn't skew live throughput
	streamStart := time.Now()
	sw := &liveSpeedWriter{
		startedAt: streamStart,
		onLive:    onLive,
	}
	n, err := io.Copy(sw, io.LimitReader(resp.Body, 32*1024*1024))
	elapsed := time.Since(streamStart).Seconds()
	if err != nil && !errors.Is(err, context.DeadlineExceeded) && n == 0 {
		return failedResult(profileID, ModeSpeed, shortErr(err))
	}
	if n == 0 {
		return failedResult(profileID, ModeSpeed, "no data received")
	}
	if elapsed <= 0 {
		elapsed = time.Since(start).Seconds()
	}
	if elapsed <= 0 {
		elapsed = 0.001
	}
	mbps := (float64(n) * 8) / elapsed / 1_000_000.0
	return model.TestResult{
		ProfileID: profileID,
		SpeedMbps: &mbps,
		TestedAt:  time.Now().UTC(),
	}
}

// CheckActiveExitIP queries ip-api.com through the active local SOCKS5 inbound.
func CheckActiveExitIP(ctx context.Context, socksPort int) (*ExitIPResult, error) {
	client, err := socksHTTPClient(socksPort, 8*time.Second)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://ip-api.com/json/?fields=status,country,countryCode,isp,query", nil)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var payload struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		ISP         string `json:"isp"`
		Query       string `json:"query"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.Status != "success" {
		return nil, errors.New("exit IP lookup failed")
	}

	return &ExitIPResult{
		IP:          payload.Query,
		Country:     payload.Country,
		CountryCode: payload.CountryCode,
		ISP:         payload.ISP,
		LatencyMS:   maxInt(int(time.Since(start).Milliseconds()), 1),
	}, nil
}

func (r *Runner) saveAndEmit(jobID string, mode TestMode, total int, tr model.TestResult) {
	if r.repo != nil {
		_ = r.repo.Upsert(context.Background(), tr)
	}
	done := int(r.doneCnt.Add(1))
	r.emit(ProgressEvent{
		JobID:     jobID,
		Mode:      mode,
		Completed: done,
		Total:     total,
		Result:    &tr,
	})
}

func (r *Runner) emit(ev ProgressEvent) {
	if r.onEvent != nil {
		r.onEvent(ev)
	}
}

func socksHTTPClient(socksPort int, timeout time.Duration) (*http.Client, error) {
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
	}
	if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
		tr.DialContext = ctxDialer.DialContext
	} else {
		tr.DialContext = func(_ context.Context, netw, addr string) (net.Conn, error) {
			return dialer.Dial(netw, addr)
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}, nil
}

func allocateFreePorts(count int) ([]int, error) {
	listeners := make([]net.Listener, 0, count)
	ports := make([]int, 0, count)
	for i := 0; i < count; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			for _, existing := range listeners {
				_ = existing.Close()
			}
			return nil, err
		}
		listeners = append(listeners, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	return ports, nil
}

func waitForTCPReady(ctx context.Context, addr string, maxWait time.Duration) {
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
		time.Sleep(60 * time.Millisecond)
	}
}

func waitForTCPReadyOrExit(ctx context.Context, addr string, maxWait time.Duration, exitCh <-chan error) (ready bool, exited bool, exitErr error) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false, false, ctx.Err()
		case err := <-exitCh:
			return false, true, err
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 120*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true, false, nil
		}
		select {
		case <-ctx.Done():
			return false, false, ctx.Err()
		case err := <-exitCh:
			return false, true, err
		case <-time.After(40 * time.Millisecond):
		}
	}
	select {
	case err := <-exitCh:
		return false, true, err
	default:
		return false, false, nil
	}
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func newCappedBuffer(max int) *cappedBuffer {
	return &cappedBuffer{max: max}
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = c.buf.Write(p[:rem])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

var xrayBadOutboundTagRe = regexp.MustCompile(`tag\s+out-(\d+)`)

// parseXrayStartupFailure extracts the failing outbound index (if Xray reported `tag out-N`)
// and a concise human-readable error message from Xray's startup stderr/stdout.
func parseXrayStartupFailure(output string) (int, string) {
	badIdx := -1
	if m := xrayBadOutboundTagRe.FindStringSubmatch(output); len(m) == 2 {
		if idx, err := strconv.Atoi(m[1]); err == nil && idx >= 0 {
			badIdx = idx
		}
	}

	var targetLine string
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.Contains(line, "Failed to start:") || strings.Contains(line, "failed to ") {
			targetLine = line
		}
	}
	if targetLine == "" {
		lines := strings.Split(strings.TrimSpace(output), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if s := strings.TrimSpace(lines[i]); s != "" {
				targetLine = s
				break
			}
		}
	}
	if targetLine == "" {
		return badIdx, "xray failed to start for test batch"
	}

	// Keep the most specific trailing cause after Xray's " > " error chain separator.
	if parts := strings.Split(targetLine, " > "); len(parts) > 1 {
		leaf := strings.TrimSpace(parts[len(parts)-1])
		for _, prefix := range []string{"infra/conf: ", "main: "} {
			leaf = strings.TrimPrefix(leaf, prefix)
		}
		if leaf != "" {
			targetLine = leaf
		}
	}
	if len(targetLine) > 160 {
		targetLine = targetLine[:160] + "..."
	}
	return badIdx, targetLine
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

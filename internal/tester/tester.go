package tester

import (
	"bufio"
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
	"c2ray/internal/dnstunnel"
	"c2ray/internal/firefoxvpn"
	"c2ray/internal/hysteria"
	"c2ray/internal/model"
	"c2ray/internal/psiphon"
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
	Single     bool              `json:"single,omitempty"`
	ProfileID  int64             `json:"profile_id,omitempty"`
	Completed  int               `json:"completed"`
	Total      int               `json:"total"`
	Done       bool              `json:"done"`
	Cancelled  bool              `json:"cancelled"`
	Live       bool              `json:"live,omitempty"`
	ClearedIDs []int64           `json:"cleared_ids,omitempty"`
	Result     *model.TestResult `json:"result,omitempty"`
}

type singleJobState struct {
	key       string
	profileID int64
	mode      TestMode
	cancel    context.CancelFunc
	doneCnt   atomic.Int32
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
	aetherBinFn      func() string
	aetherDir        string
	aetherActiveFn   func() (int64, int, bool)
	psiphonBinFn     func() string
	psiphonDir       string
	psiphonActiveFn  func() (int64, int, bool)
	hysteriaBinFn    func() string
	hysteriaDir      string
	hysteriaActiveFn func() (int64, int, bool)
	dnsTunnelBinFn    func(engine string) string
	dnsTunnelDir      string
	dnsTunnelActiveFn func() (int64, int, bool)
	ffvpnBinFn        func() string
	ffvpnDir          string
	ffvpnActiveFn     func() (int64, int, bool)
	tunBypassFn       func() tun.BypassInfo

	cancel      context.CancelFunc
	running     bool
	jobID       string
	mode        TestMode
	doneCnt     atomic.Int32
	total       int
	seq         atomic.Uint64
	singleJobs  map[string]*singleJobState
	singleByKey map[string]string
}

// ConfigureAether enables Real Delay & Speed testing for Aether profiles.
func (r *Runner) ConfigureAether(binPathFn func() string, aetherDir string, activeSessionFn func() (int64, int, bool)) {
	r.mu.Lock()
	r.aetherBinFn = binPathFn
	r.aetherDir = aetherDir
	r.aetherActiveFn = activeSessionFn
	r.mu.Unlock()
}

// ConfigurePsiphon enables Real Delay & Speed testing for standalone Psiphon profiles and Aether Psiphon modes.
func (r *Runner) ConfigurePsiphon(binPathFn func() string, psiphonDir string, activeSessionFn func() (int64, int, bool)) {
	r.mu.Lock()
	r.psiphonBinFn = binPathFn
	r.psiphonDir = psiphonDir
	r.psiphonActiveFn = activeSessionFn
	r.mu.Unlock()
}

// ConfigureHysteria enables Real Delay & Speed testing for standalone Hysteria 2 profiles.
func (r *Runner) ConfigureHysteria(binPathFn func() string, hysteriaDir string, activeSessionFn func() (int64, int, bool)) {
	r.mu.Lock()
	r.hysteriaBinFn = binPathFn
	r.hysteriaDir = hysteriaDir
	r.hysteriaActiveFn = activeSessionFn
	r.mu.Unlock()
}

// ConfigureDNSTunnel enables Real Delay & Speed testing for DNS tunnel profiles.
func (r *Runner) ConfigureDNSTunnel(binPathFn func(engine string) string, dnsDir string, activeSessionFn func() (int64, int, bool)) {
	r.mu.Lock()
	r.dnsTunnelBinFn = binPathFn
	r.dnsTunnelDir = dnsDir
	r.dnsTunnelActiveFn = activeSessionFn
	r.mu.Unlock()
}

// ConfigureFirefoxVPN enables Real Delay & Speed testing for Firefox VPN profiles and chains.
func (r *Runner) ConfigureFirefoxVPN(binPathFn func() string, ffDir string, activeSessionFn func() (int64, int, bool)) {
	r.mu.Lock()
	r.ffvpnBinFn = binPathFn
	r.ffvpnDir = ffDir
	r.ffvpnActiveFn = activeSessionFn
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
	if bypassPort := bypass.EffectiveSOCKSPort(); bypassPort > 0 {
		return fmt.Sprintf("socks5://127.0.0.1:%d", bypassPort), 0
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
		repo:        repo,
		binPathFn:   binPathFn,
		assetsDir:   assetsDir,
		tmpDir:      tmpDir,
		onEvent:     onEvent,
		singleJobs:  make(map[string]*singleJobState),
		singleByKey: make(map[string]string),
	}
}

func (r *Runner) uniqueStamp() string {
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), r.seq.Add(1))
}

func (r *Runner) ensureSingleMapsLocked() {
	if r.singleJobs == nil {
		r.singleJobs = make(map[string]*singleJobState)
	}
	if r.singleByKey == nil {
		r.singleByKey = make(map[string]string)
	}
}

func (r *Runner) getSingleJob(jobID string) *singleJobState {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.singleJobs == nil {
		return nil
	}
	return r.singleJobs[jobID]
}

func (r *Runner) jobDoneCount(jobID string) int {
	if sj := r.getSingleJob(jobID); sj != nil {
		return int(sj.doneCnt.Load())
	}
	return int(r.doneCnt.Load())
}

func (r *Runner) incJobDone(jobID string) int {
	if sj := r.getSingleJob(jobID); sj != nil {
		return int(sj.doneCnt.Add(1))
	}
	return int(r.doneCnt.Add(1))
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

func (r *Runner) validateBinaries(mode TestMode, profiles []model.Profile, profMap map[int64]model.Profile) error {
	if mode != ModeDelay && mode != ModeSpeed {
		return nil
	}
	hasXray := false
	hasAether := false
	hasHysteria := false
	hasFirefoxVPN := false
	dnsEnginesNeeded := map[string]bool{}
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
		} else if model.IsFirefoxVPNProfile(p) {
			hasFirefoxVPN = true
			if p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0 {
				if up, ok := profMap[*p.Settings.DialerProxyID]; ok && !up.IsCustom && !model.IsFirefoxVPNProfile(up) &&
					!strings.EqualFold(up.Protocol, "aether") && !model.IsNativeHysteriaProfile(up) && !model.IsDNSTunnelProfile(up) && !model.IsPsiphonProtocol(up.Protocol) {
					hasXray = true
				}
			}
		} else if model.IsNativeHysteriaProfile(p) {
			hasHysteria = true
		} else if model.IsDNSTunnelProfile(p) {
			if p.Settings.DNSTunnel != nil {
				eng := dnstunnel.NormalizeEngine(p.Settings.DNSTunnel.Engine)
				if eng != dnstunnel.EngineSoar {
					dnsEnginesNeeded[eng] = true
				}
			}
		} else {
			hasXray = true
			if findAetherRelayHop(p, profMap) != nil {
				hasAether = true
			}
			if findHysteriaRelayHop(p, profMap) != nil {
				hasHysteria = true
			}
			if findFirefoxVPNRelayHop(p, profMap) != nil {
				hasFirefoxVPN = true
			}
		}
	}
	if hasXray {
		if r.binPathFn == nil {
			return errors.New("xray binary path unavailable")
		}
		if _, err := os.Stat(r.binPathFn()); err != nil {
			return errors.New("xray binary is not installed; install it in Core tab first")
		}
	}
	if hasAether {
		r.mu.Lock()
		aBinFn := r.aetherBinFn
		r.mu.Unlock()
		if aBinFn == nil {
			return errors.New("aether binary path unavailable")
		}
		if _, err := os.Stat(aBinFn()); err != nil {
			return errors.New("aether binary is not installed; install it in Core tab first")
		}
	}
	if hasHysteria {
		r.mu.Lock()
		hBinFn := r.hysteriaBinFn
		r.mu.Unlock()
		if hBinFn == nil {
			return errors.New("hysteria binary path unavailable")
		}
		if _, err := os.Stat(hBinFn()); err != nil {
			return errors.New("hysteria binary is not installed; install it in Core tab first")
		}
	}
	if hasFirefoxVPN {
		r.mu.Lock()
		ffBinFn := r.ffvpnBinFn
		r.mu.Unlock()
		if ffBinFn == nil {
			return errors.New("firefoxvpn binary path unavailable")
		}
		if _, err := os.Stat(ffBinFn()); err != nil {
			return errors.New("Firefox VPN core binary is not installed; install it in Core tab first")
		}
	}
	if len(dnsEnginesNeeded) > 0 {
		r.mu.Lock()
		dBinFn := r.dnsTunnelBinFn
		r.mu.Unlock()
		if dBinFn == nil {
			return errors.New("dnstunnel binary path unavailable")
		}
		for eng := range dnsEnginesNeeded {
			if _, err := os.Stat(dBinFn(eng)); err != nil {
				return fmt.Errorf("%s binary is not installed; install it in Core tab first", eng)
			}
		}
	}
	return nil
}

// StartSingleTest runs an isolated test for a single server concurrently with any other single or batch tests.
func (r *Runner) StartSingleTest(mode TestMode, profile model.Profile, settings model.AppSettings, allProfiles ...map[int64]model.Profile) (string, error) {
	var profMap map[int64]model.Profile
	if len(allProfiles) > 0 {
		profMap = allProfiles[0]
	}
	if err := r.validateBinaries(mode, []model.Profile{profile}, profMap); err != nil {
		return "", err
	}

	key := fmt.Sprintf("%d:%s", profile.ID, mode)
	r.mu.Lock()
	r.ensureSingleMapsLocked()
	if _, exists := r.singleByKey[key]; exists {
		r.mu.Unlock()
		return "", errors.New("test already running for this server")
	}
	ctx, cancel := context.WithCancel(context.Background())
	jobID := "single-" + r.uniqueStamp()
	r.singleJobs[jobID] = &singleJobState{
		key:       key,
		profileID: profile.ID,
		mode:      mode,
		cancel:    cancel,
	}
	r.singleByKey[key] = jobID
	r.mu.Unlock()

	targetIDs := []int64{profile.ID}
	if r.repo != nil {
		_ = r.repo.ClearMode(context.Background(), string(mode), targetIDs)
	}
	r.emit(ProgressEvent{
		JobID:      jobID,
		Mode:       mode,
		Single:     true,
		ProfileID:  profile.ID,
		Completed:  0,
		Total:      1,
		ClearedIDs: targetIDs,
	})

	go r.executeSingleJob(ctx, jobID, key, mode, profile, settings, profMap)
	return jobID, nil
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

	if err := r.validateBinaries(mode, profiles, profMap); err != nil {
		return "", err
	}

	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return "", errors.New("another test job is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	jobID := "job-" + r.uniqueStamp()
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

func findHysteriaRelayHop(p model.Profile, allProfiles map[int64]model.Profile) *model.Profile {
	if len(allProfiles) == 0 || p.IsCustom || model.IsNativeHysteriaProfile(p) {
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
		if model.IsNativeHysteriaProfile(next) {
			cp := next
			return &cp
		}
		cur = next
	}
	return nil
}

func findPsiphonRelayHop(p model.Profile, allProfiles map[int64]model.Profile) *model.Profile {
	if len(allProfiles) == 0 || p.IsCustom || model.IsPsiphonProtocol(p.Protocol) {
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
		if model.IsPsiphonProtocol(next.Protocol) {
			cp := next
			return &cp
		}
		cur = next
	}
	return nil
}

func findFirefoxVPNRelayHop(p model.Profile, allProfiles map[int64]model.Profile) *model.Profile {
	if len(allProfiles) == 0 || p.IsCustom || model.IsFirefoxVPNProfile(p) {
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
		if model.IsFirefoxVPNProfile(next) {
			cp := next
			return &cp
		}
		cur = next
	}
	return nil
}

func (r *Runner) dispatchMode(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	switch mode {
	case ModeTCPing:
		r.runTCPingBatch(ctx, jobID, profiles, settings)
	case ModeDelay, ModeSpeed:
		var xrayProfiles []model.Profile
		var xrayOverAether []model.Profile
		var aetherProfiles []model.Profile
		var xrayOverPsiphon []model.Profile
		var psiphonProfiles []model.Profile
		var xrayOverHysteria []model.Profile
		var hysteriaProfiles []model.Profile
		var dnsTunnelProfiles []model.Profile
		var xrayOverFirefoxVPN []model.Profile
		var firefoxVPNProfiles []model.Profile
		for _, p := range profiles {
			if !p.IsCustom && strings.EqualFold(p.Protocol, "aether") {
				aetherProfiles = append(aetherProfiles, p)
			} else if !p.IsCustom && model.IsPsiphonProtocol(p.Protocol) {
				psiphonProfiles = append(psiphonProfiles, p)
			} else if model.IsFirefoxVPNProfile(p) {
				firefoxVPNProfiles = append(firefoxVPNProfiles, p)
			} else if model.IsNativeHysteriaProfile(p) {
				hysteriaProfiles = append(hysteriaProfiles, p)
			} else if model.IsDNSTunnelProfile(p) {
				dnsTunnelProfiles = append(dnsTunnelProfiles, p)
			} else if !p.IsCustom && findAetherRelayHop(p, allProfiles) != nil {
				xrayOverAether = append(xrayOverAether, p)
			} else if !p.IsCustom && findPsiphonRelayHop(p, allProfiles) != nil {
				xrayOverPsiphon = append(xrayOverPsiphon, p)
			} else if !p.IsCustom && findFirefoxVPNRelayHop(p, allProfiles) != nil {
				xrayOverFirefoxVPN = append(xrayOverFirefoxVPN, p)
			} else if !p.IsCustom && findHysteriaRelayHop(p, allProfiles) != nil {
				xrayOverHysteria = append(xrayOverHysteria, p)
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
		if len(xrayOverPsiphon) > 0 {
			r.runXrayOverPsiphonBatch(ctx, jobID, mode, xrayOverPsiphon, len(profiles), settings, allProfiles)
		}
		if len(psiphonProfiles) > 0 {
			r.runPsiphonBatch(ctx, jobID, mode, psiphonProfiles, len(profiles), settings, allProfiles)
		}
		if len(xrayOverHysteria) > 0 {
			r.runXrayOverHysteriaBatch(ctx, jobID, mode, xrayOverHysteria, len(profiles), settings, allProfiles)
		}
		if len(hysteriaProfiles) > 0 {
			r.runHysteriaBatch(ctx, jobID, mode, hysteriaProfiles, len(profiles), settings)
		}
		if len(dnsTunnelProfiles) > 0 {
			r.runDNSTunnelBatch(ctx, jobID, mode, dnsTunnelProfiles, len(profiles), settings)
		}
		if len(xrayOverFirefoxVPN) > 0 {
			r.runXrayOverFirefoxVPNBatch(ctx, jobID, mode, xrayOverFirefoxVPN, len(profiles), settings, allProfiles)
		}
		if len(firefoxVPNProfiles) > 0 {
			r.runFirefoxVPNBatch(ctx, jobID, mode, firefoxVPNProfiles, len(profiles), settings, allProfiles)
		}
	}
}

func (r *Runner) executeSingleJob(ctx context.Context, jobID, key string, mode TestMode, profile model.Profile, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	defer func() {
		r.mu.Lock()
		if sj := r.singleJobs[jobID]; sj != nil && sj.cancel != nil {
			sj.cancel()
		}
		delete(r.singleJobs, jobID)
		if cur, ok := r.singleByKey[key]; ok && cur == jobID {
			delete(r.singleByKey, key)
		}
		r.mu.Unlock()
	}()

	r.dispatchMode(ctx, jobID, mode, []model.Profile{profile}, settings, allProfiles)

	cancelled := ctx.Err() != nil
	r.emit(ProgressEvent{
		JobID:     jobID,
		Mode:      mode,
		Single:    true,
		ProfileID: profile.ID,
		Completed: r.jobDoneCount(jobID),
		Total:     1,
		Done:      true,
		Cancelled: cancelled,
	})
}

func (r *Runner) executeJob(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	defer func() {
		r.mu.Lock()
		r.running = false
		r.cancel = nil
		r.mu.Unlock()
	}()

	r.dispatchMode(ctx, jobID, mode, profiles, settings, allProfiles)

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
			} else if model.IsDNSTunnelProfile(p) {
				target := "1.1.1.1:53"
				if p.Settings.DNSTunnel != nil && len(p.Settings.DNSTunnel.Resolvers) > 0 {
					if norm, normErr := dnstunnel.NormalizeResolver(p.Settings.DNSTunnel.Resolvers[0]); normErr == nil {
						target = norm
					}
				}
				conn, rtt, err := tun.DialBypassTCP(ctx, target, timeout, bypass, settings.DNS.DirectServers)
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
			} else if model.IsFirefoxVPNProfile(p) {
				target := "vpn.mozilla.org:443"
				if fc := firefoxvpn.NormalizeConfig(p); fc.SelectionMode == "server" && fc.Server != "" {
					target = fc.Server
					if _, _, err := net.SplitHostPort(target); err != nil {
						target = net.JoinHostPort(target, "443")
					}
				}
				conn, rtt, err := tun.DialBypassTCP(ctx, target, timeout, bypass, settings.DNS.DirectServers)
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
			} else if model.IsNativeHysteriaProfile(p) && p.Settings.Hysteria != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(p.Settings.Hysteria.ServerOverride)), "realm") {
				fail := -1
				tr.TCPingMS = &fail
				tr.TCPingError = "realm P2P (use Real Delay)"
				tr.Error = tr.TCPingError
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
		cfgPath := filepath.Join(r.tmpDir, fmt.Sprintf("batch-test-%s.json", r.uniqueStamp()))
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
							Single:    r.getSingleJob(jobID) != nil,
							ProfileID: p.ID,
							Completed: r.jobDoneCount(jobID),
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
		aRunOpts := aether.RunOptions{
			ListenPort:  aPort,
			ConfigPath:  filepath.Join(aetherDir, aether.BaseConfigFile),
			UpstreamURL: aUpstream,
			SOMark:      aMark,
			LogLevel:    "warn",
		}
		acHop := aether.NormalizeConfig(*aetherHop)
		if aether.NeedsPsiphon(acHop) {
			r.mu.Lock()
			pBinFn := r.psiphonBinFn
			pDir := r.psiphonDir
			r.mu.Unlock()
			if pBinFn != nil {
				aRunOpts.PsiphonBinPath = pBinFn()
			}
			if pDir != "" {
				aRunOpts.PsiphonStateDir = filepath.Join(pDir, "aether-state")
			}
			if acHop.PsiphonMode == "chain" {
				aRunOpts.PsiphonBindPort = aPort + 1
			}
		}
		args, err := aether.BuildArgs(*aetherHop, aRunOpts)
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

		readyPort := aPort
		if acHop.PsiphonMode == "chain" {
			readyPort = aPort + 1
		}
		readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*3, 22)) * time.Second
		if aether.NeedsPsiphon(acHop) || strings.TrimSpace(acHop.HandshakeVia) != "" {
			readyWait = time.Duration(maxInt(settings.Test.TimeoutSec*5, 60)) * time.Second
		}
		if !waitForAetherSOCKS5Ready(ctx, fmt.Sprintf("127.0.0.1:%d", readyPort), readyWait, aDone) {
			if ctx.Err() != nil {
				return failedResult(p.ID, mode, "cancelled")
			}
			return failedResult(p.ID, mode, "aether relay startup timed out")
		}
		aPort = readyPort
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
	cfgPath := filepath.Join(r.tmpDir, fmt.Sprintf("chain-test-%s.json", r.uniqueStamp()))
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
			Single:    r.getSingleJob(jobID) != nil,
			ProfileID: p.ID,
			Completed: r.jobDoneCount(jobID),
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
				Single:    r.getSingleJob(jobID) != nil,
				ProfileID: p.ID,
				Completed: r.jobDoneCount(jobID),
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
						upCfgPath = filepath.Join(r.tmpDir, fmt.Sprintf("aether-up-test-%s.json", r.uniqueStamp()))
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
	aRunOpts := aether.RunOptions{
		ListenPort:  socksPort,
		ConfigPath:  filepath.Join(aetherDir, aether.BaseConfigFile),
		UpstreamURL: upstreamURL,
		SOMark:      soMark,
		LogLevel:    "warn",
	}
	measurePort := socksPort
	ac := aether.NormalizeConfig(p)
	needsPsi := aether.NeedsPsiphon(ac)
	hasHandoff := strings.TrimSpace(ac.HandshakeVia) != ""
	if needsPsi {
		r.mu.Lock()
		pBinFn := r.psiphonBinFn
		pDir := r.psiphonDir
		r.mu.Unlock()
		if pBinFn != nil {
			aRunOpts.PsiphonBinPath = pBinFn()
		}
		if pDir != "" {
			aRunOpts.PsiphonStateDir = filepath.Join(pDir, "aether-state")
		}
		if ac.PsiphonMode == "chain" {
			aRunOpts.PsiphonBindPort = socksPort + 1
			measurePort = socksPort + 1
		}
	}
	if needsPsi || hasHandoff {
		aRunOpts.LogLevel = "info"
	}
	args, err := aether.BuildArgs(p, aRunOpts)
	if err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}

	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()

	cmd := exec.CommandContext(cmdCtx, binPath, args...)
	cmd.Dir = aetherDir
	var stdoutPipe, stderrPipe io.ReadCloser
	psiMode := ac.PsiphonMode
	if needsPsi || hasHandoff {
		stdoutPipe, _ = cmd.StdoutPipe()
		stderrPipe, _ = cmd.StderrPipe()
	}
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
	if upstreamURL != "" || needsPsi || hasHandoff {
		readyWait = time.Duration(maxInt(settings.Test.TimeoutSec*5, 60)) * time.Second
	}
	if (needsPsi || hasHandoff) && (stdoutPipe != nil || stderrPipe != nil) {
		ok, lastErr := waitForAetherLogReady(ctx, stdoutPipe, stderrPipe, fmt.Sprintf("127.0.0.1:%d", measurePort), readyWait, doneCh)
		if !ok {
			if ctx.Err() != nil {
				return failedResult(p.ID, mode, "cancelled")
			}
			if lastErr != "" {
				if psiMode != "" {
					return failedResult(p.ID, mode, "aether psiphon failed: "+lastErr)
				}
				return failedResult(p.ID, mode, "aether handoff failed: "+lastErr)
			}
			return failedResult(p.ID, mode, "aether startup timed out")
		}
	} else if !waitForAetherSOCKS5Ready(ctx, fmt.Sprintf("127.0.0.1:%d", measurePort), readyWait, doneCh) {
		if ctx.Err() != nil {
			return failedResult(p.ID, mode, "cancelled")
		}
		return failedResult(p.ID, mode, "aether startup timed out")
	}

	return measure(measurePort)
}

func (r *Runner) runPsiphonBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	r.mu.Lock()
	pBinFn := r.psiphonBinFn
	pDir := r.psiphonDir
	pActiveFn := r.psiphonActiveFn
	r.mu.Unlock()

	if pBinFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "psiphon binary unavailable"))
		}
		return
	}
	binPath := pBinFn()
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	if abs, err := filepath.Abs(pDir); err == nil {
		pDir = abs
	}
	_ = os.MkdirAll(pDir, 0o755)

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testSinglePsiphonProfile(ctx, jobID, mode, p, total, settings, allProfiles, binPath, pDir, pActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testSinglePsiphonProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	allProfiles map[int64]model.Profile,
	binPath, psiphonDir string,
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
				Single:    r.getSingleJob(jobID) != nil,
				ProfileID: p.ID,
				Completed: r.jobDoneCount(jobID),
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

	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == p.ID && activePort > 0 {
			return measure(activePort)
		}
	}

	var upstreamURL string
	var upCancel context.CancelFunc
	var upCmd *exec.Cmd
	var upCfgPath string
	defer func() {
		if upCancel != nil {
			upCancel()
		}
		if upCmd != nil {
			_ = upCmd.Wait()
		}
		if upCfgPath != "" {
			_ = os.Remove(upCfgPath)
		}
	}()

	bypass := r.currentTUNBypass()
	if p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0 {
		upProf, ok := allProfiles[*p.Settings.DialerProxyID]
		if ok && !upProf.IsCustom && !model.IsPsiphonProtocol(upProf.Protocol) {
			r.mu.Lock()
			aActive := r.aetherActiveFn
			hActive := r.hysteriaActiveFn
			dActive := r.dnsTunnelActiveFn
			r.mu.Unlock()
			switch {
			case strings.EqualFold(upProf.Protocol, "aether"):
				if aActive != nil {
					if id, port, run := aActive(); run && id == upProf.ID && port > 0 {
						upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
					}
				}
			case model.IsNativeHysteriaProfile(upProf):
				if hActive != nil {
					if id, port, run := hActive(); run && id == upProf.ID && port > 0 {
						upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
					}
				}
			case model.IsDNSTunnelProfile(upProf):
				if dActive != nil {
					if id, port, run := dActive(); run && id == upProf.ID && port > 0 {
						upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
					}
				}
			default:
				if r.binPathFn != nil {
					if _, err := os.Stat(r.binPathFn()); err == nil {
						if upPorts, err := allocateFreePorts(1); err == nil {
							if upBytes, err := xraycfg.GenerateTestConfigWithBypass([]model.Profile{upProf}, settings, upPorts, bypass, allProfiles); err == nil {
								_ = os.MkdirAll(r.tmpDir, 0o755)
								upCfgPath = filepath.Join(r.tmpDir, fmt.Sprintf("psiphon-up-test-%s.json", r.uniqueStamp()))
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
		}
	}
	if upstreamURL == "" && bypass.Active {
		if bypassPort := bypass.EffectiveSOCKSPort(); bypassPort > 0 {
			upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", bypassPort)
		}
	}

	ports, err := allocateFreePorts(1)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	socksPort := ports[0]
	testStateDir := filepath.Join(psiphonDir, fmt.Sprintf("test-%s", r.uniqueStamp()))
	_ = os.MkdirAll(testStateDir, 0o755)
	defer os.RemoveAll(testStateDir)
	seedPsiphonTestDB(psiphonDir, testStateDir)

	cfgStr, entriesPath, _, err := psiphon.BuildConfig(p, psiphon.RunOptions{
		Mode:             "bridge",
		ListenPort:       socksPort,
		UpstreamURL:      upstreamURL,
		PsiphonDir:       testStateDir,
		MaterializeFiles: true,
	})
	if err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}
	cfgPath := filepath.Join(testStateDir, "psiphon.json")
	if err := os.WriteFile(cfgPath, []byte(cfgStr), 0o600); err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}

	args := []string{"-config", cfgPath, "-dataRootDirectory", testStateDir}
	if entriesPath != "" {
		args = append(args, "-serverList", entriesPath)
	}
	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()
	cmd := exec.CommandContext(cmdCtx, binPath, args...)
	cmd.Dir = testStateDir
	stderrPipe, pipeErr := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		return failedResult(p.ID, mode, "psiphon start failed: "+shortErr(err))
	}
	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()
	defer func() {
		cmdCancel()
		<-doneCh
	}()

	readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*5, 60)) * time.Second
	var ready bool
	var lastErr string
	if pipeErr == nil {
		ready, lastErr = waitForPsiphonTunnelReady(ctx, stderrPipe, socksPort, readyWait, doneCh)
	} else {
		ready = waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", socksPort), readyWait, doneCh)
	}
	if !ready {
		if ctx.Err() != nil {
			return failedResult(p.ID, mode, "cancelled")
		}
		if lastErr != "" {
			return failedResult(p.ID, mode, "psiphon failed: "+lastErr)
		}
		return failedResult(p.ID, mode, "psiphon startup timed out")
	}

	return measure(socksPort)
}

func (r *Runner) runXrayOverPsiphonBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	r.mu.Lock()
	pBinFn := r.psiphonBinFn
	pDir := r.psiphonDir
	pActiveFn := r.psiphonActiveFn
	r.mu.Unlock()

	if pBinFn == nil || r.binPathFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "psiphon or xray binary unavailable"))
		}
		return
	}
	binPath := pBinFn()
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	if abs, err := filepath.Abs(pDir); err == nil {
		pDir = abs
	}
	_ = os.MkdirAll(pDir, 0o755)

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testXrayOverPsiphonProfile(ctx, jobID, mode, p, total, settings, allProfiles, binPath, pDir, pActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testXrayOverPsiphonProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	allProfiles map[int64]model.Profile,
	psiphonBinPath, psiphonDir string,
	activeFn func() (int64, int, bool),
) model.TestResult {
	relay := findPsiphonRelayHop(p, allProfiles)
	if relay == nil {
		return failedResult(p.ID, mode, "psiphon relay profile not found")
	}
	if _, err := os.Stat(r.binPathFn()); err != nil {
		return failedResult(p.ID, mode, "xray binary unavailable")
	}
	bypass := r.currentTUNBypass()

	var pPort int
	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == relay.ID && activePort > 0 {
			pPort = activePort
		}
	}
	if pPort == 0 {
		ports, err := allocateFreePorts(1)
		if err != nil {
			return failedResult(p.ID, mode, err.Error())
		}
		pPort = ports[0]
		testStateDir := filepath.Join(psiphonDir, fmt.Sprintf("relay-test-%s", r.uniqueStamp()))
		_ = os.MkdirAll(testStateDir, 0o755)
		defer os.RemoveAll(testStateDir)
		seedPsiphonTestDB(psiphonDir, testStateDir)

		var upstreamURL string
		if bypass.Active {
			if bypassPort := bypass.EffectiveSOCKSPort(); bypassPort > 0 {
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", bypassPort)
			}
		}
		cfgStr, entriesPath, _, err := psiphon.BuildConfig(*relay, psiphon.RunOptions{
			Mode:             "bridge",
			ListenPort:       pPort,
			UpstreamURL:      upstreamURL,
			PsiphonDir:       testStateDir,
			MaterializeFiles: true,
		})
		if err != nil {
			return failedResult(p.ID, mode, shortErr(err))
		}
		cfgPath := filepath.Join(testStateDir, "psiphon.json")
		if err := os.WriteFile(cfgPath, []byte(cfgStr), 0o600); err != nil {
			return failedResult(p.ID, mode, shortErr(err))
		}
		args := []string{"-config", cfgPath, "-dataRootDirectory", testStateDir}
		if entriesPath != "" {
			args = append(args, "-serverList", entriesPath)
		}
		pCtx, pCancel := context.WithCancel(ctx)
		defer pCancel()
		pCmd := exec.CommandContext(pCtx, psiphonBinPath, args...)
		pCmd.Dir = testStateDir
		stderrPipe, pipeErr := pCmd.StderrPipe()
		if err := pCmd.Start(); err != nil {
			return failedResult(p.ID, mode, "psiphon relay start failed: "+shortErr(err))
		}
		pDone := make(chan error, 1)
		go func() { pDone <- pCmd.Wait() }()
		defer func() {
			pCancel()
			<-pDone
		}()
		readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*5, 60)) * time.Second
		var ready bool
		var lastErr string
		if pipeErr == nil {
			ready, lastErr = waitForPsiphonTunnelReady(ctx, stderrPipe, pPort, readyWait, pDone)
		} else {
			ready = waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", pPort), readyWait, pDone)
		}
		if !ready {
			if ctx.Err() != nil {
				return failedResult(p.ID, mode, "cancelled")
			}
			if lastErr != "" {
				return failedResult(p.ID, mode, "psiphon relay failed: "+lastErr)
			}
			return failedResult(p.ID, mode, "psiphon relay startup timed out")
		}
	}

	xPorts, err := allocateFreePorts(1)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	testSettings := settings
	testSettings.Core.PsiphonListenPort = pPort
	cfgBytes, err := xraycfg.GenerateTestConfigWithBypass([]model.Profile{p}, testSettings, xPorts, bypass, allProfiles)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}

	_ = os.MkdirAll(r.tmpDir, 0o755)
	cfgPath := filepath.Join(r.tmpDir, fmt.Sprintf("psi-chain-test-%s.json", r.uniqueStamp()))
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
			Single:    r.getSingleJob(jobID) != nil,
			ProfileID: p.ID,
			Completed: r.jobDoneCount(jobID),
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

func (r *Runner) runXrayOverHysteriaBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	r.mu.Lock()
	hBinFn := r.hysteriaBinFn
	hDir := r.hysteriaDir
	hActiveFn := r.hysteriaActiveFn
	r.mu.Unlock()

	if hBinFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "hysteria binary unavailable"))
		}
		return
	}
	hBinPath := hBinFn()
	if abs, err := filepath.Abs(hBinPath); err == nil {
		hBinPath = abs
	}
	if abs, err := filepath.Abs(hDir); err == nil {
		hDir = abs
	}
	_ = os.MkdirAll(hDir, 0o755)

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testXrayOverHysteriaProfile(ctx, jobID, mode, p, total, settings, allProfiles, hBinPath, hDir, hActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testXrayOverHysteriaProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	allProfiles map[int64]model.Profile,
	hBinPath, hysteriaDir string,
	activeFn func() (int64, int, bool),
) model.TestResult {
	hyHop := findHysteriaRelayHop(p, allProfiles)
	if hyHop == nil {
		return failedResult(p.ID, mode, "hysteria relay hop not found")
	}

	var hPort int
	var hCancel context.CancelFunc
	var hDone chan error
	var tmpCfgPath string
	defer func() {
		if hCancel != nil {
			hCancel()
		}
		if hDone != nil {
			<-hDone
		}
		if tmpCfgPath != "" {
			_ = os.Remove(tmpCfgPath)
		}
	}()

	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == hyHop.ID && activePort > 0 {
			hPort = activePort
		}
	}

	bypass := r.currentTUNBypass()
	if hPort == 0 {
		ports, err := allocateFreePorts(1)
		if err != nil {
			return failedResult(p.ID, mode, err.Error())
		}
		hPort = ports[0]

		var soMark int
		if bypass.Active && runtime.GOOS == "linux" {
			soMark = bypass.SOMark
		}
		yamlStr, _, err := hysteria.BuildYAML(*hyHop, hysteria.RunOptions{
			Mode:             "bridge",
			ListenPort:       hPort,
			CoreSettings:     settings.Core,
			HysteriaDir:      hysteriaDir,
			SOMark:           soMark,
			LogLevel:         "warn",
			MaterializeCerts: true,
		})
		if err != nil {
			return failedResult(p.ID, mode, shortErr(err))
		}
		_ = os.MkdirAll(r.tmpDir, 0o755)
		tmpCfgPath = filepath.Join(r.tmpDir, fmt.Sprintf("hysteria-test-%s.yaml", r.uniqueStamp()))
		if err := os.WriteFile(tmpCfgPath, []byte(yamlStr), 0o600); err != nil {
			return failedResult(p.ID, mode, err.Error())
		}

		var hCtx context.Context
		hCtx, hCancel = context.WithCancel(ctx)
		hCmd := exec.CommandContext(hCtx, hBinPath, "client", "-c", tmpCfgPath, "-l", "warn", "--disable-update-check")
		hCmd.Dir = hysteriaDir
		if err := hCmd.Start(); err != nil {
			return failedResult(p.ID, mode, "hysteria relay start failed: "+shortErr(err))
		}
		hDone = make(chan error, 1)
		go func() { hDone <- hCmd.Wait() }()

		readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*2, 12)) * time.Second
		if !waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", hPort), readyWait, hDone) {
			if ctx.Err() != nil {
				return failedResult(p.ID, mode, "cancelled")
			}
			return failedResult(p.ID, mode, "hysteria relay startup timed out")
		}
	}

	xPorts, err := allocateFreePorts(1)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	testSettings := settings
	testSettings.Core.HysteriaListenPort = hPort
	cfgBytes, err := xraycfg.GenerateTestConfigWithBypass([]model.Profile{p}, testSettings, xPorts, bypass, allProfiles)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}

	_ = os.MkdirAll(r.tmpDir, 0o755)
	cfgPath := filepath.Join(r.tmpDir, fmt.Sprintf("chain-test-%s.json", r.uniqueStamp()))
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
			Single:    r.getSingleJob(jobID) != nil,
			ProfileID: p.ID,
			Completed: r.jobDoneCount(jobID),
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

func (r *Runner) runHysteriaBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings) {
	r.mu.Lock()
	hBinFn := r.hysteriaBinFn
	hDir := r.hysteriaDir
	hActiveFn := r.hysteriaActiveFn
	r.mu.Unlock()

	if hBinFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "hysteria binary unavailable"))
		}
		return
	}
	binPath := hBinFn()
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	if abs, err := filepath.Abs(hDir); err == nil {
		hDir = abs
	}
	_ = os.MkdirAll(hDir, 0o755)

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testSingleHysteriaProfile(ctx, jobID, mode, p, total, settings, binPath, hDir, hActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testSingleHysteriaProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	binPath, hysteriaDir string,
	activeFn func() (int64, int, bool),
) model.TestResult {
	measure := func(port int) model.TestResult {
		if mode == ModeDelay {
			return measureRealDelay(ctx, p.ID, port, settings.Test, false)
		}
		return measureSpeed(ctx, p.ID, port, settings.Test, func(liveMbps float64) {
			v := liveMbps
			r.emit(ProgressEvent{
				JobID:     jobID,
				Mode:      ModeSpeed,
				Single:    r.getSingleJob(jobID) != nil,
				ProfileID: p.ID,
				Completed: r.jobDoneCount(jobID),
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

	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == p.ID && activePort > 0 {
			return measure(activePort)
		}
	}

	ports, err := allocateFreePorts(1)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	socksPort := ports[0]

	bypass := r.currentTUNBypass()
	var soMark int
	if bypass.Active && runtime.GOOS == "linux" {
		soMark = bypass.SOMark
	}

	yamlStr, _, err := hysteria.BuildYAML(p, hysteria.RunOptions{
		Mode:             "bridge",
		ListenPort:       socksPort,
		CoreSettings:     settings.Core,
		HysteriaDir:      hysteriaDir,
		SOMark:           soMark,
		LogLevel:         "warn",
		MaterializeCerts: true,
	})
	if err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}

	_ = os.MkdirAll(r.tmpDir, 0o755)
	cfgPath := filepath.Join(r.tmpDir, fmt.Sprintf("hysteria-test-%s.yaml", r.uniqueStamp()))
	if err := os.WriteFile(cfgPath, []byte(yamlStr), 0o600); err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	defer os.Remove(cfgPath)

	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()

	cmd := exec.CommandContext(cmdCtx, binPath, "client", "-c", cfgPath, "-l", "warn", "--disable-update-check")
	cmd.Dir = hysteriaDir
	if err := cmd.Start(); err != nil {
		return failedResult(p.ID, mode, "hysteria start failed: "+shortErr(err))
	}
	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()
	defer func() {
		cmdCancel()
		<-doneCh
	}()

	readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*2, 12)) * time.Second
	if !waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", socksPort), readyWait, doneCh) {
		if ctx.Err() != nil {
			return failedResult(p.ID, mode, "cancelled")
		}
		return failedResult(p.ID, mode, "hysteria startup timed out")
	}

	return measure(socksPort)
}

func (r *Runner) runDNSTunnelBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings) {
	r.mu.Lock()
	dBinFn := r.dnsTunnelBinFn
	dDir := r.dnsTunnelDir
	dActiveFn := r.dnsTunnelActiveFn
	r.mu.Unlock()

	if dBinFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "dnstunnel manager unavailable"))
		}
		return
	}
	binDir := filepath.Dir(dBinFn(dnstunnel.EngineCottenDNS))
	if abs, err := filepath.Abs(dDir); err == nil {
		dDir = abs
	}

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testSingleDNSTunnelProfile(ctx, jobID, mode, p, total, settings, binDir, dDir, dActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testSingleDNSTunnelProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	binDir, dnsDir string,
	activeFn func() (int64, int, bool),
) model.TestResult {
	dnsTestCfg := settings.Test
	dnsTestCfg.TimeoutSec = maxInt(settings.Test.TimeoutSec*3, 20)

	measure := func(port int) model.TestResult {
		if mode == ModeDelay {
			return measureRealDelay(ctx, p.ID, port, dnsTestCfg, true)
		}
		return measureSpeed(ctx, p.ID, port, dnsTestCfg, func(liveMbps float64) {
			v := liveMbps
			r.emit(ProgressEvent{
				JobID:     jobID,
				Mode:      ModeSpeed,
				Single:    r.getSingleJob(jobID) != nil,
				ProfileID: p.ID,
				Completed: r.jobDoneCount(jobID),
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

	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == p.ID && activePort > 0 {
			return measure(activePort)
		}
	}

	ports, err := allocateFreePorts(1)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	socksPort := ports[0]

	bypass := r.currentTUNBypass()
	var soMark int
	if bypass.Active && runtime.GOOS == "linux" {
		soMark = bypass.SOMark
	}

	tmpMgr := dnstunnel.NewManager(binDir, dnsDir, r.tmpDir, nil)
	tmpMgr.SetAutoRestart(false)
	if err := tmpMgr.Start(ctx, p, dnstunnel.RunOptions{
		ListenPort: socksPort,
		LogLevel:   "warn",
		SOMark:     soMark,
	}); err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}
	defer func() { _ = tmpMgr.Stop() }()

	readyCh := make(chan error, 1)
	if !waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", socksPort), 45*time.Second, readyCh) {
		if ctx.Err() != nil {
			return failedResult(p.ID, mode, "cancelled")
		}
		return failedResult(p.ID, mode, "DNS tunnel startup timed out")
	}

	return measure(socksPort)
}

func waitForAetherSOCKS5Ready(ctx context.Context, addr string, maxWait time.Duration, doneCh <-chan error) bool {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false
		case <-doneCh:
			return false
		default:
		}
		if aether.ProbeSOCKS5Ready(addr, 350*time.Millisecond) {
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

func seedPsiphonTestDB(srcDir, dstDir string) {
	if srcDir == "" || dstDir == "" {
		return
	}
	src := filepath.Join(srcDir, "psiphon.boltdb")
	in, err := os.Open(src)
	if err != nil {
		return
	}
	defer in.Close()
	out, err := os.OpenFile(filepath.Join(dstDir, "psiphon.boltdb"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	_, _ = io.Copy(out, in)
	_ = out.Close()
}

func waitForPsiphonTunnelReady(ctx context.Context, stderr io.Reader, port int, maxWait time.Duration, doneCh <-chan error) (bool, string) {
	readyCh := make(chan struct{})
	var lastErrMu sync.Mutex
	var lastErr string

	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 0, 32*1024), 512*1024)
		readySignaled := false
		for sc.Scan() {
			if readySignaled {
				continue
			}
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var n struct {
				NoticeType string         `json:"noticeType"`
				Data       map[string]any `json:"data"`
			}
			if err := json.Unmarshal([]byte(line), &n); err != nil {
				continue
			}
			switch n.NoticeType {
			case "Tunnels":
				if cFloat, ok := n.Data["count"].(float64); ok && int(cFloat) >= 1 {
					readySignaled = true
					close(readyCh)
				}
			case "Error", "InternalError", "UpstreamProxyError", "SocksProxyPortInUse", "HttpProxyPortInUse", "Exiting":
				msg, _ := n.Data["message"].(string)
				if msg == "" {
					if b, err := json.Marshal(n.Data); err == nil {
						msg = string(b)
					}
				}
				if msg != "" &&
					!strings.Contains(msg, "DSL fetch failed") &&
					!strings.Contains(msg, "no broker specs") &&
					!strings.Contains(msg, "tactics request aborted: no capable servers") &&
					!strings.Contains(msg, "old path does not exist") {
					lastErrMu.Lock()
					lastErr = msg
					lastErrMu.Unlock()
				}
			}
		}
	}()

	getLastErr := func() string {
		lastErrMu.Lock()
		defer lastErrMu.Unlock()
		return lastErr
	}

	timer := time.NewTimer(maxWait)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false, getLastErr()
	case <-doneCh:
		return false, getLastErr()
	case <-timer.C:
		return false, getLastErr()
	case <-readyCh:
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; i < 20; i++ {
		if ctx.Err() != nil {
			return false, getLastErr()
		}
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true, ""
		}
		select {
		case <-ctx.Done():
			return false, getLastErr()
		case <-doneCh:
			return false, getLastErr()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return false, getLastErr()
}

func waitForAetherLogReady(ctx context.Context, stdout, stderr io.Reader, addr string, maxWait time.Duration, doneCh <-chan error) (bool, string) {
	readyCh := make(chan struct{})
	var once sync.Once
	var lastErrMu sync.Mutex
	var lastErr string

	scanStream := func(r io.Reader) {
		if r == nil {
			return
		}
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 32*1024), 512*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			low := strings.ToLower(line)
			if strings.Contains(low, "psiphon is ready") ||
				strings.Contains(low, "proxy listening") ||
				strings.Contains(low, "socks5") && strings.Contains(low, "listening") {
				once.Do(func() { close(readyCh) })
			}
			if strings.Contains(low, " error ") || strings.Contains(low, "[error]") || strings.HasPrefix(low, "error:") {
				lastErrMu.Lock()
				lastErr = line
				lastErrMu.Unlock()
			}
		}
	}
	go scanStream(stdout)
	go scanStream(stderr)

	getLastErr := func() string {
		lastErrMu.Lock()
		defer lastErrMu.Unlock()
		return lastErr
	}

	timer := time.NewTimer(maxWait)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false, getLastErr()
	case <-doneCh:
		return false, getLastErr()
	case <-timer.C:
		return false, getLastErr()
	case <-readyCh:
	}

	if waitForAetherSOCKS5Ready(ctx, addr, 3*time.Second, doneCh) {
		return true, ""
	}
	return false, getLastErr()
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
	done := r.incJobDone(jobID)
	r.emit(ProgressEvent{
		JobID:     jobID,
		Mode:      mode,
		Single:    r.getSingleJob(jobID) != nil,
		ProfileID: tr.ProfileID,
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

func (r *Runner) runFirefoxVPNBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	r.mu.Lock()
	ffBinFn := r.ffvpnBinFn
	ffDir := r.ffvpnDir
	ffActiveFn := r.ffvpnActiveFn
	r.mu.Unlock()

	if ffBinFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "Firefox VPN binary unavailable"))
		}
		return
	}
	binPath := ffBinFn()
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	if abs, err := filepath.Abs(ffDir); err == nil {
		ffDir = abs
	}
	_ = os.MkdirAll(ffDir, 0o755)

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testSingleFirefoxVPNProfile(ctx, jobID, mode, p, total, settings, allProfiles, binPath, ffDir, ffActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testSingleFirefoxVPNProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	allProfiles map[int64]model.Profile,
	binPath, ffDir string,
	activeFn func() (int64, int, bool),
) model.TestResult {
	measure := func(port int) model.TestResult {
		if mode == ModeDelay {
			// Pass true for chained so Mozilla ProxyPass wake gets at least 12s (or 2x TimeoutSec).
			return measureRealDelay(ctx, p.ID, port, settings.Test, true)
		}
		return measureSpeed(ctx, p.ID, port, settings.Test, func(liveMbps float64) {
			v := liveMbps
			r.emit(ProgressEvent{
				JobID:     jobID,
				Mode:      ModeSpeed,
				Single:    r.getSingleJob(jobID) != nil,
				ProfileID: p.ID,
				Completed: r.jobDoneCount(jobID),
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

	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == p.ID && activePort > 0 {
			return measure(activePort)
		}
	}

	var upstreamURL string
	var upCancel context.CancelFunc
	var upCmd *exec.Cmd
	var upCfgPath string
	defer func() {
		if upCancel != nil {
			upCancel()
		}
		if upCmd != nil {
			_ = upCmd.Wait()
		}
		if upCfgPath != "" {
			_ = os.Remove(upCfgPath)
		}
	}()

	bypass := r.currentTUNBypass()
	if p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0 {
		upProf, ok := allProfiles[*p.Settings.DialerProxyID]
		if ok && !upProf.IsCustom && !model.IsFirefoxVPNProfile(upProf) {
			r.mu.Lock()
			aActive := r.aetherActiveFn
			pActive := r.psiphonActiveFn
			hActive := r.hysteriaActiveFn
			dActive := r.dnsTunnelActiveFn
			r.mu.Unlock()
			switch {
			case strings.EqualFold(upProf.Protocol, "aether"):
				if aActive != nil {
					if id, port, run := aActive(); run && id == upProf.ID && port > 0 {
						upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
					}
				}
			case model.IsPsiphonProtocol(upProf.Protocol):
				if pActive != nil {
					if id, port, run := pActive(); run && id == upProf.ID && port > 0 {
						upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
					}
				}
			case model.IsNativeHysteriaProfile(upProf):
				if hActive != nil {
					if id, port, run := hActive(); run && id == upProf.ID && port > 0 {
						upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
					}
				}
			case model.IsDNSTunnelProfile(upProf):
				if dActive != nil {
					if id, port, run := dActive(); run && id == upProf.ID && port > 0 {
						upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port)
					}
				}
			default:
				if r.binPathFn != nil {
					if _, err := os.Stat(r.binPathFn()); err == nil {
						if upPorts, err := allocateFreePorts(1); err == nil {
							if upBytes, err := xraycfg.GenerateTestConfigWithBypass([]model.Profile{upProf}, settings, upPorts, bypass, allProfiles); err == nil {
								_ = os.MkdirAll(r.tmpDir, 0o755)
								upCfgPath = filepath.Join(r.tmpDir, fmt.Sprintf("ffvpn-up-test-%s.json", r.uniqueStamp()))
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
		}
	}
	if upstreamURL == "" && bypass.Active {
		if bypassPort := bypass.EffectiveSOCKSPort(); bypassPort > 0 {
			upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", bypassPort)
		}
	}

	ports, err := allocateFreePorts(2)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	socksPort, apiPort := ports[0], ports[1]

	_ = os.MkdirAll(r.tmpDir, 0o755)
	testDir := filepath.Join(r.tmpDir, fmt.Sprintf("ffvpn-test-%s", r.uniqueStamp()))
	if err := os.MkdirAll(testDir, 0o755); err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}
	defer os.RemoveAll(testDir)
	existingCfg := copyFirefoxVPNSeed(ffDir, testDir)

	cfg, _ := firefoxvpn.BuildDaemonConfig(existingCfg, p, firefoxvpn.RunOptions{
		ListenPort:  socksPort,
		APIPort:     apiPort,
		UpstreamURL: upstreamURL,
	})
	rawCfg, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}
	if err := os.WriteFile(filepath.Join(testDir, "config.json"), rawCfg, 0o600); err != nil {
		return failedResult(p.ID, mode, shortErr(err))
	}

	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()
	cmd := exec.CommandContext(cmdCtx, binPath, "-plain", "-data-dir", testDir)
	cmd.Dir = testDir
	if err := cmd.Start(); err != nil {
		return failedResult(p.ID, mode, "arman-vpn-core start failed: "+shortErr(err))
	}
	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()
	defer func() {
		cmdCancel()
		<-doneCh
	}()

	readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*4, 20)) * time.Second
	if !waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", socksPort), readyWait, doneCh) {
		if ctx.Err() != nil {
			return failedResult(p.ID, mode, "cancelled")
		}
		return failedResult(p.ID, mode, "Firefox VPN test startup timed out")
	}
	return measure(socksPort)
}

func (r *Runner) runXrayOverFirefoxVPNBatch(ctx context.Context, jobID string, mode TestMode, profiles []model.Profile, total int, settings model.AppSettings, allProfiles map[int64]model.Profile) {
	r.mu.Lock()
	ffBinFn := r.ffvpnBinFn
	ffDir := r.ffvpnDir
	ffActiveFn := r.ffvpnActiveFn
	r.mu.Unlock()

	if ffBinFn == nil || r.binPathFn == nil {
		for _, p := range profiles {
			r.saveAndEmit(jobID, mode, total, failedResult(p.ID, mode, "Firefox VPN or xray binary unavailable"))
		}
		return
	}
	binPath := ffBinFn()
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	if abs, err := filepath.Abs(ffDir); err == nil {
		ffDir = abs
	}
	_ = os.MkdirAll(ffDir, 0o755)

	for _, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		tr := r.testXrayOverFirefoxVPNProfile(ctx, jobID, mode, p, total, settings, allProfiles, binPath, ffDir, ffActiveFn)
		r.saveAndEmit(jobID, mode, total, tr)
	}
}

func (r *Runner) testXrayOverFirefoxVPNProfile(
	ctx context.Context,
	jobID string,
	mode TestMode,
	p model.Profile,
	total int,
	settings model.AppSettings,
	allProfiles map[int64]model.Profile,
	ffBinPath, ffDir string,
	activeFn func() (int64, int, bool),
) model.TestResult {
	relay := findFirefoxVPNRelayHop(p, allProfiles)
	if relay == nil {
		return failedResult(p.ID, mode, "Firefox VPN relay profile not found")
	}
	if _, err := os.Stat(r.binPathFn()); err != nil {
		return failedResult(p.ID, mode, "xray binary unavailable")
	}
	bypass := r.currentTUNBypass()

	var ffPort int
	if activeFn != nil {
		if activeID, activePort, running := activeFn(); running && activeID == relay.ID && activePort > 0 {
			ffPort = activePort
		}
	}
	if ffPort == 0 {
		ports, err := allocateFreePorts(2)
		if err != nil {
			return failedResult(p.ID, mode, err.Error())
		}
		ffPort = ports[0]
		apiPort := ports[1]
		_ = os.MkdirAll(r.tmpDir, 0o755)
		testDir := filepath.Join(r.tmpDir, fmt.Sprintf("ffvpn-relay-%s", r.uniqueStamp()))
		if err := os.MkdirAll(testDir, 0o755); err != nil {
			return failedResult(p.ID, mode, shortErr(err))
		}
		defer os.RemoveAll(testDir)
		existingCfg := copyFirefoxVPNSeed(ffDir, testDir)

		var upstreamURL string
		if bypass.Active {
			if bypassPort := bypass.EffectiveSOCKSPort(); bypassPort > 0 {
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", bypassPort)
			}
		}
		cfg, _ := firefoxvpn.BuildDaemonConfig(existingCfg, *relay, firefoxvpn.RunOptions{
			ListenPort:  ffPort,
			APIPort:     apiPort,
			UpstreamURL: upstreamURL,
		})
		rawCfg, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return failedResult(p.ID, mode, shortErr(err))
		}
		if err := os.WriteFile(filepath.Join(testDir, "config.json"), rawCfg, 0o600); err != nil {
			return failedResult(p.ID, mode, shortErr(err))
		}

		fCtx, fCancel := context.WithCancel(ctx)
		defer fCancel()
		fCmd := exec.CommandContext(fCtx, ffBinPath, "-plain", "-data-dir", testDir)
		fCmd.Dir = testDir
		if err := fCmd.Start(); err != nil {
			return failedResult(p.ID, mode, "Firefox VPN relay start failed: "+shortErr(err))
		}
		fDone := make(chan error, 1)
		go func() { fDone <- fCmd.Wait() }()
		defer func() {
			fCancel()
			<-fDone
		}()

		readyWait := time.Duration(maxInt(settings.Test.TimeoutSec*4, 20)) * time.Second
		if !waitForAetherTCPReady(ctx, fmt.Sprintf("127.0.0.1:%d", ffPort), readyWait, fDone) {
			if ctx.Err() != nil {
				return failedResult(p.ID, mode, "cancelled")
			}
			return failedResult(p.ID, mode, "Firefox VPN relay startup timed out")
		}
	}

	xPorts, err := allocateFreePorts(1)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}
	testSettings := settings
	testSettings.Core.FirefoxVPNListenPort = ffPort
	cfgBytes, err := xraycfg.GenerateTestConfigWithBypass([]model.Profile{p}, testSettings, xPorts, bypass, allProfiles)
	if err != nil {
		return failedResult(p.ID, mode, err.Error())
	}

	_ = os.MkdirAll(r.tmpDir, 0o755)
	cfgPath := filepath.Join(r.tmpDir, fmt.Sprintf("ffvpn-chain-test-%s.json", r.uniqueStamp()))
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
			Single:    r.getSingleJob(jobID) != nil,
			ProfileID: p.ID,
			Completed: r.jobDoneCount(jobID),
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

func copyFirefoxVPNSeed(srcDir, dstDir string) *firefoxvpn.DaemonConfig {
	if srcDir == "" {
		return nil
	}
	for _, name := range []string{"servers.json", "guardian-route.json"} {
		if b, err := os.ReadFile(filepath.Join(srcDir, name)); err == nil {
			_ = os.WriteFile(filepath.Join(dstDir, name), b, 0o600)
		}
	}
	// Copy accounts folder recursively (secret.key, account.json, credentials.json).
	srcAccDir := filepath.Join(srcDir, "accounts")
	dstAccDir := filepath.Join(dstDir, "accounts")
	_ = filepath.Walk(srcAccDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(srcAccDir, path)
		if err != nil {
			return nil
		}
		target := filepath.Join(dstAccDir, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if b, err := os.ReadFile(path); err == nil {
			_ = os.WriteFile(target, b, 0o600)
		}
		return nil
	})
	if b, err := os.ReadFile(filepath.Join(srcDir, "config.json")); err == nil {
		var cfg firefoxvpn.DaemonConfig
		if json.Unmarshal(b, &cfg) == nil {
			return &cfg
		}
	}
	return nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

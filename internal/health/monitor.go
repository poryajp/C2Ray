package health

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"c2ray/internal/model"
)

// FailoverEvent is emitted when Auto-Failover switches the active server.
type FailoverEvent struct {
	FromProfileID int64  `json:"from_profile_id"`
	ToProfileID   int64  `json:"to_profile_id"`
	ToRemark      string `json:"to_remark"`
	Reason        string `json:"reason"`
	Timestamp     string `json:"timestamp"`
}

// Dependencies decouples Monitor from store/process/api packages.
type Dependencies struct {
	GetSettings    func(ctx context.Context) (model.AppSettings, error)
	IsRunning      func() bool
	ActiveProfile  func(ctx context.Context) (*model.Profile, error)
	ListProfiles   func(ctx context.Context) ([]model.Profile, error)
	SwitchProfile  func(ctx context.Context, id int64) error
	Probe          func(ctx context.Context, socksPort int, probeURL string, timeout time.Duration) error
	OnFailover     func(ev FailoverEvent)
	OnLog          func(level, msg string)
}

// Monitor periodically checks the active tunnel and fails over to the fastest healthy server.
type Monitor struct {
	deps       Dependencies
	mu         sync.Mutex
	failures   int
	lastSwitch time.Time
	nowFn      func() time.Time
}

// NewMonitor builds a health Monitor with DefaultSOCKSProbe if Probe is omitted.
func NewMonitor(deps Dependencies) *Monitor {
	if deps.Probe == nil {
		deps.Probe = DefaultSOCKSProbe
	}
	return &Monitor{
		deps:  deps,
		nowFn: time.Now,
	}
}

// DefaultSOCKSProbe checks tunnel connectivity by fetching probeURL through local SOCKS5.
func DefaultSOCKSProbe(ctx context.Context, socksPort int, probeURL string, timeout time.Duration) error {
	if probeURL == "" {
		probeURL = "https://www.gstatic.com/generate_204"
	}
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		return err
	}
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
	}
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		tr.DialContext = cd.DialContext
	} else {
		tr.DialContext = func(_ context.Context, netw, addr string) (net.Conn, error) {
			return dialer.Dial(netw, addr)
		}
	}
	client := &http.Client{Timeout: timeout, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("probe returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Run loops until ctx is cancelled, polling according to Failover.IntervalSec.
func (m *Monitor) Run(ctx context.Context) {
	for {
		interval := 30 * time.Second
		if m.deps.GetSettings != nil {
			if cfg, err := m.deps.GetSettings(ctx); err == nil && cfg.Failover.IntervalSec >= 10 {
				interval = time.Duration(cfg.Failover.IntervalSec) * time.Second
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			_ = m.CheckOnce(ctx)
		}
	}
}

// CheckOnce performs one health probe and executes failover if threshold and cooldown allow.
func (m *Monitor) CheckOnce(ctx context.Context) bool {
	if m.deps.GetSettings == nil || m.deps.IsRunning == nil || !m.deps.IsRunning() {
		return false
	}
	settings, err := m.deps.GetSettings(ctx)
	if err != nil || !settings.Failover.Enabled {
		m.mu.Lock()
		m.failures = 0
		m.mu.Unlock()
		return false
	}

	active, err := m.deps.ActiveProfile(ctx)
	if err != nil || active == nil {
		return false
	}

	timeout := time.Duration(maxInt(settings.Test.TimeoutSec, 4)) * time.Second
	threshold := maxInt(settings.Failover.FailThreshold, 2)
	if model.IsDNSTunnelProfile(*active) {
		timeout = time.Duration(maxInt(settings.Test.TimeoutSec*3, 20)) * time.Second
		threshold = maxInt(threshold, 4)
	}
	probeErr := m.deps.Probe(ctx, settings.Inbounds.SocksPort, settings.Test.RealDelayURL, timeout)
	if probeErr == nil {
		m.mu.Lock()
		m.failures = 0
		m.mu.Unlock()
		return false
	}

	cooldown := time.Duration(maxInt(settings.Failover.CooldownSec, 30)) * time.Second
	now := m.nowFn()

	m.mu.Lock()
	m.failures++
	fails := m.failures
	inCooldown := !m.lastSwitch.IsZero() && now.Sub(m.lastSwitch) < cooldown
	m.mu.Unlock()

	if m.deps.OnLog != nil {
		m.deps.OnLog("warn", fmt.Sprintf("failover probe failed (%d/%d): %v", fails, threshold, probeErr))
	}

	if fails < threshold || inCooldown {
		return false
	}

	candidates, err := m.deps.ListProfiles(ctx)
	if err != nil {
		return false
	}
	best := pickBestCandidate(candidates, active.ID)
	if best == nil {
		if m.deps.OnLog != nil {
			m.deps.OnLog("warn", "failover triggered but no alternative server available")
		}
		return false
	}

	if err := m.deps.SwitchProfile(ctx, best.ID); err != nil {
		if m.deps.OnLog != nil {
			m.deps.OnLog("error", fmt.Sprintf("failover switch to %s failed: %v", best.Remark, err))
		}
		return false
	}

	m.mu.Lock()
	m.failures = 0
	m.lastSwitch = now
	m.mu.Unlock()

	ev := FailoverEvent{
		FromProfileID: active.ID,
		ToProfileID:   best.ID,
		ToRemark:      best.Remark,
		Reason:        probeErr.Error(),
		Timestamp:     now.UTC().Format(time.RFC3339),
	}
	if m.deps.OnLog != nil {
		m.deps.OnLog("info", fmt.Sprintf("auto-failover switched from %q to %q", active.Remark, best.Remark))
	}
	if m.deps.OnFailover != nil {
		m.deps.OnFailover(ev)
	}
	return true
}

func pickBestCandidate(profiles []model.Profile, excludeID int64) *model.Profile {
	var pool []model.Profile
	for _, p := range profiles {
		if p.ID == excludeID || p.IsCustom {
			continue
		}
		pool = append(pool, p)
	}
	if len(pool) == 0 {
		return nil
	}

	sort.SliceStable(pool, func(i, j int) bool {
		scoreI := candidateScore(pool[i])
		scoreJ := candidateScore(pool[j])
		return scoreI < scoreJ
	})
	chosen := pool[0]
	return &chosen
}

func candidateScore(p model.Profile) int {
	if p.TestResult == nil {
		return 500000
	}
	if p.TestResult.Error != "" {
		return 900000
	}
	if p.TestResult.DelayMS != nil && *p.TestResult.DelayMS > 0 {
		return *p.TestResult.DelayMS
	}
	if p.TestResult.TCPingMS != nil && *p.TestResult.TCPingMS > 0 {
		return 100000 + *p.TestResult.TCPingMS
	}
	return 500000
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

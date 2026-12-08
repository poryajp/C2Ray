package health

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"c2ray/internal/model"
)

func TestMonitorFailoverThresholdCooldownAndCandidateSelection(t *testing.T) {
	ctx := context.Background()
	dFast := 45
	dSlow := 210
	activeID := int64(1)
	var switchedTo int64
	var events []FailoverEvent

	now := time.Now()
	settings := model.DefaultSettings()
	settings.Failover.Enabled = true
	settings.Failover.FailThreshold = 2
	settings.Failover.CooldownSec = 60

	profiles := []model.Profile{
		{ID: 1, Remark: "CurrentBroken", Protocol: "vless"},
		{ID: 2, Remark: "SlowBackup", Protocol: "vless", TestResult: &model.TestResult{DelayMS: &dSlow}},
		{ID: 3, Remark: "FastBackup", Protocol: "vless", TestResult: &model.TestResult{DelayMS: &dFast}},
		{ID: 4, Remark: "ErrorBackup", Protocol: "vless", TestResult: &model.TestResult{Error: "timeout"}},
	}

	probeErr := errors.New("connection reset")
	mon := NewMonitor(Dependencies{
		GetSettings: func(context.Context) (model.AppSettings, error) { return settings, nil },
		IsRunning:   func() bool { return true },
		ActiveProfile: func(context.Context) (*model.Profile, error) {
			for _, p := range profiles {
				if p.ID == activeID {
					cp := p
					return &cp, nil
				}
			}
			return nil, nil
		},
		ListProfiles: func(context.Context) ([]model.Profile, error) { return profiles, nil },
		SwitchProfile: func(_ context.Context, id int64) error {
			switchedTo = id
			activeID = id
			return nil
		},
		Probe: func(context.Context, int, string, time.Duration) error { return probeErr },
		OnFailover: func(ev FailoverEvent) {
			events = append(events, ev)
		},
	})
	mon.nowFn = func() time.Time { return now }

	// 1st failure: below threshold (2)
	if mon.CheckOnce(ctx) {
		t.Fatalf("should not failover on 1st failure")
	}

	// 2nd failure: must switch to FastBackup (ID 3)
	if !mon.CheckOnce(ctx) {
		t.Fatalf("expected failover on 2nd failure")
	}
	if switchedTo != 3 || len(events) != 1 {
		t.Fatalf("expected switch to ID 3, got switchedTo=%d events=%+v", switchedTo, events)
	}

	// Inside cooldown: even 2 more failures must NOT trigger another switch
	now = now.Add(20 * time.Second)
	_ = mon.CheckOnce(ctx)
	if mon.CheckOnce(ctx) {
		t.Fatalf("should not failover during cooldown window")
	}

	// After cooldown: threshold already exceeded -> switches immediately to SlowBackup (ID 2)
	now = now.Add(50 * time.Second)
	if !mon.CheckOnce(ctx) || switchedTo != 2 {
		t.Fatalf("expected switch to ID 2 after cooldown, got switchedTo=%d", switchedTo)
	}
}

func TestMonitorDNSTunnelExtendedTimeoutAndThreshold(t *testing.T) {
	ctx := context.Background()
	var gotTimeout time.Duration
	switched := false

	m := NewMonitor(Dependencies{
		GetSettings: func(context.Context) (model.AppSettings, error) {
			s := model.DefaultSettings()
			s.Failover.Enabled = true
			s.Failover.FailThreshold = 2
			s.Failover.CooldownSec = 30
			s.Test.TimeoutSec = 5
			return s, nil
		},
		IsRunning: func() bool { return true },
		ActiveProfile: func(context.Context) (*model.Profile, error) {
			return &model.Profile{
				ID:       10,
				Protocol: "dnstunnel",
				Address:  "t.example.com",
			}, nil
		},
		ListProfiles: func(context.Context) ([]model.Profile, error) {
			return []model.Profile{
				{ID: 10, Protocol: "dnstunnel", IsActive: true},
				{ID: 11, Protocol: "vless", TestResult: &model.TestResult{DelayMS: intPtr(50)}},
			}, nil
		},
		SwitchProfile: func(context.Context, int64) error {
			switched = true
			return nil
		},
		Probe: func(_ context.Context, _ int, _ string, timeout time.Duration) error {
			gotTimeout = timeout
			return fmt.Errorf("timeout")
		},
	})

	// 3 failures should NOT trigger failover because dnstunnel raises threshold to 4
	for i := 0; i < 3; i++ {
		if m.CheckOnce(ctx) {
			t.Fatalf("did not expect failover on failure %d", i+1)
		}
	}
	if gotTimeout < 20*time.Second {
		t.Fatalf("expected >= 20s timeout for dnstunnel, got %v", gotTimeout)
	}
	if switched {
		t.Fatalf("unexpected switch before 4th failure")
	}
}

func intPtr(v int) *int { return &v }

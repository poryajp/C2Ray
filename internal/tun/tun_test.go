package tun

import (
	"context"
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestBuildRoutePlanAndCapabilities(t *testing.T) {
	cfg := model.DefaultSettings().TUN
	cfg.Enabled = true

	plan := BuildRoutePlan(cfg, []string{"1.2.3.4", "192.168.1.5", "1.2.3.4"})
	if len(plan.Commands) < 6 {
		t.Fatalf("expected route plan commands, got %d", len(plan.Commands))
	}

	joined := make([]string, len(plan.Commands))
	for i, c := range plan.Commands {
		joined[i] = strings.Join(c, " ")
	}
	full := strings.Join(joined, "\n")

	if !strings.Contains(full, "fwmark 255 lookup main pref 9000") {
		t.Fatalf("expected fwmark rule in plan:\n%s", full)
	}
	if !strings.Contains(full, "to 1.2.3.4/32 lookup main pref 9005") {
		t.Fatalf("expected public server bypass rule in plan:\n%s", full)
	}
	if !strings.Contains(full, "route replace default dev c2ray0 table 100") {
		t.Fatalf("expected default route table 100 in plan:\n%s", full)
	}

	mgr := NewManager()
	caps := mgr.Capabilities()
	if caps.OS == "" {
		t.Fatalf("expected OS populated in Capabilities")
	}

	var setupCalls, cleanupCalls int
	var gotIPs []string
	mgr.SetTestHooks(
		func() Capabilities {
			return Capabilities{Supported: true, OS: "linux", TunDevice: true, NetAdmin: true, IPCommand: true}
		},
		func(_ context.Context, cfg model.TUNSettings, ips []string) error {
			setupCalls++
			gotIPs = append([]string(nil), ips...)
			return nil
		},
		func() error {
			cleanupCalls++
			return nil
		},
	)
	if !mgr.Capabilities().Supported {
		t.Fatal("expected mocked Supported capabilities")
	}
	if err := mgr.Setup(context.Background(), cfg, []string{"1.2.3.4"}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if !mgr.Active() || setupCalls != 1 || len(gotIPs) != 1 || gotIPs[0] != "1.2.3.4" {
		t.Fatalf("unexpected Setup state: active=%v calls=%d ips=%v", mgr.Active(), setupCalls, gotIPs)
	}
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if mgr.Active() || cleanupCalls != 1 {
		t.Fatalf("unexpected Cleanup state: active=%v calls=%d", mgr.Active(), cleanupCalls)
	}
}

package tun

import (
	"context"
	"net"
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestBuildRoutePlanAndCapabilities(t *testing.T) {
	cfg := model.DefaultSettings().TUN
	cfg.Enabled = true

	plan := BuildRoutePlan(cfg, []string{"1.2.3.4", "192.168.1.5", "1.2.3.4", "162.159.192.0/24"})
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
	if !strings.Contains(full, "to 162.159.192.0/24 lookup main pref 9005") {
		t.Fatalf("expected public CIDR bypass rule in plan:\n%s", full)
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

func TestNormalizeInterfaceNameAndXrayVersion(t *testing.T) {
	if got := NormalizeInterfaceName("darwin", "c2ray0"); got != "utun10" {
		t.Fatalf("expected darwin fallback utun10, got %q", got)
	}
	if got := NormalizeInterfaceName("darwin", "utun42"); got != "utun42" {
		t.Fatalf("expected utun42 preserved, got %q", got)
	}
	if got := NormalizeInterfaceName("windows", ""); got != "c2ray0" {
		t.Fatalf("expected windows default c2ray0, got %q", got)
	}
	if got := NormalizeInterfaceName("linux", "tun9"); got != "tun9" {
		t.Fatalf("expected linux tun9, got %q", got)
	}

	cases := []struct {
		goos string
		ver  string
		want bool
	}{
		{"linux", "25.1.1", true},
		{"linux", "", true},
		{"windows", "", false},
		{"windows", "25.12.8", false},
		{"windows", "26.9.1", false},
		{"windows", "26.10.0", true},
		{"windows", "v26.10.15", true},
		{"darwin", "27.1.0", true},
		{"darwin", "custom", true},
		{"darwin", "26.9.9", false},
	}
	for _, tc := range cases {
		if got := IsXrayNativeTUNVersion(tc.goos, tc.ver); got != tc.want {
			t.Fatalf("IsXrayNativeTUNVersion(%q, %q) = %v, want %v", tc.goos, tc.ver, got, tc.want)
		}
	}
}

func TestStatePersistenceAndAetherBypassCIDRs(t *testing.T) {
	tmp := t.TempDir()
	mgr := NewManager()
	mgr.Configure(t.TempDir(), tmp, nil)

	want := persistedState{
		OS:                "darwin",
		InterfaceName:     "utun10",
		MacNetworkService: "Wi-Fi",
		MacPrevDNS:        []string{"8.8.8.8"},
		MacDNSChanged:     true,
		BypassRoutes: []persistedRoute{
			{CIDR: "162.159.192.0/24", Gateway: "192.168.1.1"},
		},
	}
	if err := mgr.saveState(want); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	got, err := mgr.loadState()
	if err != nil || got == nil {
		t.Fatalf("loadState: got=%v err=%v", got, err)
	}
	if got.InterfaceName != "utun10" || got.MacNetworkService != "Wi-Fi" || len(got.BypassRoutes) != 1 {
		t.Fatalf("unexpected loaded state: %+v", got)
	}
	mgr.clearState()
	after, err := mgr.loadState()
	if err != nil || after != nil {
		t.Fatalf("expected cleared state, got=%+v err=%v", after, err)
	}

	cidrs := AetherBypassCIDRs()
	if len(cidrs) == 0 {
		t.Fatal("expected non-empty AetherBypassCIDRs")
	}
	for _, c := range cidrs {
		ip, _, err := net.ParseCIDR(c)
		if err != nil || ip.To4() == nil || ip.IsPrivate() {
			t.Fatalf("invalid public IPv4 CIDR %q: %v", c, err)
		}
	}
}

func TestBuildElevatedArgs(t *testing.T) {
	got := BuildElevatedArgs(
		[]string{"-listen", ":2017", "-wait-pid", "999", "--wait-pid=888", "-dev"},
		`C:\c2ray\data`,
		12345,
	)
	joined := strings.Join(got, " ")
	if strings.Contains(joined, "999") || strings.Contains(joined, "888") {
		t.Fatalf("expected stale wait-pid flags stripped, got %v", got)
	}
	if !strings.Contains(joined, "-listen :2017") || !strings.Contains(joined, "-dev") {
		t.Fatalf("expected existing flags preserved, got %v", got)
	}
	if !strings.Contains(joined, `-data-dir C:\c2ray\data`) {
		t.Fatalf("expected -data-dir injected, got %v", got)
	}
	if !strings.HasSuffix(joined, "-wait-pid 12345") {
		t.Fatalf("expected -wait-pid 12345 appended, got %v", got)
	}

	// Do not duplicate -data-dir if already specified.
	gotWithDir := BuildElevatedArgs([]string{"--data-dir=D:\\custom"}, `C:\c2ray\data`, 77)
	if strings.Count(strings.Join(gotWithDir, " "), "data-dir") != 1 {
		t.Fatalf("expected single data-dir flag, got %v", gotWithDir)
	}
}

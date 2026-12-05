package tun

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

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

func TestBypassInfoAndTUNInterfaceDetection(t *testing.T) {
	if !isLikelyTUNInterface("c2ray0", "c2ray0") ||
		!isLikelyTUNInterface("c2ray Wintun", "c2ray0") ||
		!isLikelyTUNInterface("utun10", "utun10") ||
		!isLikelyTUNInterface("tun0", "c2ray0") {
		t.Fatalf("expected TUN interface names to be detected")
	}
	if isLikelyTUNInterface("Ethernet", "c2ray0") || isLikelyTUNInterface("Wi-Fi", "utun10") {
		t.Fatalf("physical interfaces must not be classified as TUN")
	}

	mgr := NewManager()
	mgr.SetTestHooks(
		func() Capabilities { return Capabilities{Supported: true} },
		func(_ context.Context, _ model.TUNSettings, _ []string) error { return nil },
		func() error { return nil },
	)
	cfg := model.DefaultSettings().TUN
	cfg.Enabled = true
	cfg.SOFMark = 277
	if err := mgr.Setup(context.Background(), cfg, nil); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	mgr.SetBypassPort(1823)
	info := mgr.BypassInfo()
	if !info.Active || info.SOMark != 277 || info.SOCKSPort != 1823 {
		t.Fatalf("unexpected BypassInfo after Setup: %+v", info)
	}
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	after := mgr.BypassInfo()
	if after.Active || after.SOCKSPort != 0 {
		t.Fatalf("expected cleared BypassInfo after Cleanup, got %+v", after)
	}
}

func TestDialBypassTCPViaSOCKS5(t *testing.T) {
	// Target echo/listener
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target listen: %v", err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port

	// Minimal SOCKS5 no-auth proxy that records dialed target address
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks listen: %v", err)
	}
	defer socksLn.Close()
	socksPort := socksLn.Addr().(*net.TCPAddr).Port

	dialedCh := make(chan string, 4)
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00}) // no auth

				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					b := make([]byte, l[0])
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					host = string(b)
				default:
					return
				}
				var pBuf [2]byte
				if _, err := io.ReadFull(conn, pBuf[:]); err != nil {
					return
				}
				port := int(binary.BigEndian.Uint16(pBuf[:]))
				upAddr := (&net.TCPAddr{IP: net.ParseIP(host), Port: port}).String()
				dialedCh <- upAddr
				up, err := net.DialTimeout("tcp", upAddr, 200*time.Millisecond)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()

	// Non-loopback IP cannot actually route on loopback without a real NIC, so verify SOCKS5 bypass path
	// with a direct-routable public test IP? Wait: SOCKS5 mock dials whatever IP was passed; if we pass
	// 198.51.100.10 we can inspect dialedCh without needing 198.51.100.10 to exist, OR use socks5 host check.
	// Even better: call DialBypassTCP against 198.51.100.10:targetPort and check dialedCh receives it!
	_ = targetPort
	info := BypassInfo{
		Active:    true,
		SOCKSPort: socksPort,
	}
	c, _, _ := DialBypassTCP(context.Background(), "198.51.100.10:443", 500*time.Millisecond, info, nil)
	if c != nil {
		_ = c.Close()
	}
	select {
	case got := <-dialedCh:
		if got != "198.51.100.10:443" {
			t.Fatalf("expected SOCKS5 bypass dial to 198.51.100.10:443, got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("expected DialBypassTCP to route through SOCKS5 bypass port when Active=true")
	}
}

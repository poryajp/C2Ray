package tun

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"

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

	if !strings.Contains(full, "fwmark 255/0xff lookup main pref 9000") {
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

func TestBypassSOCKSProxyDomainAndIPForwarding(t *testing.T) {
	// 1. Local target TCP server returning a greeting banner.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target listen: %v", err)
	}
	defer targetLn.Close()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("PONG"))
			}(c)
		}
	}()

	// 2. Mock TCP DNS server responding to A query for "vpn.test.invalid." with 198.51.100.42.
	dnsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dns listen: %v", err)
	}
	defer dnsLn.Close()
	dnsPort := dnsLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := dnsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
				if qLen < 12 || qLen > 512 {
					return
				}
				req := make([]byte, qLen)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				// Find end of QNAME + QTYPE(2) + QCLASS(2)
				idx := 12
				for idx < len(req) && req[idx] != 0 {
					idx += 1 + int(req[idx])
				}
				idx += 1 + 4
				if idx > len(req) {
					return
				}
				// Build DNS response with 1 A record: 198.51.100.42
				resp := make([]byte, 0, idx+16)
				resp = append(resp, req[:idx]...)
				resp[2] = 0x81
				resp[3] = 0x80
				resp[6] = 0x00
				resp[7] = 0x01 // ANCOUNT = 1
				resp[10] = 0x00
				resp[11] = 0x00 // ARCOUNT = 0
				// Pointer to QNAME at offset 12 (0xC00C), TYPE A, CLASS IN, TTL 60, RDLEN 4, 198.51.100.42
				resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 198, 51, 100, 42)
				var outLen [2]byte
				binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
				_, _ = conn.Write(outLen[:])
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	// 3. Mock upstream SOCKS5 server (simulating main Xray's tun-bypass-in) verifying literal IP forwarding.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	defer upLn.Close()
	upPort := upLn.Addr().(*net.TCPAddr).Port

	seenMu := make(chan string, 8)
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				m := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, m); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					var ip [4]byte
					_, _ = io.ReadFull(conn, ip[:])
					host = net.IP(ip[:]).String()
				case 0x03:
					var lb [1]byte
					_, _ = io.ReadFull(conn, lb[:])
					b := make([]byte, int(lb[0]))
					_, _ = io.ReadFull(conn, b)
					host = string(b)
				default:
					return
				}
				var pb [2]byte
				_, _ = io.ReadFull(conn, pb[:])
				port := int(binary.BigEndian.Uint16(pb[:]))
				seenMu <- net.JoinHostPort(host, strconvItoa(port))

				// Route DNS port locally to dnsPort, and target traffic locally to targetPort.
				realAddr := (&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: targetPort}).String()
				if port == dnsPort {
					realAddr = (&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: dnsPort}).String()
				}
				up, err := net.DialTimeout("tcp", realAddr, time.Second)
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

	mgr := NewManager()
	mgr.SetTestHooks(
		func() Capabilities { return Capabilities{Supported: true} },
		func(_ context.Context, _ model.TUNSettings, _ []string) error { return nil },
		func() error { return nil },
	)
	cfg := model.DefaultSettings().TUN
	cfg.Enabled = true
	if err := mgr.Setup(context.Background(), cfg, nil); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	mgr.SetBypassPort(upPort)
	proxyPort, err := mgr.StartBypassProxy([]string{net.JoinHostPort("127.0.0.1", strconvItoa(dnsPort))})
	if err != nil || proxyPort <= 0 {
		t.Fatalf("StartBypassProxy failed: port=%d err=%v", proxyPort, err)
	}
	info := mgr.BypassInfo()
	if info.ResolveSOCKSPort != proxyPort || info.EffectiveSOCKSPort() != proxyPort {
		t.Fatalf("expected ResolveSOCKSPort=%d, got %+v", proxyPort, info)
	}

	// Connect through bypassSOCKSProxy using a domain name — it must resolve via TCP DNS first,
	// then forward literal IP 198.51.100.42:<targetPort> over upPort!
	clDialer, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", strconvItoa(proxyPort)), nil, proxy.Direct)
	if err != nil {
		t.Fatalf("proxy.SOCKS5: %v", err)
	}
	conn, err := clDialer.Dial("tcp", net.JoinHostPort("vpn.test.invalid", strconvItoa(targetPort)))
	if err != nil {
		t.Fatalf("Dial via bypassSOCKSProxy: %v", err)
	}
	buf, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(buf) != "PONG" {
		t.Fatalf("expected PONG through bypass proxy, got %q err=%v", string(buf), err)
	}

	var gotDNS, gotTarget bool
	for len(seenMu) > 0 {
		addr := <-seenMu
		if addr == net.JoinHostPort("127.0.0.1", strconvItoa(dnsPort)) {
			gotDNS = true
		}
		if addr == net.JoinHostPort("198.51.100.42", strconvItoa(targetPort)) {
			gotTarget = true
		}
	}
	if !gotTarget {
		t.Fatalf("expected resolved literal IP 198.51.100.42:%d forwarded upstream (gotDNS=%v)", targetPort, gotDNS)
	}

	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if after := mgr.BypassInfo(); after.ResolveSOCKSPort != 0 || after.SOCKSPort != 0 {
		t.Fatalf("expected bypass proxy stopped on Cleanup, got %+v", after)
	}
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var neg bool
	if n < 0 {
		neg = true
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

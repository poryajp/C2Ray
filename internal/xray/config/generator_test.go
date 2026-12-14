package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"c2ray/internal/model"
	"c2ray/internal/tun"
)

func TestGenerateMainConfigProtocolsAndRules(t *testing.T) {
	settings := model.DefaultSettings()
	settings.Mux.Enabled = true
	settings.Fragment.Enabled = true

	// VLESS + Reality + Vision should NOT emit mux, SHOULD emit fragment dialerProxy
	p := model.Profile{
		ID:       1,
		Remark:   "Reality Vision",
		Protocol: "vless",
		Address:  "example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			UUID:        "11111111-1111-1111-1111-111111111111",
			Flow:        "xtls-rprx-vision",
			Network:     "tcp",
			TLS:         "reality",
			SNI:         "www.google.com",
			Fingerprint: "chrome",
			PublicKey:   "pub123",
			ShortID:     "ab12",
		},
	}

	assetsDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(assetsDir, "geoip.dat"), []byte("1234"), 0o644)
	_ = os.WriteFile(filepath.Join(assetsDir, "geosite.dat"), []byte("1234"), 0o644)

	raw, warnings, err := GenerateMainConfigWithWarnings(p, settings, nil, GenerateOptions{
		APIPort:   10085,
		AssetsDir: assetsDir,
	})
	if err != nil {
		t.Fatalf("GenerateMainConfigWithWarnings failed: %v", err)
	}
	if len(warnings) == 0 {
		t.Fatalf("expected warning about Mux skipped for Vision")
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal generated config: %v", err)
	}

	inbounds := doc["inbounds"].([]any)
	if len(inbounds) != 3 {
		t.Fatalf("expected 3 inbounds, got %d", len(inbounds))
	}
	socks := inbounds[1].(map[string]any)
	if int(socks["port"].(float64)) != 1088 {
		t.Fatalf("expected socks port 1088, got %v", socks["port"])
	}
	socksSettings := socks["settings"].(map[string]any)
	if socksSettings["udp"] != true || socksSettings["auth"] != "noauth" {
		t.Fatalf("unexpected socks settings: %+v", socksSettings)
	}

	outbounds := doc["outbounds"].([]any)
	proxy := outbounds[0].(map[string]any)
	if _, hasMux := proxy["mux"]; hasMux {
		t.Fatalf("mux must be skipped for xtls-rprx-vision")
	}
	stream := proxy["streamSettings"].(map[string]any)
	sockopt := stream["sockopt"].(map[string]any)
	if sockopt["dialerProxy"] != "fragment" {
		t.Fatalf("expected dialerProxy=fragment, got %v", sockopt["dialerProxy"])
	}

	if _, hasDNS := doc["dns"]; !hasDNS {
		t.Fatalf("expected dns block in generated config")
	}
}

func TestGenerateBalancerAndTestConfig(t *testing.T) {
	settings := model.DefaultSettings()
	p1 := model.Profile{
		ID: 10, Remark: "Node A", Protocol: "vless", Address: "a.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	}
	p2 := model.Profile{
		ID: 11, Remark: "Node B", Protocol: "vless", Address: "b.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "22222222-2222-2222-2222-222222222222"},
	}

	bg := &model.BalancerGroup{
		ID:                1,
		Name:              "AutoPing",
		Strategy:          "leastPing",
		FallbackProfileID: &p2.ID,
		MemberIDs:         []int64{10, 11},
	}

	raw, err := GenerateMainConfig(model.Profile{}, settings, nil, GenerateOptions{
		APIPort:         10085,
		Balancer:        bg,
		BalancerMembers: []model.Profile{p1, p2},
	})
	if err != nil {
		t.Fatalf("balancer GenerateMainConfig failed: %v", err)
	}
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	if _, ok := doc["observatory"]; !ok {
		t.Fatalf("expected observatory block for leastPing balancer")
	}
	routing := doc["routing"].(map[string]any)
	balancers := routing["balancers"].([]any)
	if len(balancers) != 1 || balancers[0].(map[string]any)["fallbackTag"] != "proxy-11" {
		t.Fatalf("unexpected balancers config: %+v", balancers)
	}

	testBytes, err := GenerateTestConfig([]model.Profile{p1, p2}, settings, []int{20001, 20002})
	if err != nil {
		t.Fatalf("GenerateTestConfig failed: %v", err)
	}
	var testDoc map[string]any
	_ = json.Unmarshal(testBytes, &testDoc)
	if len(testDoc["inbounds"].([]any)) != 2 {
		t.Fatalf("expected 2 test inbounds")
	}

	// TUN mode inbound, sockopt.mark, and dns-out hijack (Linux container behavior)
	settings.TUN.Enabled = true
	settings.TUN.InterfaceName = "c2ray0"
	settings.TUN.SOFMark = 255
	settings.TUN.DNSHijack = true
	tunBytes, err := GenerateMainConfig(p1, settings, nil, GenerateOptions{APIPort: 10085, TargetOS: "linux"})
	if err != nil {
		t.Fatalf("TUN GenerateMainConfig failed: %v", err)
	}
	var tunDoc map[string]any
	_ = json.Unmarshal(tunBytes, &tunDoc)
	inbounds := tunDoc["inbounds"].([]any)
	if len(inbounds) != 4 || inbounds[3].(map[string]any)["protocol"] != "tun" {
		t.Fatalf("expected tun inbound as 4th inbound, got %+v", inbounds)
	}
	proxyStream := tunDoc["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
	if int(proxyStream["sockopt"].(map[string]any)["mark"].(float64)) != 255 {
		t.Fatalf("expected sockopt.mark=255 on proxy outbound")
	}
}

func TestGenerateTUNCrossPlatform(t *testing.T) {
	p1 := model.Profile{
		ID: 10, Remark: "Node A", Protocol: "vless", Address: "a.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	}

	// 1. Windows IPv4-only + WFP leak block + NO sockopt.mark
	winSettings := model.DefaultSettings()
	winSettings.TUN.Enabled = true
	winSettings.TUN.WFPBlockLeak = true
	winSettings.TUN.EnableIPv6 = false
	winRaw, err := GenerateMainConfig(p1, winSettings, nil, GenerateOptions{APIPort: 10085, TargetOS: "windows"})
	if err != nil {
		t.Fatalf("windows GenerateMainConfig: %v", err)
	}
	var winDoc map[string]any
	if err := json.Unmarshal(winRaw, &winDoc); err != nil {
		t.Fatal(err)
	}
	winInb := winDoc["inbounds"].([]any)[3].(map[string]any)["settings"].(map[string]any)
	if winInb["name"] != "c2ray0" || winInb["autoOutboundsInterface"] != "auto" || winInb["guid"] != windowsWintunGUID {
		t.Fatalf("unexpected windows tun settings: %+v", winInb)
	}
	if len(winInb["autoSystemRoutingTable"].([]any)) != 1 || winInb["autoSystemRoutingTable"].([]any)[0] != "0.0.0.0/0" {
		t.Fatalf("expected IPv4-only autoSystemRoutingTable, got %+v", winInb["autoSystemRoutingTable"])
	}
	if len(winInb["autoSystemWfpBlockLeak"].([]any)) != 2 {
		t.Fatalf("expected WFP leak block entries, got %+v", winInb["autoSystemWfpBlockLeak"])
	}
	if stream, ok := winDoc["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any); ok {
		if sock, ok := stream["sockopt"].(map[string]any); ok {
			if _, hasMark := sock["mark"]; hasMark {
				t.Fatalf("windows outbound must not emit Linux sockopt.mark: %+v", sock)
			}
		}
	}

	// 2. macOS Dual-Stack IPv6 + normalized utun10 + NO sockopt.mark
	macSettings := model.DefaultSettings()
	macSettings.TUN.Enabled = true
	macSettings.TUN.InterfaceName = "c2ray0"
	macSettings.TUN.EnableIPv6 = true
	macRaw, err := GenerateMainConfig(p1, macSettings, nil, GenerateOptions{APIPort: 10085, TargetOS: "darwin"})
	if err != nil {
		t.Fatalf("darwin GenerateMainConfig: %v", err)
	}
	var macDoc map[string]any
	if err := json.Unmarshal(macRaw, &macDoc); err != nil {
		t.Fatal(err)
	}
	macInb := macDoc["inbounds"].([]any)[3].(map[string]any)["settings"].(map[string]any)
	if macInb["name"] != "utun10" || macInb["autoOutboundsInterface"] != "auto" {
		t.Fatalf("unexpected darwin tun settings: %+v", macInb)
	}
	if len(macInb["gateway"].([]any)) != 2 || len(macInb["autoSystemRoutingTable"].([]any)) != 2 {
		t.Fatalf("expected dual-stack gateway and autoSystemRoutingTable on darwin, got %+v", macInb)
	}
	if _, hasWFP := macInb["autoSystemWfpBlockLeak"]; hasWFP {
		t.Fatalf("darwin must not emit Windows WFP field")
	}
}

func TestGenerateModernXrayFeatures(t *testing.T) {
	settings := model.DefaultSettings()
	settings.Mux.Enabled = true

	// 1. VLESS + XHTTP (packet-up + extra + xhttpRaw) + TLS (ECH, VCN, PCS, ALPN) + FinalMask + PQ encryption
	p := model.Profile{
		ID:       20,
		Remark:   "Modern XHTTP FinalMask",
		Protocol: "vless",
		Address:  "cdn.example.com",
		Port:     443,
		Network:  "xhttp",
		Security: "tls",
		Settings: model.ProfileSettings{
			UUID:                 "11111111-1111-1111-1111-111111111111",
			Encryption:           "mlkem768x25519plus.native.0rtt.TEST",
			Network:              "xhttp",
			Mode:                 "packet-up",
			Host:                 "cdn.example.com",
			Path:                 "/xhttp",
			ExtraJSON:            `{"scMaxEachPostBytes":1000000}`,
			XHTTPRawJSON:         `{"noGRPCHeader":true}`,
			TLS:                  "tls",
			SNI:                  "cdn.example.com",
			Fingerprint:          "chrome",
			ALPN:                 []string{"h2", "http/1.1"},
			ECHConfigList:        "ECHBASE64",
			ECHForceQuery:        "full",
			VerifyPeerCertByName: "peer.example.com",
			PinnedPeerCertSha256: "SHA256FINGERPRINT",
			FinalMaskJSON:        `{"tcp":[{"type":"header-custom","settings":{"client":[{"string":"GET / HTTP/1.1\r\n\r\n"}]}}]}`,
			SockoptJSON:          `{"tcpFastOpen":true,"tcpMptcp":true}`,
		},
	}

	ob, err := BuildOutbound(p, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound failed: %v", err)
	}
	if _, hasMux := ob["mux"]; hasMux {
		t.Fatalf("mux should be skipped for xhttp")
	}
	user := ob["settings"].(map[string]any)
	if user["encryption"] != "mlkem768x25519plus.native.0rtt.TEST" {
		t.Fatalf("unexpected vless encryption: %v", user["encryption"])
	}

	stream := ob["streamSettings"].(map[string]any)
	xh := stream["xhttpSettings"].(map[string]any)
	if xh["mode"] != "packet-up" || xh["noGRPCHeader"] != true {
		t.Fatalf("unexpected xhttpSettings: %+v", xh)
	}
	if _, ok := xh["extra"].(map[string]any); !ok {
		t.Fatalf("missing xhttp extra object: %+v", xh)
	}
	tlsCfg := stream["tlsSettings"].(map[string]any)
	if tlsCfg["echConfigList"] != "ECHBASE64" || tlsCfg["echForceQuery"] != "full" ||
		tlsCfg["verifyPeerCertByName"] != "peer.example.com" || tlsCfg["pinnedPeerCertSha256"] != "SHA256FINGERPRINT" {
		t.Fatalf("unexpected tlsSettings: %+v", tlsCfg)
	}
	fm, ok := stream["finalmask"].(map[string]any)
	if !ok || len(fm["tcp"].([]any)) != 1 {
		t.Fatalf("missing or invalid finalmask: %+v", stream["finalmask"])
	}
	sockopt := stream["sockopt"].(map[string]any)
	if sockopt["tcpFastOpen"] != true || sockopt["tcpMptcp"] != true {
		t.Fatalf("unexpected sockopt: %+v", sockopt)
	}

	// 2. REALITY with mldsa65Verify + spiderX + gRPC authority
	pReality := model.Profile{
		ID:       21,
		Protocol: "vless",
		Address:  "1.2.3.4",
		Port:     443,
		Settings: model.ProfileSettings{
			UUID:          "22222222-2222-2222-2222-222222222222",
			Network:       "grpc",
			ServiceName:   "mygrpc",
			Authority:     "auth.example.com",
			Mode:          "multi",
			TLS:           "reality",
			SNI:           "www.google.com",
			Fingerprint:   "chrome",
			PublicKey:     "PUBKEY",
			ShortID:       "ab12",
			SpiderX:       "/spx",
			MLDSA65Verify: "PQVKEY",
		},
	}
	obR, err := BuildOutbound(pReality, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound reality failed: %v", err)
	}
	streamR := obR["streamSettings"].(map[string]any)
	if streamR["grpcSettings"].(map[string]any)["authority"] != "auth.example.com" {
		t.Fatalf("missing grpc authority: %+v", streamR["grpcSettings"])
	}
	if streamR["realitySettings"].(map[string]any)["mldsa65Verify"] != "PQVKEY" {
		t.Fatalf("missing mldsa65Verify: %+v", streamR["realitySettings"])
	}

	// 3. Hysteria2 with salamander obfs -> auto finalmask.udp
	pHy2 := model.Profile{
		ID:       22,
		Protocol: "hysteria2",
		Address:  "hy.example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			Password:     "secret",
			SNI:          "hy.example.com",
			Obfs:         "salamander",
			ObfsPassword: "salpw",
		},
	}
	obH, err := BuildOutbound(pHy2, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound hy2 failed: %v", err)
	}
	streamH := obH["streamSettings"].(map[string]any)
	if streamH["network"] != "hysteria" || streamH["hysteriaSettings"].(map[string]any)["auth"] != "secret" {
		t.Fatalf("unexpected hysteria stream: %+v", streamH)
	}
	if _, ok := streamH["finalmask"].(map[string]any)["udp"]; !ok {
		t.Fatalf("expected auto salamander finalmask.udp: %+v", streamH["finalmask"])
	}
}

func TestChainProxyExtraInboundsFakeDNSAndRouteTester(t *testing.T) {
	settings := model.DefaultSettings()
	settings.DNS.FakeDNS = true
	settings.DNS.FakeDNSPool = "198.18.0.0/15"
	settings.DNS.Hosts = map[string]string{"ads.local": "127.0.0.1"}
	settings.Core.AccessLogStream = true

	relayID := int64(100)
	pinnedID := int64(101)
	relay := model.Profile{
		ID: relayID, Remark: "Iran Relay", Protocol: "vless", Address: "relay.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	}
	exitNode := model.Profile{
		ID: 102, Remark: "Foreign Exit", Protocol: "vless", Address: "exit.example.com", Port: 443,
		Settings: model.ProfileSettings{
			UUID:          "22222222-2222-2222-2222-222222222222",
			DialerProxyID: &relayID,
		},
	}
	pinned := model.Profile{
		ID: pinnedID, Remark: "Pinned DE", Protocol: "trojan", Address: "de.example.com", Port: 443,
		Settings: model.ProfileSettings{Password: "pw"},
	}

	allMap := map[int64]model.Profile{
		relay.ID:    relay,
		exitNode.ID: exitNode,
		pinned.ID:   pinned,
	}
	extraInbounds := []model.ExtraInbound{
		{ID: 1, Tag: "extra-in-1", Enabled: true, Protocol: "socks", Listen: "0.0.0.0", Port: 1090, UDP: true, Sniffing: true, TargetProfileID: &pinnedID},
		{ID: 2, Tag: "extra-in-2", Enabled: true, Protocol: "dokodemo-door", Listen: "0.0.0.0", Port: 12345, Sniffing: true, TProxy: "tproxy"},
	}

	raw, _, err := GenerateMainConfigWithWarnings(exitNode, settings, nil, GenerateOptions{
		APIPort:       10085,
		AllProfiles:   allMap,
		ExtraInbounds: extraInbounds,
	})
	if err != nil {
		t.Fatalf("GenerateMainConfigWithWarnings: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	// Verify FakeDNS & Hosts
	if _, ok := doc["fakedns"]; !ok {
		t.Fatalf("expected fakedns block")
	}
	dns := doc["dns"].(map[string]any)
	if dns["hosts"].(map[string]any)["ads.local"] != "127.0.0.1" {
		t.Fatalf("expected dns.hosts entry, got %+v", dns["hosts"])
	}
	// AccessLogStream enabled => access should NOT be "none"
	if doc["log"].(map[string]any)["access"] == "none" {
		t.Fatalf("expected access log stream enabled when AccessLogStream=true")
	}

	// Verify Chain Proxy dialerProxy and dialer-100 outbound
	outbounds := doc["outbounds"].([]any)
	primary := outbounds[0].(map[string]any)
	sock := primary["streamSettings"].(map[string]any)["sockopt"].(map[string]any)
	if sock["dialerProxy"] != "dialer-100" {
		t.Fatalf("expected dialerProxy=dialer-100 on chained outbound, got %+v", sock)
	}
	foundDialer, foundPinned := false, false
	for _, obRaw := range outbounds {
		tag := obRaw.(map[string]any)["tag"]
		if tag == "dialer-100" {
			foundDialer = true
		}
		if tag == "pinned-101" {
			foundPinned = true
		}
	}
	if !foundDialer || !foundPinned {
		t.Fatalf("expected dialer-100 (%v) and pinned-101 (%v) outbounds", foundDialer, foundPinned)
	}

	// Verify Extra Inbounds (3 default + 2 extra = 5)
	inbounds := doc["inbounds"].([]any)
	if len(inbounds) != 5 {
		t.Fatalf("expected 5 inbounds, got %d", len(inbounds))
	}

	// Verify Route Tester
	rules := []model.RoutingRule{
		{Name: "Block Ads", Enabled: true, OutboundTag: "block", Domains: []string{"domain:ads.test"}},
		{Name: "Direct IR", Enabled: true, OutboundTag: "direct", Domains: []string{"geosite:ir"}},
	}
	r1 := TestRoute("sub.ads.test", "443", "tcp", settings, rules, "")
	if r1.OutboundTag != "block" {
		t.Fatalf("expected block for sub.ads.test, got %+v", r1)
	}
	r2 := TestRoute("youtube.com", "443", "tcp", settings, rules, "")
	if r2.OutboundTag != "proxy" {
		t.Fatalf("expected proxy for youtube.com, got %+v", r2)
	}
}

func TestGenerateAetherStandaloneAndChained(t *testing.T) {
	settings := model.DefaultSettings()
	settings.Core.AetherListenPort = 1819
	settings.Mux.Enabled = true
	settings.Fragment.Enabled = true

	// 1. Standalone Aether profile -> loopback socks outbound without mux or fragment
	aetherProf := model.Profile{
		ID:       301,
		Remark:   "Aether MASQUE",
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{Protocol: "masque", Transport: "h2"},
		},
	}
	raw, _, err := GenerateMainConfigWithWarnings(aetherProf, settings, nil, GenerateOptions{
		APIPort:    10085,
		AetherPort: 1819,
	})
	if err != nil {
		t.Fatalf("GenerateMainConfigWithWarnings standalone aether: %v", err)
	}
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	primary := doc["outbounds"].([]any)[0].(map[string]any)
	if primary["protocol"] != "socks" || primary["targetStrategy"] != "ForceIPv4v6" {
		t.Fatalf("unexpected aether primary outbound: %+v", primary)
	}
	if _, hasMux := primary["mux"]; hasMux {
		t.Fatalf("aether outbound must not have mux")
	}
	if _, hasStream := primary["streamSettings"]; hasStream {
		t.Fatalf("aether loopback socks outbound must not have streamSettings/fragment")
	}

	// 2. Aether profile chained over an upstream VLESS relay -> aether-upstream-in + aether-upstream-out
	vlessRelayID := int64(302)
	vlessRelay := model.Profile{
		ID:       vlessRelayID,
		Remark:   "VLESS Relay",
		Protocol: "vless",
		Address:  "relay.example.com",
		Port:     443,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	}
	aetherChained := aetherProf
	aetherChained.Settings.DialerProxyID = &vlessRelayID

	allMap := map[int64]model.Profile{
		aetherChained.ID: aetherChained,
		vlessRelay.ID:    vlessRelay,
	}
	rawChain, _, err := GenerateMainConfigWithWarnings(aetherChained, settings, nil, GenerateOptions{
		APIPort:            10085,
		AetherPort:         1819,
		AetherUpstreamPort: 1822,
		AllProfiles:        allMap,
	})
	if err != nil {
		t.Fatalf("GenerateMainConfigWithWarnings chained aether: %v", err)
	}
	var docChain map[string]any
	_ = json.Unmarshal(rawChain, &docChain)
	foundIn, foundOut := false, false
	for _, ib := range docChain["inbounds"].([]any) {
		m := ib.(map[string]any)
		if m["tag"] == "aether-upstream-in" && int(m["port"].(float64)) == 1822 {
			foundIn = true
		}
	}
	for _, ob := range docChain["outbounds"].([]any) {
		m := ob.(map[string]any)
		if m["tag"] == "aether-upstream-out" && m["protocol"] == "vless" {
			foundOut = true
		}
	}
	if !foundIn || !foundOut {
		t.Fatalf("expected aether-upstream-in (%v) and aether-upstream-out (%v)", foundIn, foundOut)
	}

	// 3. Regular VLESS profile chained THROUGH Aether -> VLESS dialerProxy points to dialer-301 (socks 127.0.0.1:1819)
	aetherID := aetherProf.ID
	vlessOverAether := model.Profile{
		ID:       303,
		Remark:   "VLESS via Aether",
		Protocol: "vless",
		Address:  "exit.example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			UUID:          "22222222-2222-2222-2222-222222222222",
			DialerProxyID: &aetherID,
		},
	}
	allMap2 := map[int64]model.Profile{
		aetherProf.ID:      aetherProf,
		vlessOverAether.ID: vlessOverAether,
	}
	foundA, foundUp := FindActiveAetherProfile(vlessOverAether, GenerateOptions{AllProfiles: allMap2})
	if foundA == nil || foundA.ID != aetherProf.ID || foundUp != nil {
		t.Fatalf("expected FindActiveAetherProfile to find Aether hop 301, got a=%v up=%v", foundA, foundUp)
	}
	chain3, err := BuildOutboundChain(vlessOverAether, settings, "proxy", allMap2)
	if err != nil || len(chain3) != 2 {
		t.Fatalf("expected 2-hop chain for vlessOverAether, got len=%d err=%v", len(chain3), err)
	}
	if _, hasTS := chain3[1]["targetStrategy"]; hasTS {
		t.Fatalf("aether relay hop dialer-301 must omit targetStrategy so exit domains resolve inside WARP")
	}
}

func TestGenerateProtocolSpecificSchemasAndConstraints(t *testing.T) {
	settings := model.DefaultSettings()

	// 1. WireGuard: PSK, AllowedIPs, KeepAlive, NoKernelTun, RemoteDNS, outbound-level targetStrategy & sendThrough, NO network/tls streamSettings
	wgProf := model.Profile{
		ID:       401,
		Protocol: "wireguard",
		Address:  "wg.example.com",
		Port:     51820,
		Settings: model.ProfileSettings{
			WGSecretKey:    "secretKeyBase64=",
			WGPublicKey:    "peerPubKeyBase64=",
			WGPresharedKey: "pskBase64=",
			WGAddress:      []string{"10.7.0.2/32", "fd00::2/128"},
			WGAllowedIPs:   []string{"0.0.0.0/0", "::/0"},
			WGKeepAlive:    25,
			WGMTU:          1280,
			WGReserved:     []int{1, 2, 3},
			WGNoKernelTun:  true,
			WGRemoteDNS:    []string{"1.1.1.1"},
			TargetStrategy: "ForceIPv4",
			SendThrough:    "0.0.0.0",
		},
	}
	wgOut, err := BuildOutbound(wgProf, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound wireguard failed: %v", err)
	}
	if wgOut["targetStrategy"] != "ForceIPv4" || wgOut["sendThrough"] != "0.0.0.0" {
		t.Fatalf("expected outbound-level targetStrategy & sendThrough on wireguard: %+v", wgOut)
	}
	if _, hasStream := wgOut["streamSettings"]; hasStream {
		t.Fatalf("wireguard without finalmask/sockopt must not emit streamSettings: %+v", wgOut["streamSettings"])
	}
	wgSet := wgOut["settings"].(map[string]any)
	if _, hasLegacyDS := wgSet["domainStrategy"]; hasLegacyDS {
		t.Fatalf("wireguard settings must not emit removed domainStrategy: %+v", wgSet)
	}
	if wgSet["noKernelTun"] != true {
		t.Fatalf("expected noKernelTun=true: %+v", wgSet)
	}
	peer := wgSet["peers"].([]any)[0].(map[string]any)
	if peer["preSharedKey"] != "pskBase64=" || peer["keepAlive"] != 25 {
		t.Fatalf("unexpected wireguard peer: %+v", peer)
	}

	// 2. VLESS Vision testpre & testseed + WebSocket top-level host
	vlessVision := model.Profile{
		ID:       402,
		Protocol: "vless",
		Address:  "v.example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			UUID:        "11111111-1111-1111-1111-111111111111",
			Flow:        "xtls-rprx-vision",
			TestPre:     3,
			TestSeed:    []int{800, 400, 700, 200},
			Network:     "tcp",
			TLS:         "reality",
			PublicKey:   "PUBKEY",
			Fingerprint: "none", // must be normalized away from invalid "none"
		},
	}
	vOut, err := BuildOutbound(vlessVision, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound vless vision failed: %v", err)
	}
	vUser := vOut["settings"].(map[string]any)
	if vUser["testpre"] != 3 {
		t.Fatalf("expected testpre=3, got %+v", vUser)
	}
	if vOut["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["fingerprint"] != "chrome" {
		t.Fatalf("expected reality fingerprint fallback to chrome, got %+v", vOut["streamSettings"])
	}

	// 3. Shadowsocks UoTVersion + WebSocket top-level host (not headers.Host)
	ssProf := model.Profile{
		ID:       403,
		Protocol: "shadowsocks",
		Address:  "ss.example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			Method:      "2022-blake3-aes-128-gcm",
			Password:    "key123",
			UOT:         true,
			UoTVersion:  2,
			Network:     "ws",
			Host:        "ws.example.com",
			Path:        "/ws",
			TLS:         "tls",
			Fingerprint: "none", // must be omitted on TLS
		},
	}
	ssOut, err := BuildOutbound(ssProf, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound ss failed: %v", err)
	}
	ssSrv := ssOut["settings"].(map[string]any)
	if ssSrv["uot"] != true || ssSrv["UoTVersion"] != 2 {
		t.Fatalf("unexpected ss UoT config: %+v", ssSrv)
	}
	wsSet := ssOut["streamSettings"].(map[string]any)["wsSettings"].(map[string]any)
	if wsSet["host"] != "ws.example.com" {
		t.Fatalf("expected top-level wsSettings.host, got %+v", wsSet)
	}
	if _, hasFp := ssOut["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["fingerprint"]; hasFp {
		t.Fatalf("tlsSettings must omit fingerprint when set to 'none'")
	}

	// 4. Hysteria2 QUIC params + UDP Hop + Salamander
	hyProf := model.Profile{
		ID:       404,
		Protocol: "hysteria2",
		Address:  "hy.example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			Password:          "authpw",
			Obfs:              "salamander",
			ObfsPassword:      "obfspw",
			UpMbps:            50,
			DownMbps:          200,
			HyCongestion:      "brutal",
			HyUDPIdleTimeout:  90,
			HyMaxIdleTimeout:  45,
			HyKeepAlivePeriod: 15,
			HyDisablePMTU:     true,
			HyUDPHopPorts:     "20000-30000",
			HyUDPHopInterval:  "15-30",
		},
	}
	hyOut, err := BuildOutbound(hyProf, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound hy2 failed: %v", err)
	}
	hyStream := hyOut["streamSettings"].(map[string]any)
	if hyStream["security"] != "tls" {
		t.Fatalf("hysteria2 must force tls security")
	}
	hySet := hyStream["hysteriaSettings"].(map[string]any)
	if hySet["udpIdleTimeout"] != 90 {
		t.Fatalf("expected udpIdleTimeout=90: %+v", hySet)
	}
	if _, hasLegacyUp := hySet["up"]; hasLegacyUp {
		t.Fatalf("hysteriaSettings must not emit legacy up field: %+v", hySet)
	}
	if _, hasLegacyDown := hySet["down"]; hasLegacyDown {
		t.Fatalf("hysteriaSettings must not emit legacy down field: %+v", hySet)
	}
	hyFM := hyStream["finalmask"].(map[string]any)
	if len(hyFM["udp"].([]any)) != 2 {
		t.Fatalf("expected 2 udp masks (salamander + udphop), got %+v", hyFM["udp"])
	}
	qp := hyFM["quicParams"].(map[string]any)
	if qp["congestion"] != "brutal" || qp["brutalUp"] != "50 mbps" || qp["brutalDown"] != "200 mbps" || qp["disablePathMTUDiscovery"] != true {
		t.Fatalf("unexpected hysteria2 quicParams: %+v", qp)
	}

	// 4b. Global Hysteria2 Max Bandwidth fallback (0 = BBR, >0 = Brutal, skipped when profile forces BBR)
	hyMinimal := model.Profile{
		ID:       406,
		Protocol: "hysteria2",
		Address:  "hy-global.example.com",
		Port:     443,
		Settings: model.ProfileSettings{Password: "pw"},
	}
	// Default global 0/0 -> omits finalmask/quicParams so Xray-core uses BBR
	hyDefaultOut, err := BuildOutbound(hyMinimal, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound hy2 default failed: %v", err)
	}
	if _, hasFM := hyDefaultOut["streamSettings"].(map[string]any)["finalmask"]; hasFM {
		t.Fatalf("expected no finalmask when global & profile bandwidth are 0 (BBR mode), got %+v", hyDefaultOut["streamSettings"])
	}
	// Global 100/100 -> injected into quicParams.brutalUp/brutalDown
	settingsWithHyBW := settings
	settingsWithHyBW.Core.HysteriaUpMbps = 100
	settingsWithHyBW.Core.HysteriaDownMbps = 100
	hyGlobalOut, err := BuildOutbound(hyMinimal, settingsWithHyBW, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound hy2 global bw failed: %v", err)
	}
	qpGlobal := hyGlobalOut["streamSettings"].(map[string]any)["finalmask"].(map[string]any)["quicParams"].(map[string]any)
	if qpGlobal["brutalUp"] != "100 mbps" || qpGlobal["brutalDown"] != "100 mbps" {
		t.Fatalf("expected global brutalUp/brutalDown 100 mbps, got %+v", qpGlobal)
	}
	// Profile explicitly locked to bbr -> must NOT inherit global brutal bandwidth
	hyBBR := hyMinimal
	hyBBR.Settings.HyCongestion = "bbr"
	hyBBROut, err := BuildOutbound(hyBBR, settingsWithHyBW, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound hy2 bbr failed: %v", err)
	}
	qpBBR := hyBBROut["streamSettings"].(map[string]any)["finalmask"].(map[string]any)["quicParams"].(map[string]any)
	if qpBBR["congestion"] != "bbr" || qpBBR["brutalUp"] != nil || qpBBR["brutalDown"] != nil {
		t.Fatalf("expected explicit bbr profile to skip global brutal bandwidth, got %+v", qpBBR)
	}

	// 5. mKCP cwndMultiplier & maxSendingWindow + forced security=none
	kcpProf := model.Profile{
		ID:       405,
		Protocol: "vmess",
		Address:  "kcp.example.com",
		Port:     1234,
		Settings: model.ProfileSettings{
			UUID:                "11111111-1111-1111-1111-111111111111",
			Network:             "kcp",
			TLS:                 "tls", // must be forced to none for kcp
			KCPMTU:              1300,
			KCPTTI:              20,
			KCPCwndMultiplier:   2,
			KCPMaxSendingWindow: 1048576,
		},
	}
	kcpOut, err := BuildOutbound(kcpProf, settings, "proxy")
	if err != nil {
		t.Fatalf("BuildOutbound kcp failed: %v", err)
	}
	kcpStream := kcpOut["streamSettings"].(map[string]any)
	if kcpStream["security"] != "none" {
		t.Fatalf("expected kcp security forced to none, got %v", kcpStream["security"])
	}
	kcpSet := kcpStream["kcpSettings"].(map[string]any)
	if kcpSet["cwndMultiplier"] != 2 || kcpSet["maxSendingWindow"] != 1048576 {
		t.Fatalf("unexpected kcpSettings: %+v", kcpSet)
	}
}

func TestMainAndTestConfigTUNBypass(t *testing.T) {
	settings := model.DefaultSettings()
	settings.TUN.Enabled = true
	settings.TUN.SOFMark = 255
	settings.DNS.DirectServers = []string{"223.5.5.5"}

	prof := model.Profile{
		ID:       501,
		Remark:   "Node",
		Protocol: "vless",
		Address:  "vpn.example.com",
		Port:     443,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	}

	// 1. Main config emits tun-bypass-in -> direct when TUNBypassPort > 0
	mainBytes, _, err := GenerateMainConfigWithWarnings(prof, settings, nil, GenerateOptions{
		APIPort:       10085,
		AetherPort:    1819,
		TUNBypassPort: 1823,
		TargetOS:      "windows",
	})
	if err != nil {
		t.Fatalf("GenerateMainConfigWithWarnings: %v", err)
	}
	var mainDoc map[string]any
	_ = json.Unmarshal(mainBytes, &mainDoc)
	foundBypassIn := false
	for _, ib := range mainDoc["inbounds"].([]any) {
		m := ib.(map[string]any)
		if m["tag"] == "tun-bypass-in" && int(m["port"].(float64)) == 1823 {
			foundBypassIn = true
		}
	}
	if !foundBypassIn {
		t.Fatalf("expected tun-bypass-in inbound on port 1823 in main config")
	}
	foundBypassRule := false
	for _, r := range mainDoc["routing"].(map[string]any)["rules"].([]any) {
		m := r.(map[string]any)
		if ins, ok := m["inboundTag"].([]any); ok && len(ins) == 1 && ins[0] == "tun-bypass-in" && m["outboundTag"] == "direct" {
			foundBypassRule = true
		}
	}
	if !foundBypassRule {
		t.Fatalf("expected routing rule tun-bypass-in -> direct in main config")
	}

	// 2. Linux test config injects sockopt.mark and routes test-dns -> direct
	linuxBytes, err := generateTestConfigWithOS([]model.Profile{prof}, settings, []int{21001}, tun.BypassInfo{
		Active: true,
		SOMark: 255,
	}, "linux")
	if err != nil {
		t.Fatalf("generateTestConfigWithOS linux: %v", err)
	}
	var linuxDoc map[string]any
	_ = json.Unmarshal(linuxBytes, &linuxDoc)
	lOut0 := linuxDoc["outbounds"].([]any)[0].(map[string]any)
	lMark := lOut0["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["mark"]
	if int(lMark.(float64)) != 255 {
		t.Fatalf("expected linux test outbound sockopt.mark=255, got %v", lMark)
	}
	if linuxDoc["dns"].(map[string]any)["tag"] != "test-dns" {
		t.Fatalf("expected test-dns block in linux test config")
	}

	// 3. Windows test config injects sockopt.interface, tun-bypass outbound, and test-dns -> tun-bypass
	// while keeping chained loopback aether relay hops free of sockopt.interface.
	aetherProf := model.Profile{ID: 502, Protocol: "aether", Settings: model.ProfileSettings{Aether: &model.AetherProfileConfig{}}}
	aetherID := aetherProf.ID
	chained := prof
	chained.Settings.DialerProxyID = &aetherID
	allMap := map[int64]model.Profile{prof.ID: chained, aetherProf.ID: aetherProf}

	winBytes, err := generateTestConfigWithOS([]model.Profile{prof, chained}, settings, []int{21002, 21003}, tun.BypassInfo{
		Active:            true,
		PhysicalInterface: "Ethernet",
		SOCKSPort:         1823,
	}, "windows", allMap)
	if err != nil {
		t.Fatalf("generateTestConfigWithOS windows: %v", err)
	}
	var winDoc map[string]any
	_ = json.Unmarshal(winBytes, &winDoc)
	wOuts := winDoc["outbounds"].([]any)
	wOut0 := wOuts[0].(map[string]any)
	wIface := wOut0["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["interface"]
	if wIface != "Ethernet" {
		t.Fatalf("expected windows test outbound sockopt.interface=Ethernet, got %v", wIface)
	}
	foundTunBypassOut := false
	for _, ob := range wOuts {
		m := ob.(map[string]any)
		if m["tag"] == "tun-bypass" && m["protocol"] == "socks" {
			foundTunBypassOut = true
		}
		if m["tag"] == "dialer-502" {
			if _, hasStream := m["streamSettings"]; hasStream {
				t.Fatalf("aether loopback relay hop dialer-502 must not carry streamSettings")
			}
		}
	}
	if !foundTunBypassOut {
		t.Fatalf("expected tun-bypass socks outbound in windows test config")
	}
	winDNSRule := winDoc["routing"].(map[string]any)["rules"].([]any)[0].(map[string]any)
	if winDNSRule["outboundTag"] != "tun-bypass" {
		t.Fatalf("expected windows test-dns rule -> tun-bypass, got %+v", winDNSRule)
	}

	// 4. Windows fallback when PhysicalInterface is empty uses dialerProxy = tun-bypass
	winFallbackBytes, err := generateTestConfigWithOS([]model.Profile{prof}, settings, []int{21004}, tun.BypassInfo{
		Active:    true,
		SOCKSPort: 1823,
	}, "windows")
	if err != nil {
		t.Fatalf("generateTestConfigWithOS windows fallback: %v", err)
	}
	var winFallbackDoc map[string]any
	_ = json.Unmarshal(winFallbackBytes, &winFallbackDoc)
	fbDialer := winFallbackDoc["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["dialerProxy"]
	if fbDialer != "tun-bypass" {
		t.Fatalf("expected fallback dialerProxy=tun-bypass, got %v", fbDialer)
	}
}

func TestGenerateDNSTunnelBridgeAndChaining(t *testing.T) {
	settings := model.DefaultSettings()
	settings.Core.DNSTunnelListenPort = 1839
	settings.Mux.Enabled = true

	dnsProf := model.Profile{
		ID:       701,
		Remark:   "CottenMax Bridge",
		Protocol: "dnstunnel",
		Address:  "t.example.com",
		Port:     53,
		Settings: model.ProfileSettings{
			DNSTunnel: &model.DNSTunnelProfileConfig{
				Engine:        "cottendns",
				Domains:       []string{"t.example.com"},
				EncryptionKey: "secret",
			},
		},
	}
	exitVless := model.Profile{
		ID:       702,
		Remark:   "VLESS over DNS Tunnel",
		Protocol: "vless",
		Address:  "exit.example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			UUID:          "11111111-1111-1111-1111-111111111111",
			Network:       "tcp",
			TLS:           "tls",
			DialerProxyID: &dnsProf.ID,
		},
	}

	opts := GenerateOptions{
		APIPort:   10085,
		AssetsDir: t.TempDir(),
		AllProfiles: map[int64]model.Profile{
			701: dnsProf,
			702: exitVless,
		},
	}

	if found := FindActiveDNSTunnelProfile(exitVless, opts); found == nil || found.ID != 701 {
		t.Fatalf("expected FindActiveDNSTunnelProfile to locate 701, got %+v", found)
	}

	raw, err := GenerateMainConfig(exitVless, settings, nil, opts)
	if err != nil {
		t.Fatalf("GenerateMainConfig: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	outbounds := doc["outbounds"].([]any)
	foundDialer := false
	for _, ob := range outbounds {
		m := ob.(map[string]any)
		if m["tag"] == "dialer-701" {
			foundDialer = true
			if m["protocol"] != "socks" {
				t.Fatalf("expected socks protocol for dnstunnel dialer, got %v", m["protocol"])
			}
			if _, hasTS := m["targetStrategy"]; hasTS {
				t.Fatalf("dnstunnel outbound must NOT set targetStrategy")
			}
			srv := m["settings"].(map[string]any)
			if srv["address"] != "127.0.0.1" || int(srv["port"].(float64)) != 1839 {
				t.Fatalf("unexpected dnstunnel socks target: %+v", srv)
			}
		}
	}
	if !foundDialer {
		t.Fatalf("expected dialer-701 outbound in chained config")
	}
}

func TestPsiphonOutboundsAndChaining(t *testing.T) {
	settings := model.DefaultSettings()

	// 1. Standalone Psiphon outbound -> socks 127.0.0.1:1821 with ForceIPv4v6
	psiProf := model.Profile{
		ID:       801,
		Remark:   "Psiphon DE",
		Protocol: "psiphon",
		Settings: model.ProfileSettings{
			Psiphon: &model.PsiphonProfileConfig{Region: "DE"},
		},
	}
	raw, err := GenerateMainConfig(psiProf, settings, nil, GenerateOptions{
		AllProfiles: map[int64]model.Profile{801: psiProf},
	})
	if err != nil {
		t.Fatalf("standalone psiphon GenerateMainConfig failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	proxyOb := doc["outbounds"].([]any)[0].(map[string]any)
	if proxyOb["protocol"] != "socks" {
		t.Fatalf("unexpected psiphon primary outbound: %+v", proxyOb)
	}
	if _, hasTS := proxyOb["targetStrategy"]; hasTS {
		t.Fatalf("psiphon outbound must not set targetStrategy so domains resolve remotely")
	}
	srv := proxyOb["settings"].(map[string]any)
	if int(srv["port"].(float64)) != 1821 {
		t.Fatalf("expected port 1821, got %v", srv["port"])
	}

	// 2. Psiphon chained OVER WireGuard (WARP) -> psiphon-upstream-in (1824) + psiphon-upstream-out (wireguard)
	wgID := int64(802)
	wgProf := model.Profile{
		ID:       wgID,
		Remark:   "WARP WG",
		Protocol: "wireguard",
		Address:  "162.159.192.1",
		Port:     2408,
		Settings: model.ProfileSettings{
			WGSecretKey: "priv",
			WGPublicKey: "pub",
		},
	}
	psiOverWG := psiProf
	psiOverWG.Settings.DialerProxyID = &wgID
	rawOverWG, err := GenerateMainConfig(psiOverWG, settings, nil, GenerateOptions{
		AllProfiles: map[int64]model.Profile{801: psiOverWG, 802: wgProf},
	})
	if err != nil {
		t.Fatalf("psiphon over wg failed: %v", err)
	}
	var docWG map[string]any
	if err := json.Unmarshal(rawOverWG, &docWG); err != nil {
		t.Fatal(err)
	}
	foundIn, foundOut := false, false
	for _, ib := range docWG["inbounds"].([]any) {
		m := ib.(map[string]any)
		if m["tag"] == "psiphon-upstream-in" && int(m["port"].(float64)) == 1824 {
			foundIn = true
		}
	}
	for _, ob := range docWG["outbounds"].([]any) {
		m := ob.(map[string]any)
		if m["tag"] == "psiphon-upstream-out" && m["protocol"] == "wireguard" {
			foundOut = true
		}
	}
	if !foundIn || !foundOut {
		t.Fatalf("expected psiphon-upstream-in (1824) and psiphon-upstream-out (wireguard), got in=%v out=%v", foundIn, foundOut)
	}

	// 3. VLESS chained OVER Psiphon -> dialer-801 without targetStrategy
	psiID := int64(801)
	vlessOverPsi := model.Profile{
		ID:       803,
		Remark:   "VLESS over Psiphon",
		Protocol: "vless",
		Address:  "example.com",
		Port:     443,
		Network:  "tcp",
		Settings: model.ProfileSettings{
			UUID:          "11111111-1111-1111-1111-111111111111",
			DialerProxyID: &psiID,
		},
	}
	rawV, err := GenerateMainConfig(vlessOverPsi, settings, nil, GenerateOptions{
		AllProfiles: map[int64]model.Profile{801: psiProf, 803: vlessOverPsi},
	})
	if err != nil {
		t.Fatalf("vless over psiphon failed: %v", err)
	}
	var docV map[string]any
	if err := json.Unmarshal(rawV, &docV); err != nil {
		t.Fatal(err)
	}
	foundDialer := false
	for _, ob := range docV["outbounds"].([]any) {
		m := ob.(map[string]any)
		if m["tag"] == "dialer-801" {
			foundDialer = true
			if _, hasTS := m["targetStrategy"]; hasTS {
				t.Fatalf("dialer-801 must not set targetStrategy")
			}
		}
	}
	if !foundDialer {
		t.Fatalf("expected dialer-801 outbound")
	}

	// 4. Aether with psiphon_mode="chain" -> outbound targets 1820 (aetherPort+1)
	aetherChain := model.Profile{
		ID:       804,
		Remark:   "Aether Chain",
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{Protocol: "masque", PsiphonMode: "chain"},
		},
	}
	rawAC, err := GenerateMainConfig(aetherChain, settings, nil, GenerateOptions{
		AllProfiles: map[int64]model.Profile{804: aetherChain},
	})
	if err != nil {
		t.Fatalf("aether chain failed: %v", err)
	}
	var docAC map[string]any
	_ = json.Unmarshal(rawAC, &docAC)
	acSrv := docAC["outbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)
	if int(acSrv["port"].(float64)) != 1820 {
		t.Fatalf("expected aether+psiphon chain port 1820, got %v", acSrv["port"])
	}

	// 5. UDP-only targets over Psiphon must be rejected, while Aether MASQUE-H2 over Psiphon is allowed
	for _, udpProf := range []model.Profile{
		{ID: 805, Remark: "WG over Psi", Protocol: "wireguard", Address: "1.1.1.1", Port: 51820, Settings: model.ProfileSettings{WGSecretKey: "a", WGPublicKey: "b", DialerProxyID: &psiID}},
		{ID: 806, Remark: "Hy2 over Psi", Protocol: "hysteria2", Address: "1.1.1.1", Port: 443, Settings: model.ProfileSettings{Password: "pw", DialerProxyID: &psiID}},
		{ID: 807, Remark: "Aether H3 over Psi", Protocol: "aether", Settings: model.ProfileSettings{Aether: &model.AetherProfileConfig{Protocol: "masque", Transport: "h3"}, DialerProxyID: &psiID}},
	} {
		if _, err := GenerateMainConfig(udpProf, settings, nil, GenerateOptions{
			AllProfiles: map[int64]model.Profile{801: psiProf, udpProf.ID: udpProf},
		}); err == nil {
			t.Fatalf("expected UDP-only profile %q over Psiphon to be rejected", udpProf.Remark)
		}
	}
	aetherH2OverPsi := model.Profile{
		ID:       808,
		Remark:   "Aether H2 over Psi",
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether:        &model.AetherProfileConfig{Protocol: "masque", Transport: "h2"},
			DialerProxyID: &psiID,
		},
	}
	if _, err := GenerateMainConfig(aetherH2OverPsi, settings, nil, GenerateOptions{
		AllProfiles: map[int64]model.Profile{801: psiProf, 808: aetherH2OverPsi},
	}); err != nil {
		t.Fatalf("expected Aether MASQUE-H2 over Psiphon to succeed, got: %v", err)
	}
}

func TestGenerateMainConfigFirefoxVPNAndChains(t *testing.T) {
	settings := model.DefaultSettings()
	settings.Mux.Enabled = true

	ffID := int64(901)
	ffProf := model.Profile{
		ID:       ffID,
		Remark:   "Firefox VPN DE",
		Protocol: "firefoxvpn",
		Settings: model.ProfileSettings{
			FirefoxVPN: &model.FirefoxVPNProfileConfig{
				SelectionMode: "country",
				Country:       "de",
			},
		},
	}

	// 1. Pure Firefox VPN profile -> socks outbound to 127.0.0.1:1849, mux skipped
	raw, warnings, err := GenerateMainConfigWithWarnings(ffProf, settings, nil, GenerateOptions{
		FirefoxVPNPort: 1849,
		AllProfiles:    map[int64]model.Profile{901: ffProf},
	})
	if err != nil {
		t.Fatalf("GenerateMainConfig FirefoxVPN failed: %v", err)
	}
	if len(warnings) == 0 {
		t.Fatalf("expected Mux skipped warning for Firefox VPN profile")
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	proxyOut := doc["outbounds"].([]any)[0].(map[string]any)
	if proxyOut["protocol"] != "socks" {
		t.Fatalf("expected socks outbound, got %v", proxyOut["protocol"])
	}
	if _, hasMux := proxyOut["mux"]; hasMux {
		t.Fatalf("mux must be skipped on companion Firefox VPN outbound")
	}
	srv := proxyOut["settings"].(map[string]any)
	if srv["address"] != "127.0.0.1" || int(srv["port"].(float64)) != 1849 {
		t.Fatalf("expected 127.0.0.1:1849, got %+v", srv)
	}

	// 2. Xray VLESS -> Firefox VPN chain -> dialer-901 socks hop
	vlessOverFF := model.Profile{
		ID:       902,
		Remark:   "VLESS over FF",
		Protocol: "vless",
		Address:  "vpn.example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			UUID:          "11111111-1111-1111-1111-111111111111",
			Network:       "tcp",
			DialerProxyID: &ffID,
		},
	}
	rawV, err := GenerateMainConfig(vlessOverFF, settings, nil, GenerateOptions{
		FirefoxVPNPort: 1849,
		AllProfiles:    map[int64]model.Profile{901: ffProf, 902: vlessOverFF},
	})
	if err != nil {
		t.Fatalf("VLESS over FirefoxVPN failed: %v", err)
	}
	var docV map[string]any
	_ = json.Unmarshal(rawV, &docV)
	foundDialer := false
	for _, ob := range docV["outbounds"].([]any) {
		m := ob.(map[string]any)
		if m["tag"] == "dialer-901" {
			foundDialer = true
			if _, hasTS := m["targetStrategy"]; hasTS {
				t.Fatalf("dialer-901 must not set targetStrategy")
			}
			dsrv := m["settings"].(map[string]any)
			if dsrv["address"] != "127.0.0.1" || int(dsrv["port"].(float64)) != 1849 {
				t.Fatalf("expected dialer-901 -> 127.0.0.1:1849, got %+v", dsrv)
			}
		}
	}
	if !foundDialer {
		t.Fatalf("expected dialer-901 outbound in chained Xray config")
	}

	// 3. Firefox VPN -> Xray upstream chain -> firefoxvpn-upstream-in + routing rule
	xrayUpID := int64(903)
	xrayUp := model.Profile{
		ID:       xrayUpID,
		Remark:   "Xray Upstream",
		Protocol: "vless",
		Address:  "up.example.com",
		Port:     443,
		Settings: model.ProfileSettings{UUID: "22222222-2222-2222-2222-222222222222"},
	}
	ffOverXray := model.Profile{
		ID:       904,
		Remark:   "FF over Xray",
		Protocol: "firefoxvpn",
		Settings: model.ProfileSettings{
			FirefoxVPN:    &model.FirefoxVPNProfileConfig{SelectionMode: "fastest"},
			DialerProxyID: &xrayUpID,
		},
	}
	rawR, err := GenerateMainConfig(ffOverXray, settings, nil, GenerateOptions{
		FirefoxVPNPort:         1849,
		FirefoxVPNUpstreamPort: 1852,
		AllProfiles:            map[int64]model.Profile{903: xrayUp, 904: ffOverXray},
	})
	if err != nil {
		t.Fatalf("FirefoxVPN over Xray failed: %v", err)
	}
	var docR map[string]any
	_ = json.Unmarshal(rawR, &docR)
	foundIn := false
	for _, inb := range docR["inbounds"].([]any) {
		m := inb.(map[string]any)
		if m["tag"] == "firefoxvpn-upstream-in" && int(m["port"].(float64)) == 1852 {
			foundIn = true
		}
	}
	if !foundIn {
		t.Fatalf("expected firefoxvpn-upstream-in inbound on port 1852")
	}
	foundRule := false
	for _, rule := range docR["routing"].(map[string]any)["rules"].([]any) {
		m := rule.(map[string]any)
		if inTags, ok := m["inboundTag"].([]any); ok && len(inTags) == 1 && inTags[0] == "firefoxvpn-upstream-in" && m["outboundTag"] == "firefoxvpn-upstream-out" {
			foundRule = true
		}
	}
	if !foundRule {
		t.Fatalf("expected routing rule firefoxvpn-upstream-in -> firefoxvpn-upstream-out")
	}
}

func TestGenerateMainConfigDarwinTUNPhysicalInterface(t *testing.T) {
	settings := model.DefaultSettings()
	settings.TUN.Enabled = true
	p := model.Profile{
		ID:       905,
		Remark:   "FF macOS TUN",
		Protocol: "firefoxvpn",
		Settings: model.ProfileSettings{
			FirefoxVPN: &model.FirefoxVPNProfileConfig{SelectionMode: "fastest"},
		},
	}
	raw, _, err := GenerateMainConfigWithWarnings(p, settings, nil, GenerateOptions{
		TargetOS:             "darwin",
		TUNInterfaceOverride: "utun9",
		TUNPhysicalInterface: "en0",
		TUNBypassPort:        1855,
		FirefoxVPNPort:       1849,
	})
	if err != nil {
		t.Fatalf("GenerateMainConfigWithWarnings failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	foundDirectIface := false
	for _, ob := range doc["outbounds"].([]any) {
		m := ob.(map[string]any)
		if m["tag"] == "direct" {
			ss, _ := m["streamSettings"].(map[string]any)
			so, _ := ss["sockopt"].(map[string]any)
			if so != nil && so["interface"] == "en0" {
				foundDirectIface = true
			}
		}
	}
	if !foundDirectIface {
		t.Fatalf("expected direct outbound on darwin with TUN to bind sockopt.interface=en0")
	}
}

func TestExtraInboundsMultiCompanionCoresAndConflictWarnings(t *testing.T) {
	settings := model.DefaultSettings()
	ffID := int64(2001)
	aetherID := int64(2002)
	psiID := int64(2003)
	hyID := int64(2004)
	dnsID := int64(2005)
	aether2ID := int64(2006)

	ffProf := model.Profile{
		ID:       ffID,
		Remark:   "Firefox Active",
		Protocol: "firefoxvpn",
		Settings: model.ProfileSettings{FirefoxVPN: &model.FirefoxVPNProfileConfig{SelectionMode: "fastest"}},
	}
	aetherProf := model.Profile{
		ID:       aetherID,
		Remark:   "Aether Pinned",
		Protocol: "aether",
		Settings: model.ProfileSettings{Aether: &model.AetherProfileConfig{Protocol: "masque", Transport: "h2"}},
	}
	psiProf := model.Profile{
		ID:       psiID,
		Remark:   "Psiphon Pinned",
		Protocol: "psiphon",
		Settings: model.ProfileSettings{Psiphon: &model.PsiphonProfileConfig{Region: "DE"}},
	}
	hyProf := model.Profile{
		ID:       hyID,
		Remark:   "Hysteria Native Pinned",
		Protocol: "hysteria2",
		Address:  "hy.example.com",
		Port:     443,
		Settings: model.ProfileSettings{Password: "pw", HyCore: "hysteria"},
	}
	dnsProf := model.Profile{
		ID:       dnsID,
		Remark:   "DNS Tunnel Pinned",
		Protocol: "dnstunnel",
		Address:  "t.example.com",
		Port:     53,
		Settings: model.ProfileSettings{DNSTunnel: &model.DNSTunnelProfileConfig{Engine: "soar"}},
	}
	aetherProf2 := model.Profile{
		ID:       aether2ID,
		Remark:   "Aether Second",
		Protocol: "aether",
		Settings: model.ProfileSettings{Aether: &model.AetherProfileConfig{Protocol: "wg"}},
	}

	allMap := map[int64]model.Profile{
		ffID:      ffProf,
		aetherID:  aetherProf,
		psiID:     psiProf,
		hyID:      hyProf,
		dnsID:     dnsProf,
		aether2ID: aetherProf2,
	}

	extraInbounds := []model.ExtraInbound{
		{ID: 1, Tag: "in-aether", Enabled: true, Protocol: "socks", Listen: "0.0.0.0", Port: 2101, TargetProfileID: &aetherID},
		{ID: 2, Tag: "in-psi", Enabled: true, Protocol: "socks", Listen: "0.0.0.0", Port: 2102, TargetProfileID: &psiID},
		{ID: 3, Tag: "in-hy", Enabled: true, Protocol: "socks", Listen: "0.0.0.0", Port: 2103, TargetProfileID: &hyID},
		{ID: 4, Tag: "in-dns", Enabled: true, Protocol: "socks", Listen: "0.0.0.0", Port: 2104, TargetProfileID: &dnsID},
		// Same Firefox profile ID referenced again -> must NOT emit conflict warning
		{ID: 5, Tag: "in-ff-same", Enabled: true, Protocol: "http", Listen: "0.0.0.0", Port: 2105, TargetProfileID: &ffID},
	}

	opts := GenerateOptions{
		APIPort:        10085,
		AetherPort:     2819,
		PsiphonPort:    2821,
		HysteriaPort:   2829,
		DNSTunnelPort:  2839,
		FirefoxVPNPort: 2849,
		AllProfiles:    allMap,
		ExtraInbounds:  extraInbounds,
	}

	if got, _ := FindActiveAetherProfile(ffProf, opts); got == nil || got.ID != aetherID {
		t.Fatalf("expected FindActiveAetherProfile=%d, got %+v", aetherID, got)
	}
	if got, _ := FindActivePsiphonProfile(ffProf, opts); got == nil || got.ID != psiID {
		t.Fatalf("expected FindActivePsiphonProfile=%d, got %+v", psiID, got)
	}
	if got := FindActiveHysteriaProfile(ffProf, opts); got == nil || got.ID != hyID {
		t.Fatalf("expected FindActiveHysteriaProfile=%d, got %+v", hyID, got)
	}
	if got := FindActiveDNSTunnelProfile(ffProf, opts); got == nil || got.ID != dnsID {
		t.Fatalf("expected FindActiveDNSTunnelProfile=%d, got %+v", dnsID, got)
	}
	if got, _ := FindActiveFirefoxVPNProfile(ffProf, opts); got == nil || got.ID != ffID {
		t.Fatalf("expected FindActiveFirefoxVPNProfile=%d, got %+v", ffID, got)
	}

	raw, warnings, err := GenerateMainConfigWithWarnings(ffProf, settings, nil, opts)
	if err != nil {
		t.Fatalf("GenerateMainConfigWithWarnings: %v", err)
	}
	for _, w := range warnings {
		if strings.Contains(w, "Multiple distinct") {
			t.Fatalf("unexpected conflict warning when each core uses a single profile ID: %v", warnings)
		}
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	wantPorts := map[string]int{
		"proxy":                   2849,
		fmt.Sprintf("pinned-%d", aetherID): 2819,
		fmt.Sprintf("pinned-%d", psiID):    2821,
		fmt.Sprintf("pinned-%d", hyID):     2829,
		fmt.Sprintf("pinned-%d", dnsID):    2839,
	}
	gotPorts := map[string]int{}
	for _, obRaw := range doc["outbounds"].([]any) {
		ob := obRaw.(map[string]any)
		tag, _ := ob["tag"].(string)
		if _, wanted := wantPorts[tag]; wanted {
			cfg := ob["settings"].(map[string]any)
			gotPorts[tag] = int(cfg["port"].(float64))
		}
	}
	for tag, wantPort := range wantPorts {
		if gotPorts[tag] != wantPort {
			t.Fatalf("outbound %s port = %d, want %d (all=%v)", tag, gotPorts[tag], wantPort, gotPorts)
		}
	}

	// Now pin a second distinct Aether profile -> must emit a conflict warning for Aether.
	opts.ExtraInbounds = append(opts.ExtraInbounds, model.ExtraInbound{
		ID: 6, Tag: "in-aether-2", Enabled: true, Protocol: "socks", Listen: "0.0.0.0", Port: 2106, TargetProfileID: &aether2ID,
	})
	_, warnings2, err := GenerateMainConfigWithWarnings(ffProf, settings, nil, opts)
	if err != nil {
		t.Fatalf("GenerateMainConfigWithWarnings with conflict: %v", err)
	}
	foundConflict := false
	for _, w := range warnings2 {
		if strings.Contains(w, "Multiple distinct Aether profiles") {
			foundConflict = true
		}
	}
	if !foundConflict {
		t.Fatalf("expected conflict warning for multiple distinct Aether profiles, got %v", warnings2)
	}
}


func TestDialModeVLESSVMessTrojanAndFragmentBypass(t *testing.T) {
	settings := model.DefaultSettings()
	settings.Fragment.Enabled = true

	protocols := []struct {
		name     string
		profile  model.Profile
		dialMode string
	}{
		{
			name: "vless-decoy222",
			profile: model.Profile{
				ID: 1, Remark: "VLESS Decoy", Protocol: "vless", Address: "1.2.3.4", Port: 443,
				Settings: model.ProfileSettings{
					UUID: "11111111-1111-1111-1111-111111111111", Network: "tcp", TLS: "reality",
					PublicKey: "pub", DialMode: "Decoy222.auto.chatgpt.com",
					SockoptJSON: `{"tcpKeepAliveInterval": 30}`,
				},
			},
			dialMode: "Decoy222.auto.chatgpt.com",
		},
		{
			name: "vmess-decoy222",
			profile: model.Profile{
				ID: 2, Remark: "VMess Decoy", Protocol: "vmess", Address: "2.3.4.5", Port: 443,
				Settings: model.ProfileSettings{
					UUID: "22222222-2222-2222-2222-222222222222", Network: "ws", TLS: "tls",
					DialMode: "Decoy222.fullhello.17.chatgpt.com",
				},
			},
			dialMode: "Decoy222.fullhello.17.chatgpt.com",
		},
		{
			name: "trojan-oob",
			profile: model.Profile{
				ID: 3, Remark: "Trojan OOB", Protocol: "trojan", Address: "3.4.5.6", Port: 443,
				Settings: model.ProfileSettings{
					Password: "secret", Network: "tcp", TLS: "tls",
					DialMode: "oob.0,0",
				},
			},
			dialMode: "oob.0,0",
		},
	}

	for _, tc := range protocols {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := buildOutboundChainWithOS(tc.profile, settings, "proxy", nil, "linux")
			if err != nil {
				t.Fatalf("buildOutboundChainWithOS failed: %v", err)
			}
			stream := chain[0]["streamSettings"].(map[string]any)
			sockopt := stream["sockopt"].(map[string]any)
			if sockopt["dialMode"] != tc.dialMode {
				t.Fatalf("sockopt[dialMode] = %v, want %q", sockopt["dialMode"], tc.dialMode)
			}
			if IsDecoy222DialMode(tc.dialMode) {
				if _, hasDP := sockopt["dialerProxy"]; hasDP {
					t.Fatalf("Decoy222 must bypass global fragment dialerProxy, got %v", sockopt["dialerProxy"])
				}
			} else {
				if sockopt["dialerProxy"] != "fragment" {
					t.Fatalf("non-Decoy222 dialMode should keep fragment dialerProxy, got %v", sockopt["dialerProxy"])
				}
			}
		})
	}

	// Verify sockopt_json merge + invalid dialMode rejection
	bad := model.Profile{
		ID: 4, Remark: "Bad DialMode", Protocol: "vless", Address: "1.2.3.4", Port: 443,
		Settings: model.ProfileSettings{
			UUID: "11111111-1111-1111-1111-111111111111", DialMode: "Decoy222.0.chatgpt.com",
		},
	}
	if _, err := BuildOutbound(bad, settings, "proxy"); err == nil {
		t.Fatal("expected invalid dialMode to fail BuildOutbound")
	}
}

func TestFlatOutboundSettingsForXray2612(t *testing.T) {
	settings := model.DefaultSettings()
	cases := []struct {
		name    string
		profile model.Profile
	}{
		{
			name: "vless",
			profile: model.Profile{
				Protocol: "vless", Address: "1.1.1.1", Port: 443,
				Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
			},
		},
		{
			name: "vmess",
			profile: model.Profile{
				Protocol: "vmess", Address: "1.1.1.1", Port: 443,
				Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
			},
		},
		{
			name: "trojan",
			profile: model.Profile{
				Protocol: "trojan", Address: "1.1.1.1", Port: 443,
				Settings: model.ProfileSettings{Password: "pw"},
			},
		},
		{
			name: "shadowsocks",
			profile: model.Profile{
				Protocol: "shadowsocks", Address: "1.1.1.1", Port: 443,
				Settings: model.ProfileSettings{Method: "aes-256-gcm", Password: "pw"},
			},
		},
		{
			name: "socks",
			profile: model.Profile{
				Protocol: "socks", Address: "1.1.1.1", Port: 1080,
				Settings: model.ProfileSettings{Username: "u", Password: "p"},
			},
		},
		{
			name: "http",
			profile: model.Profile{
				Protocol: "http", Address: "1.1.1.1", Port: 8080,
				Settings: model.ProfileSettings{Username: "u", Password: "p"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ob, err := BuildOutbound(tc.profile, settings, "proxy")
			if err != nil {
				t.Fatalf("BuildOutbound(%s): %v", tc.name, err)
			}
			st := ob["settings"].(map[string]any)
			if _, hasVnext := st["vnext"]; hasVnext {
				t.Fatalf("%s outbound must not emit legacy settings.vnext", tc.name)
			}
			if _, hasServers := st["servers"]; hasServers {
				t.Fatalf("%s outbound must not emit legacy settings.servers", tc.name)
			}
			if st["address"] != tc.profile.Address || st["port"] != tc.profile.Port {
				t.Fatalf("%s outbound missing flat address/port: %+v", tc.name, st)
			}
		})
	}
}

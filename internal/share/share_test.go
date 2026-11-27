package share

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseAndRoundTripProtocols(t *testing.T) {
	vlessReality := "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp&security=reality&pbk=PUBKEY123&fp=chrome&sni=www.google.com&sid=ab12&flow=xtls-rprx-vision#Germany+Reality"
	vlessXHTTP := "vless://22222222-2222-2222-2222-222222222222@cdn.example.com:443?type=xhttp&security=tls&path=%2Fxhttp&host=cdn.example.com&mode=auto&sni=cdn.example.com#XHTTP+Node"
	vmessLink := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VMess WS","add":"ws.example.com","port":"443","id":"33333333-3333-3333-3333-333333333333","aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.example.com","path":"/ws","tls":"tls","sni":"ws.example.com"}`))
	trojanLink := "trojan://secretpass@tr.example.com:443?type=grpc&security=tls&serviceName=trgrpc&sni=tr.example.com#Trojan+gRPC"
	ssSIP002 := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:sspass")) + "@ss.example.com:8388#SS+SIP002"
	ss2022 := "ss://2022-blake3-aes-128-gcm:base64key==@ss22.example.com:9000#SS2022"
	wgLink := "wireguard://privKey%3D@wg.example.com:51820?publickey=pubKey%3D&address=10.0.0.2/32&mtu=1420&reserved=1,2,3#WG+Node"

	bundle := strings.Join([]string{vlessReality, vlessXHTTP, vmessLink, trojanLink, ssSIP002, ss2022, wgLink}, "\n")

	// Test raw bundle AND base64-encoded subscription bundle.
	for _, input := range []string{bundle, base64.StdEncoding.EncodeToString([]byte(bundle))} {
		profiles, errs := Parse(input)
		if len(errs) > 0 {
			t.Fatalf("unexpected parse errors: %v", errs)
		}
		if len(profiles) != 7 {
			t.Fatalf("expected 7 profiles, got %d", len(profiles))
		}

		// Round-trip every profile through Serialize -> ParseLine -> Fingerprint match.
		for _, p := range profiles {
			uri, err := Serialize(p)
			if err != nil {
				t.Fatalf("Serialize %s failed: %v", p.Remark, err)
			}
			reparsed, err := ParseLine(uri)
			if err != nil {
				t.Fatalf("re-parse %s (%s) failed: %v", p.Remark, uri, err)
			}
			if Fingerprint(p) != Fingerprint(reparsed) {
				t.Fatalf("fingerprint mismatch on round-trip for %s: %+v vs %+v", p.Remark, p.Settings, reparsed.Settings)
			}
		}
	}
}

func TestParseCustomJSON(t *testing.T) {
	raw := `{"remarks":"My Custom","outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	profiles, errs := Parse(raw)
	if len(errs) > 0 || len(profiles) != 1 {
		t.Fatalf("expected 1 custom profile, got %d (errs=%v)", len(profiles), errs)
	}
	if !profiles[0].IsCustom || profiles[0].Remark != "My Custom" {
		t.Fatalf("unexpected custom profile: %+v", profiles[0])
	}
}

func TestParseAndRoundTripModernXrayFeatures(t *testing.T) {
	fmRaw := `{"tcp":[{"type":"header-custom","settings":{"client":[{"rand":16}]}}]}`
	extraRaw := `{"scMaxEachPostBytes":1000000,"xPaddingBytes":"100-1000"}`

	vlessModern := "vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@edge.example.com:443?" +
		"type=xhttp&mode=packet-up&host=edge.example.com&path=%2Fsplit" +
		"&encryption=mlkem768x25519plus.native.0rtt.TESTKEY" +
		"&security=tls&sni=edge.example.com&fp=chrome&alpn=h2,http/1.1" +
		"&ech=AEj%2BBASE64ECH&echForceQuery=full&vcn=cert.example.com&pcs=SHA256PINHEX" +
		"&extra=" + strings.ReplaceAll(strings.ReplaceAll(extraRaw, "{", "%7B"), "}", "%7D") +
		"&fm=" + strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(fmRaw, "{", "%7B"), "}", "%7D"), "[", "%5B"), "]", "%5D") +
		"#Modern+XHTTP+FinalMask"

	vlessRealityPQ := "vless://bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb@198.51.100.10:443?" +
		"type=raw&security=reality&sni=www.cloudflare.com&fp=firefox&pbk=PUBKEY&sid=12ab&spx=%2Fhello&pqv=MLDSA65KEY&flow=xtls-rprx-vision#Reality+PQ"

	hy2Salamander := "hysteria2://hy2pass@hy.example.com:443?sni=hy.example.com&alpn=h3&obfs=salamander&obfs-password=salpass&pcs=HY2PIN#Hy2+Obfs"

	for _, rawLink := range []string{vlessModern, vlessRealityPQ, hy2Salamander} {
		p, err := ParseLine(rawLink)
		if err != nil {
			t.Fatalf("ParseLine(%s) failed: %v", rawLink, err)
		}
		uri, err := Serialize(p)
		if err != nil {
			t.Fatalf("Serialize(%s) failed: %v", p.Remark, err)
		}
		reparsed, err := ParseLine(uri)
		if err != nil {
			t.Fatalf("re-parse(%s) failed: %v", uri, err)
		}
		if Fingerprint(p) != Fingerprint(reparsed) {
			t.Fatalf("fingerprint mismatch for %s:\norig=%+v\nre=%+v", p.Remark, p.Settings, reparsed.Settings)
		}
	}

	p, err := ParseLine(vlessModern)
	if err != nil {
		t.Fatal(err)
	}
	if p.Settings.Mode != "packet-up" || p.Settings.FinalMaskJSON != fmRaw ||
		p.Settings.ECHConfigList != "AEj+BASE64ECH" || p.Settings.VerifyPeerCertByName != "cert.example.com" ||
		p.Settings.PinnedPeerCertSha256 != "SHA256PINHEX" || p.Settings.Encryption != "mlkem768x25519plus.native.0rtt.TESTKEY" {
		t.Fatalf("modern fields mismatch: %+v", p.Settings)
	}

	pq, err := ParseLine(vlessRealityPQ)
	if err != nil {
		t.Fatal(err)
	}
	if pq.Settings.MLDSA65Verify != "MLDSA65KEY" || pq.Settings.SpiderX != "/hello" {
		t.Fatalf("reality PQ fields mismatch: %+v", pq.Settings)
	}
}

func TestParseAndRoundTripAether(t *testing.T) {
	masqueURI := "aether://162.159.192.1:443?protocol=masque&transport=h2&scan=turbo&noize=aggressive&ip=both&sni=www.cloudflare.com&fp=firefox&fragment=1&fsize=20-40&fdelay=5-15&ech=1&ech_dns=udp%3A%2F%2F1.1.1.1&ech_domain=cloudflare-ech.com&exit_loc=!IR%2CAZ&dns=1.1.1.1&perf=high&zt_team=acme&api_sni=api.cf.test#Aether+MASQUE+H2"
	twoHopURI := "aether://?protocol=wg-over-masque&outer=162.159.193.1:443&inner=162.159.195.1:2408&scan=verified&noize=gfw&keepalive=25&quick_reconnect=1#Aether+Gool+2Hop"

	for _, raw := range []string{masqueURI, twoHopURI} {
		p, err := ParseLine(raw)
		if err != nil {
			t.Fatalf("ParseLine(%s) failed: %v", raw, err)
		}
		if p.Protocol != "aether" || p.Settings.Aether == nil {
			t.Fatalf("expected aether profile, got %+v", p)
		}
		uri, err := Serialize(p)
		if err != nil {
			t.Fatalf("Serialize(%s) failed: %v", p.Remark, err)
		}
		reparsed, err := ParseLine(uri)
		if err != nil {
			t.Fatalf("re-parse(%s) failed: %v", uri, err)
		}
		if Fingerprint(p) != Fingerprint(reparsed) {
			t.Fatalf("aether fingerprint mismatch:\norig=%+v\nre=%+v", p.Settings.Aether, reparsed.Settings.Aether)
		}
	}

	p, err := ParseLine(masqueURI)
	if err != nil {
		t.Fatal(err)
	}
	ac := p.Settings.Aether
	if ac.Protocol != "masque" || ac.Transport != "h2" || ac.ScanMode != "turbo" ||
		!ac.Fragment || ac.FragmentSize != "20-40" || !ac.ECH || ac.ExitLoc != "!IR,AZ" ||
		ac.Team != "acme" || ac.Fingerprint != "firefox" {
		t.Fatalf("unexpected parsed aether fields: %+v", ac)
	}
}

func TestParseAndRoundTripExtendedProtocolFields(t *testing.T) {
	wgExt := "wireguard://privKey%3D@wg.example.com:51820?publickey=pubKey%3D&psk=pskKey%3D&address=10.7.0.2/32,fd00::2/128&allowedips=0.0.0.0/0,::/0&keepalive=25&mtu=1280&reserved=1,2,3&nokerneltun=1&remotedns=1.1.1.1#WG+Full"
	hyExt := "hysteria2://hy2pw@hy.example.com:443?sni=hy.example.com&alpn=h3&obfs=salamander&obfs-password=salpw&upmbps=50&downmbps=200&congestion=brutal&mport=20000-30000&udphopInterval=15-30&udpIdleTimeout=90&maxIdleTimeout=45&keepAlivePeriod=15&disablePathMTUDiscovery=1#Hy2+Full"
	vlessVision := "vless://11111111-1111-1111-1111-111111111111@v.example.com:443?type=tcp&security=reality&pbk=PUBKEY&fp=chrome&sni=www.google.com&flow=xtls-rprx-vision&testpre=2&testseed=800,400,700,200#VLESS+VisionSeed"

	pWG, err := ParseLine(wgExt)
	if err != nil {
		t.Fatalf("ParseLine wgExt: %v", err)
	}
	if pWG.Settings.WGPresharedKey != "pskKey=" || pWG.Settings.WGKeepAlive != 25 || !pWG.Settings.WGNoKernelTun || len(pWG.Settings.WGAllowedIPs) != 2 || len(pWG.Settings.WGRemoteDNS) != 1 {
		t.Fatalf("unexpected parsed wg fields: %+v", pWG.Settings)
	}
	wgURI, err := Serialize(pWG)
	if err != nil {
		t.Fatalf("Serialize wgExt: %v", err)
	}
	pWG2, err := ParseLine(wgURI)
	if err != nil || pWG2.Settings.WGPresharedKey != "pskKey=" || pWG2.Settings.WGKeepAlive != 25 || !pWG2.Settings.WGNoKernelTun {
		t.Fatalf("wg round-trip mismatch: err=%v settings=%+v", err, pWG2.Settings)
	}

	pHy, err := ParseLine(hyExt)
	if err != nil {
		t.Fatalf("ParseLine hyExt: %v", err)
	}
	if pHy.Settings.HyCongestion != "brutal" || pHy.Settings.HyUDPHopPorts != "20000-30000" || pHy.Settings.HyUDPHopInterval != "15-30" || !pHy.Settings.HyDisablePMTU || pHy.Settings.UpMbps != 50 {
		t.Fatalf("unexpected parsed hy2 fields: %+v", pHy.Settings)
	}
	hyURI, err := Serialize(pHy)
	if err != nil {
		t.Fatalf("Serialize hyExt: %v", err)
	}
	pHy2, err := ParseLine(hyURI)
	if err != nil || pHy2.Settings.HyUDPHopPorts != "20000-30000" || pHy2.Settings.HyCongestion != "brutal" {
		t.Fatalf("hy2 round-trip mismatch: err=%v settings=%+v", err, pHy2.Settings)
	}

	pVL, err := ParseLine(vlessVision)
	if err != nil {
		t.Fatalf("ParseLine vlessVision: %v", err)
	}
	if pVL.Settings.TestPre != 2 || len(pVL.Settings.TestSeed) != 4 || pVL.Settings.TestSeed[0] != 800 {
		t.Fatalf("unexpected vless vision fields: %+v", pVL.Settings)
	}
	vlURI, err := Serialize(pVL)
	if err != nil {
		t.Fatalf("Serialize vlessVision: %v", err)
	}
	pVL2, err := ParseLine(vlURI)
	if err != nil || pVL2.Settings.TestPre != 2 || len(pVL2.Settings.TestSeed) != 4 {
		t.Fatalf("vless vision round-trip mismatch: err=%v settings=%+v", err, pVL2.Settings)
	}
}

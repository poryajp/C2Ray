package share

import (
	"encoding/base64"
	"strings"
	"testing"

	"c2ray/internal/model"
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
	psiAetherURI := "aether://162.159.192.1:443?protocol=masque&transport=h2&psiphon=chain&psiphon_region=DE&psiphon_mode=cdn&psiphon_cdn_sets=built-in-cloudflare,built-in-fastly#Aether+Psiphon"
	v250AetherURI := "aether://?protocol=wg-over-masque&transport=h3&handshake_via=DE&nat64=GB%2CNL&opener=stun&sni=www.cloudflare.com%2Ccdnjs.cloudflare.com&insecure=1&route_block=keyword%3Adoubleclick&route_direct=private#Aether+v2.5.0"

	for _, raw := range []string{masqueURI, twoHopURI, psiAetherURI, v250AetherURI} {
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

	p250, err := ParseLine(v250AetherURI)
	if err != nil {
		t.Fatal(err)
	}
	ac250 := p250.Settings.Aether
	if ac250.HandshakeVia != "DE" || ac250.NAT64 != "GB,NL" || ac250.Opener != "stun" ||
		ac250.MasqueSNI != "www.cloudflare.com,cdnjs.cloudflare.com" || !ac250.Insecure ||
		ac250.RouteBlock != "keyword:doubleclick" || ac250.RouteDirect != "private" {
		t.Fatalf("unexpected v2.5.0 parsed aether fields: %+v", ac250)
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

func TestParseAndRoundTripPsiphon(t *testing.T) {
	raw := "psiphon://DE?mode=cdn&run_mode=standalone&cdn_sets=built-in-cloudflare,built-in-fastly&cdn_ips=104.16.0.1&cdn_sni=cdn.example.com&disable_tactics=1&ready_secs=90#Psiphon+DE"
	p, err := ParseLine(raw)
	if err != nil {
		t.Fatalf("ParseLine psiphon failed: %v", err)
	}
	if p.Protocol != "psiphon" || p.Settings.Psiphon == nil {
		t.Fatalf("expected psiphon profile, got %+v", p)
	}
	if p.Settings.Psiphon.Region != "DE" || p.Settings.Psiphon.Mode != "cdn" || p.Settings.Psiphon.RunMode != "standalone" {
		t.Fatalf("unexpected psiphon fields: %+v", p.Settings.Psiphon)
	}
	uri, err := Serialize(p)
	if err != nil {
		t.Fatalf("Serialize psiphon failed: %v", err)
	}
	reparsed, err := ParseLine(uri)
	if err != nil {
		t.Fatalf("re-parse psiphon failed: %v", err)
	}
	if Fingerprint(p) != Fingerprint(reparsed) {
		t.Fatalf("psiphon fingerprint mismatch")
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


func TestParseAndRoundTripHysteria2NativeAndRealm(t *testing.T) {
	multiPortURI := "hysteria2://user1:pass1@example.com:123,5000-6000/?insecure=1&obfs=gecko&obfs-password=gawrgura&pinSHA256=deadbeef&ech=AEv%2BDQ&sni=real.example.com&fastOpen=1&lazy=1&bbrProfile=aggressive#cool-server"
	realmURI := "realm://MYTOKEN@rendezvous.example.com:443/my-realm#Realm+P2P"

	for _, raw := range []string{multiPortURI, realmURI} {
		p, err := ParseLine(raw)
		if err != nil {
			t.Fatalf("ParseLine(%s) failed: %v", raw, err)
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

	mp, err := ParseLine(multiPortURI)
	if err != nil {
		t.Fatal(err)
	}
	if mp.Port != 123 || mp.Settings.HyUDPHopPorts != "123,5000-6000" || mp.Settings.Password != "user1:pass1" || mp.Settings.HyCore != "hysteria" {
		t.Fatalf("unexpected multi-port parse: port=%d hop=%s pass=%s core=%s", mp.Port, mp.Settings.HyUDPHopPorts, mp.Settings.Password, mp.Settings.HyCore)
	}
	if mp.Settings.Hysteria == nil || !mp.Settings.Hysteria.FastOpen || !mp.Settings.Hysteria.Lazy || mp.Settings.Hysteria.BBRProfile != "aggressive" {
		t.Fatalf("unexpected native hysteria fields: %+v", mp.Settings.Hysteria)
	}

	rp, err := ParseLine(realmURI)
	if err != nil {
		t.Fatal(err)
	}
	if rp.Protocol != "hysteria2" || rp.Settings.HyCore != "hysteria" || rp.Settings.Hysteria == nil || !strings.HasPrefix(rp.Settings.Hysteria.ServerOverride, "realm://") {
		t.Fatalf("unexpected realm parse: %+v", rp)
	}
}

func TestParseAndRoundTripDNSTunnelProtocols(t *testing.T) {
	masterProf := mustParseDNSTest(t, "masterdns://"+base64.RawURLEncoding.EncodeToString([]byte(`{"schema":"whitedns.profile","version":1,"profile":{"name":"Master1","server":{"domain":"m.example.com","encryption_key":"k1","encryption_method":1},"resolvers":["1.1.1.1:53"]}}`)))
	stormProf := mustParseDNSTest(t, "stormdns://"+base64.RawURLEncoding.EncodeToString([]byte(`{"schema":"whitedns.profile","version":1,"profile":{"name":"Storm1","server":{"domain":"s.example.com","encryption_key":"k2","encryption_method":2}}}`)))
	cottenProf := mustParseDNSTest(t, "cottendns://"+base64.RawURLEncoding.EncodeToString([]byte(`{"schema":"whitedns.profile","version":1,"profile":{"name":"CottenMax1","server":{"domain":"c.example.com","encryption_key":"k3","encryption_method":3},"cottenSettings":{"tunnelMode":"cottenmax","configPreset":"speed","transportMode":"auto","ipMode":"auto","cottenMaxOptions":{"trafficProfile":"low","lowReductionPct":40,"fecDownloadEnabled":true,"fecDataShards":4,"fecParityShards":1,"standbyDomains":["sb.example.com"]}}}}`)))
	soarProf := mustParseDNSTest(t, "soar://"+base64.RawURLEncoding.EncodeToString([]byte(`{"schema":"whitedns.profile","version":1,"profile":{"name":"Soar1","server":{"domain":"soar.example.com","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"soarSettings":{"transport":"auto","discovery":true,"country":"IR","safeQName":101,"maxQName":253}}}`)))

	for _, p := range []struct {
		name string
		prof model.Profile
	}{
		{"master", masterProf},
		{"storm", stormProf},
		{"cottenmax", cottenProf},
		{"soar", soarProf},
	} {
		uri, err := Serialize(p.prof)
		if err != nil {
			t.Fatalf("Serialize(%s): %v", p.name, err)
		}
		reparsed, err := ParseLine(uri)
		if err != nil {
			t.Fatalf("ParseLine(%s): %v", p.name, err)
		}
		if Fingerprint(p.prof) != Fingerprint(reparsed) {
			t.Fatalf("Fingerprint mismatch for %s", p.name)
		}
	}

	// Test raw TOML import via Parse()
	tomlInput := "DOMAINS = [\"toml.example.com\"]\nDATA_ENCRYPTION_METHOD = 1\nENCRYPTION_KEY = \"abc\"\nTUNNEL_MODE = \"cottenmax\"\n"
	parsed, errs := Parse(tomlInput)
	if len(errs) > 0 || len(parsed) != 1 || parsed[0].Protocol != "dnstunnel" {
		t.Fatalf("expected 1 dnstunnel profile from TOML, got %+v (errs=%v)", parsed, errs)
	}
}

func mustParseDNSTest(t *testing.T, link string) model.Profile {
	t.Helper()
	p, err := ParseLine(link)
	if err != nil {
		t.Fatalf("ParseLine(%s): %v", link, err)
	}
	return p
}

func TestParseAndRoundTripFirefoxVPN(t *testing.T) {
	bTrue := true
	bFalse := false
	orig := model.Profile{
		Remark:   "Firefox DE",
		Protocol: "firefoxvpn",
		Address:  "de",
		Port:     443,
		Network:  "h3",
		Security: "tls",
		Settings: model.ProfileSettings{
			FirefoxVPN: &model.FirefoxVPNProfileConfig{
				SelectionMode:       "country",
				Country:             "de",
				AccountID:           "secret-acc-id",
				Transport:           "h3",
				IPVersion:           "dual",
				UpstreamConnections: 4,
				MaxConnections:      512,
				IdleSleep:           "10m",
				HelloSplit:          "sni",
				SharedRelayEnabled:  &bTrue,
				APIRelayEnabled:     true,
				APIRelay:            "https://relay.example.workers.dev/?secret=topsecret",
				APIRelayECH:         "require",
				APIRelayECHConfig:   "cloudflare-ech.com",
				WarpEnabled:         &bTrue,
				WarpAlways:          true,
				WarpOnly:            false,
				DNSServers:          []string{"https://1.1.1.1/dns-query", "8.8.8.8"},
				DNSFallbackToSystem: &bFalse,
			},
		},
	}

	uri, err := Serialize(orig)
	if err != nil {
		t.Fatalf("Serialize firefoxvpn: %v", err)
	}
	if !strings.HasPrefix(uri, "firefoxvpn://") {
		t.Fatalf("expected firefoxvpn:// scheme, got %s", uri)
	}
	if strings.Contains(uri, "secret-acc-id") {
		t.Fatalf("AccountID credential leaked into share URI: %s", uri)
	}

	reparsed, err := ParseLine(uri)
	if err != nil {
		t.Fatalf("ParseLine firefoxvpn: %v", err)
	}
	if Fingerprint(orig) != Fingerprint(reparsed) {
		t.Fatalf("Fingerprint mismatch:\norig=%+v\nre=%+v", orig.Settings.FirefoxVPN, reparsed.Settings.FirefoxVPN)
	}
	ff := reparsed.Settings.FirefoxVPN
	if ff == nil || ff.Country != "DE" || ff.Transport != "h3" || ff.IPVersion != "dual" || ff.HelloSplit != "sni" || !ff.WarpAlways || ff.APIRelay == "" || len(ff.DNSServers) != 2 || ff.AccountID != "" {
		t.Fatalf("unexpected reparsed FirefoxVPN config: %+v", ff)
	}
}


func TestParseAndRoundTripDialMode(t *testing.T) {
	vlessDecoy := "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp&security=reality&pbk=PUBKEY&fp=chrome&sni=www.google.com&dialMode=Decoy222.auto.chatgpt.com#VLESS+Decoy"
	trojanOOB := "trojan://secret@tr.example.com:443?type=tcp&security=tls&sni=tr.example.com&dialMode=oob.0%2C0#Trojan+OOB"
	vmessDecoy := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VMess Decoy","add":"vm.example.com","port":"443","id":"33333333-3333-3333-3333-333333333333","aid":"0","scy":"auto","net":"tcp","type":"none","tls":"tls","sni":"vm.example.com","dialMode":"Decoy222.auto.chatgpt.com"}`))

	for _, raw := range []string{vlessDecoy, trojanOOB, vmessDecoy} {
		p, err := ParseLine(raw)
		if err != nil {
			t.Fatalf("ParseLine(%s) failed: %v", raw, err)
		}
		if p.Settings.DialMode == "" {
			t.Fatalf("expected DialMode to be parsed for %s", raw)
		}
		uri, err := Serialize(p)
		if err != nil {
			t.Fatalf("Serialize(%s) failed: %v", p.Remark, err)
		}
		reparsed, err := ParseLine(uri)
		if err != nil {
			t.Fatalf("re-parse(%s) failed: %v", uri, err)
		}
		if reparsed.Settings.DialMode != p.Settings.DialMode {
			t.Fatalf("DialMode mismatch after round-trip: got %q want %q", reparsed.Settings.DialMode, p.Settings.DialMode)
		}
		if Fingerprint(p) != Fingerprint(reparsed) {
			t.Fatalf("Fingerprint mismatch for %s", p.Remark)
		}
	}

	// Different DialMode must produce different Fingerprint
	p1, _ := ParseLine(vlessDecoy)
	p2 := p1
	p2.Settings.DialMode = "Decoy222.fullhello.17.chatgpt.com"
	if Fingerprint(p1) == Fingerprint(p2) {
		t.Fatal("expected different DialMode to produce different Fingerprint")
	}
}

package decoy

import (
	"bytes"
	stdtls "crypto/tls"
	"testing"
)

func TestBuildClientHelloDecoy_AndPadding(t *testing.T) {
	base, err := BuildClientHelloDecoy("chess.com", 0)
	if err != nil {
		t.Fatalf("BuildClientHelloDecoy(0) failed: %v", err)
	}
	info, err := ParseClientHelloSNI(base)
	if err != nil {
		t.Fatalf("ParseClientHelloSNI(base) failed: %v", err)
	}
	if info.Hostname != "chess.com" {
		t.Fatalf("Hostname = %q, want chess.com", info.Hostname)
	}

	padded, err := BuildClientHelloDecoy("www.speedtest.net", 64)
	if err != nil {
		t.Fatalf("BuildClientHelloDecoy(64) failed: %v", err)
	}
	if len(padded) > 1350 {
		t.Fatalf("padded length %d exceeds 1350 MTU safety cap", len(padded))
	}
	info2, err := ParseClientHelloSNI(padded)
	if err != nil {
		t.Fatalf("ParseClientHelloSNI(padded) failed: %v", err)
	}
	if info2.Hostname != "www.speedtest.net" {
		t.Fatalf("padded Hostname = %q, want www.speedtest.net", info2.Hostname)
	}
}

func TestBuildHexDecoy_TemplateAndCustom(t *testing.T) {
	tmpl, err := BuildHexDecoy("chess.com", "")
	if err != nil {
		t.Fatalf("BuildHexDecoy template failed: %v", err)
	}
	if len(tmpl) > 200 {
		t.Fatalf("expected compact hex ClientHello <= 200B, got %d", len(tmpl))
	}
	info, err := ParseClientHelloSNI(tmpl)
	if err != nil {
		t.Fatalf("ParseClientHelloSNI(hex template) failed: %v", err)
	}
	if info.Hostname != "chess.com" {
		t.Fatalf("Hostname = %q, want chess.com", info.Hostname)
	}

	custom, err := BuildHexDecoy("", "16030100050100000100")
	if err != nil {
		t.Fatalf("BuildHexDecoy custom failed: %v", err)
	}
	if len(custom) != 10 {
		t.Fatalf("custom len = %d, want 10", len(custom))
	}
}

func TestReadClientHello_StreamAndNonTLS(t *testing.T) {
	cc := &captureConn{}
	_ = stdtls.Client(cc, &stdtls.Config{
		ServerName:         "target.example",
		InsecureSkipVerify: true,
	}).Handshake()

	payload := append(append([]byte(nil), cc.written...), []byte("LEFT")...)
	res, err := ReadClientHello(bytes.NewReader(payload))
	if err != nil || !res.IsClientHello {
		t.Fatalf("ReadClientHello failed: isCH=%v err=%v", res.IsClientHello, err)
	}
	if !bytes.Equal(res.Canonical, cc.written) || string(res.Leftover) != "LEFT" {
		t.Fatalf("unexpected ReadClientHello output")
	}

	rawRes, err := ReadClientHello(bytes.NewReader([]byte("HI")))
	if err != nil || rawRes.IsClientHello || string(rawRes.RawRead) != "HI" {
		t.Fatalf("unexpected non-TLS result: %+v err=%v", rawRes, err)
	}
}

func TestGenerator_Modes(t *testing.T) {
	g := &Generator{
		PayloadMode:      "clienthello",
		SNIPool:          []string{"chess.com"},
		RandomizePadding: true,
		MaxExtraPad:      32,
	}
	b, sni, err := g.Build("")
	if err != nil || sni != "chess.com" {
		t.Fatalf("Generator clienthello failed: sni=%q err=%v", sni, err)
	}
	if _, err := ParseClientHelloSNI(b); err != nil {
		t.Fatalf("generated clienthello invalid: %v", err)
	}

	g.PayloadMode = "hex"
	b2, sni2, err := g.Build("www.speedtest.net")
	if err != nil || sni2 != "www.speedtest.net" {
		t.Fatalf("Generator hex failed: sni=%q err=%v", sni2, err)
	}
	if _, err := ParseClientHelloSNI(b2); err != nil {
		t.Fatalf("generated hex invalid: %v", err)
	}

	// BuildCapped with maxPayloadLen=200 must fall back to compact template <= 200B.
	g.PayloadMode = "clienthello"
	g.RandomizePadding = false
	capped, _, err := g.BuildCapped("www.speedtest.net", 200)
	if err != nil {
		t.Fatalf("BuildCapped(200) failed: %v", err)
	}
	if len(capped) > 200 {
		t.Fatalf("BuildCapped(200) returned %d bytes > 200", len(capped))
	}

	// BuildMatched("www.speedtest.net", 303, false) must use NoALPN + Padding to reach exact 303B
	// without downgrading to the compact hex template.
	matched, _, err := g.BuildMatched("www.speedtest.net", 303, false)
	if err != nil {
		t.Fatalf("BuildMatched(303, false) failed: %v", err)
	}
	if len(matched) != 303 {
		t.Fatalf("BuildMatched(303, false) len = %d, want 303", len(matched))
	}
	infoMatched, err := ParseClientHelloSNI(matched)
	if err != nil || infoMatched.Hostname != "www.speedtest.net" {
		t.Fatalf("BuildMatched(303, false) SNI parse failed: info=%+v err=%v", infoMatched, err)
	}

	// BuildMatched("www.speedtest.net", 303, true) must pad compact hex template to exact 303B.
	matchedHex, _, err := g.BuildMatched("www.speedtest.net", 303, true)
	if err != nil {
		t.Fatalf("BuildMatched(303, true) failed: %v", err)
	}
	if len(matchedHex) != 303 {
		t.Fatalf("BuildMatched(303, true) len = %d, want 303", len(matchedHex))
	}
	infoHex, err := ParseClientHelloSNI(matchedHex)
	if err != nil || infoHex.Hostname != "www.speedtest.net" {
		t.Fatalf("BuildMatched(303, true) SNI parse failed: info=%+v err=%v", infoHex, err)
	}

	// BuildMatched("www.speedtest.net", 160, false) must fall back cleanly to <= 160B.
	matchedSmall, _, err := g.BuildMatched("www.speedtest.net", 160, false)
	if err != nil {
		t.Fatalf("BuildMatched(160, false) failed: %v", err)
	}
	if len(matchedSmall) > 160 {
		t.Fatalf("BuildMatched(160, false) len = %d > 160", len(matchedSmall))
	}
}

func TestFragmentClientHello2(t *testing.T) {
	ch, err := BuildClientHelloDecoy("target.example", 0)
	if err != nil {
		t.Fatal(err)
	}
	r1, r2, err := FragmentClientHello2(ch)
	if err != nil {
		t.Fatalf("FragmentClientHello2 failed: %v", err)
	}
	if r1[0] != 0x16 || r2[0] != 0x16 {
		t.Fatalf("invalid TLS record headers: %x / %x", r1[:5], r2[:5])
	}
	if bytes.Contains(r1, []byte("target.example")) || bytes.Contains(r2, []byte("target.example")) {
		t.Fatal("hostname was not split across records")
	}
	reassembled := append(append([]byte(nil), r1[5:]...), r2[5:]...)
	if !bytes.Equal(reassembled, ch[5:]) {
		t.Fatal("reassembled body != original ClientHello")
	}
}

func TestExtractSessionIDs(t *testing.T) {
	ch, err := BuildClientHelloDecoy("www.speedtest.net", 0)
	if err != nil {
		t.Fatal(err)
	}
	chSID, ok := ExtractClientHelloSessionID(ch)
	if !ok || len(chSID) != 32 {
		t.Fatalf("ExtractClientHelloSessionID = (len=%d, ok=%v), want len=32, ok=true", len(chSID), ok)
	}

	sh := make([]byte, 80)
	sh[0] = 0x16
	sh[5] = 0x02
	sh[43] = 32
	for i := 0; i < 32; i++ {
		sh[44+i] = byte(i + 1)
	}
	shSID, ok := ExtractServerHelloSessionID(sh)
	if !ok || !bytes.Equal(shSID, sh[44:76]) {
		t.Fatalf("ExtractServerHelloSessionID mismatch: ok=%v", ok)
	}

	if _, ok := ExtractServerHelloSessionID(ch); ok {
		t.Fatal("expected ExtractServerHelloSessionID to reject ClientHello")
	}
	if _, ok := ExtractServerHelloSessionID([]byte{0x16, 0x03, 0x03, 0x00, 0x10}); ok {
		t.Fatal("expected ExtractServerHelloSessionID to reject truncated record")
	}
}

func TestBuildDecoy222Plan(t *testing.T) {
	// 1. Standard Go ClientHello (~303B)
	realSmall, err := BuildClientHelloDecoy("target.example", 0)
	if err != nil {
		t.Fatal(err)
	}
	r1, decoyP, r2, sni, err := BuildDecoy222Plan(realSmall, "www.speedtest.net", "", false)
	if err != nil {
		t.Fatalf("BuildDecoy222Plan(small) failed: %v", err)
	}
	if sni != "www.speedtest.net" {
		t.Fatalf("chosenSNI = %q, want www.speedtest.net", sni)
	}
	if len(r1) != len(decoyP) || len(r2) == 0 {
		t.Fatalf("unexpected lengths: len(r1)=%d len(decoy)=%d len(r2)=%d", len(r1), len(decoyP), len(r2))
	}
	info, err := ParseClientHelloSNI(decoyP)
	if err != nil || info.Hostname != "www.speedtest.net" {
		t.Fatalf("ParseClientHelloSNI(decoy) failed: info=%+v err=%v", info, err)
	}
	reassembled := append(append([]byte(nil), r1[5:]...), r2[5:]...)
	if !bytes.Equal(reassembled, realSmall[5:]) {
		t.Fatal("reassembled body != realSmall")
	}

	// 2. Large Chrome-like ClientHello (~1350B padded)
	realLarge, err := BuildClientHelloDecoy("target.example", 900)
	if err != nil {
		t.Fatal(err)
	}
	r1L, decoyL, r2L, _, err := BuildDecoy222Plan(realLarge, "www.speedtest.net", "", false)
	if err != nil {
		t.Fatalf("BuildDecoy222Plan(large) failed: %v", err)
	}
	if len(r1L) != len(decoyL) || len(r2L) == 0 {
		t.Fatalf("unexpected large lengths: len(r1)=%d len(decoy)=%d len(r2)=%d", len(r1L), len(decoyL), len(r2L))
	}
	reassembledL := append(append([]byte(nil), r1L[5:]...), r2L[5:]...)
	if !bytes.Equal(reassembledL, realLarge[5:]) {
		t.Fatal("reassembled body != realLarge")
	}
}

func TestBuildNoSNIHello(t *testing.T) {
	raw, err := BuildNoSNIHello(180)
	if err != nil {
		t.Fatalf("BuildNoSNIHello(180) failed: %v", err)
	}
	if len(raw) != 180 {
		t.Fatalf("BuildNoSNIHello(180) len = %d, want 180", len(raw))
	}
	if raw[0] != 0x16 || raw[5] != 0x01 {
		t.Fatalf("unexpected TLS ClientHello header: %x", raw[:6])
	}
	if _, err := ParseClientHelloSNI(raw); err == nil {
		t.Fatal("expected ParseClientHelloSNI to fail for SNI-less ClientHello")
	}
}

func TestBuildHTTPDecoyAndHybridSNISplit(t *testing.T) {
	httpDecoy, err := BuildHTTPDecoy("www.speedtest.net", 180)
	if err != nil {
		t.Fatalf("BuildHTTPDecoy(180) failed: %v", err)
	}
	if len(httpDecoy) != 180 {
		t.Fatalf("BuildHTTPDecoy len = %d, want 180", len(httpDecoy))
	}
	if !bytes.Contains(httpDecoy, []byte("Host: www.speedtest.net")) {
		t.Fatalf("HTTP decoy missing Host header: %q", string(httpDecoy))
	}

	// Build a standard ClientHello (~303B, SNI around offset 125..140) and test Hybrid SNI-boundary split
	realCH, err := BuildClientHelloDecoy("target.example", 0)
	if err != nil {
		t.Fatal(err)
	}
	r1, dp, r2, chosen, sniSplit, err := BuildDecoy222PlanOpts(realCH, "www.speedtest.net", "", "clienthello", "sni")
	if err != nil {
		t.Fatalf("BuildDecoy222PlanOpts(sni) failed: %v", err)
	}
	if !sniSplit || chosen != "www.speedtest.net" {
		t.Fatalf("expected sniSplit=true chosen=www.speedtest.net, got sniSplit=%v chosen=%q", sniSplit, chosen)
	}
	if len(r1) != len(dp) {
		t.Fatalf("len(r1)=%d != len(decoy)=%d", len(r1), len(dp))
	}
	if bytes.Contains(r1, []byte("target.example")) || bytes.Contains(r2, []byte("target.example")) {
		t.Fatal("target SNI was not split across rec1 and rec2 in hybrid sni mode")
	}
	if info, perr := ParseClientHelloSNI(dp); perr != nil || info.Hostname != "www.speedtest.net" {
		t.Fatalf("hybrid decoy SNI parse failed: info=%+v err=%v", info, perr)
	}
	reassembled := append(append([]byte(nil), r1[5:]...), r2[5:]...)
	if !bytes.Equal(reassembled, realCH[5:]) {
		t.Fatal("hybrid reassembled body != realCH")
	}

	// Also verify HTTP payload mode with hybrid SNI split
	r1H, dpH, r2H, _, sniSplitH, err := BuildDecoy222PlanOpts(realCH, "www.speedtest.net", "", "http", "sni")
	if err != nil || !sniSplitH || len(r1H) != len(dpH) || !bytes.Contains(dpH, []byte("Host: www.speedtest.net")) {
		t.Fatalf("hybrid http mode failed: split=%v len=%d/%d err=%v", sniSplitH, len(r1H), len(dpH), err)
	}
	reassembledH := append(append([]byte(nil), r1H[5:]...), r2H[5:]...)
	if !bytes.Equal(reassembledH, realCH[5:]) {
		t.Fatal("hybrid http reassembled body != realCH")
	}
}

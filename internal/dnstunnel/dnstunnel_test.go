package dnstunnel

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestAssetName(t *testing.T) {
	cases := []struct {
		engine   string
		goos     string
		goarch   string
		wantAss  string
		wantBin  string
		wantErr  bool
	}{
		{"cottendns", "linux", "arm64", "CottenDns_Client_Linux_ARM64.tar.gz", "cottendns", false},
		{"cottendns", "windows", "amd64", "CottenDns_Client_Windows_AMD64.zip", "cottendns.exe", false},
		{"masterdns", "linux", "arm64", "MasterDnsVPN_Client_Linux_ARM64.tar.gz", "masterdns", false},
		{"masterdns", "windows", "amd64", "MasterDnsVPN_Client_Windows_AMD64.zip", "masterdns.exe", false},
		{"stormdns", "linux", "arm64", "StormDNS_Client_Linux_ARM64.tar.gz", "stormdns", false},
		{"stormdns", "windows", "amd64", "StormDNS_Client_Windows_AMD64.zip", "stormdns.exe", false},
		{"soar", "linux", "arm64", "", "", true},
	}

	for _, tc := range cases {
		ass, bin, err := AssetName(tc.engine, tc.goos, tc.goarch)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("expected error for %s %s/%s", tc.engine, tc.goos, tc.goarch)
			}
			continue
		}
		if err != nil {
			t.Fatalf("unexpected error for %s %s/%s: %v", tc.engine, tc.goos, tc.goarch, err)
		}
		if ass != tc.wantAss || bin != tc.wantBin {
			t.Fatalf("AssetName(%s,%s,%s) = (%q,%q), want (%q,%q)", tc.engine, tc.goos, tc.goarch, ass, bin, tc.wantAss, tc.wantBin)
		}
	}
}

func TestRenderConfigAllModes(t *testing.T) {
	// 1. MasterDNS
	masterProf := model.Profile{
		Protocol: "dnstunnel",
		Settings: model.ProfileSettings{
			DNSTunnel: &model.DNSTunnelProfileConfig{
				Engine:           "masterdns",
				Domains:          []string{"m1.example.com", "m2.example.com"},
				EncryptionKey:    "secret123",
				EncryptionMethod: 1,
				Resolvers:        []string{"1.1.1.1", "[2606:4700:4700::1111]:53"},
				MasterStorm: &model.MasterStormConfig{
					BalancingStrategy: 9,
					UploadDupCount:    2,
				},
			},
		},
	}
	res, err := RenderConfig(masterProf, 1839, "/tmp/run", "info")
	if err != nil {
		t.Fatalf("RenderConfig masterdns: %v", err)
	}
	if res.Format != "toml" || !strings.Contains(res.Config, `DOMAINS = ["m1.example.com", "m2.example.com"]`) {
		t.Fatalf("unexpected masterdns config:\n%s", res.Config)
	}
	if !strings.Contains(res.Resolvers, "1.1.1.1:53") || !strings.Contains(res.Resolvers, "[2606:4700:4700::1111]:53") {
		t.Fatalf("unexpected normalized resolvers:\n%s", res.Resolvers)
	}

	// 2. CottenDNS master-storm compat
	compatProf := model.Profile{
		Protocol: "dnstunnel",
		Settings: model.ProfileSettings{
			DNSTunnel: &model.DNSTunnelProfileConfig{
				Engine:           "cottendns",
				Domains:          []string{"c.example.com"},
				EncryptionKey:    "key123",
				EncryptionMethod: 2,
				Cotten: &model.CottenDNSConfig{
					TunnelMode:   "cottenmax",
					ConfigPreset: "master-storm",
				},
			},
		},
	}
	resCompat, err := RenderConfig(compatProf, 1839, "", "warn")
	if err != nil {
		t.Fatalf("RenderConfig compat: %v", err)
	}
	if !strings.Contains(resCompat.Config, `TUNNEL_MODE = "legacy"`) || !strings.Contains(resCompat.Config, `LEGACY_SESSION_ID = true`) {
		t.Fatalf("expected master-storm compat to force legacy mode, got:\n%s", resCompat.Config)
	}

	// 3. CottenMax with Low profile, Download FEC, and long domain warning
	longDomain := strings.Repeat("a", 48) + ".example.com"
	maxProf := model.Profile{
		Protocol: "dnstunnel",
		Settings: model.ProfileSettings{
			DNSTunnel: &model.DNSTunnelProfileConfig{
				Engine:           "cottendns",
				Domains:          []string{longDomain},
				StandbyDomains:   []string{"sb.example.com"},
				EncryptionKey:    "maxkey",
				EncryptionMethod: 3,
				Cotten: &model.CottenDNSConfig{
					TunnelMode:     "cottenmax",
					TransportMode:  "auto",
					IPMode:         "auto",
					QueryRateLimit: "40",
					QueryRateScope: "resolver",
				},
				CottenMax: &model.CottenMaxConfig{
					TrafficProfile:     "low",
					LowReductionPct:    50,
					FECDownloadEnabled: true,
					FECDataShards:      4,
					FECParityShards:    2,
					MaxInflight:        200,
				},
			},
		},
	}
	resMax, err := RenderConfig(maxProf, 1839, "", "info")
	if err != nil {
		t.Fatalf("RenderConfig cottenmax: %v", err)
	}
	if !strings.Contains(resMax.Config, "COTTENMAX_FEC_DOWNLOAD_ENABLED = true") ||
		!strings.Contains(resMax.Config, "COTTENMAX_FEC_PARITY_SHARDS = 2") ||
		!strings.Contains(resMax.Config, "COTTENMAX_MAX_INFLIGHT = 100") ||
		!strings.Contains(resMax.Config, "QUERY_RATE_LIMIT_PER_RESOLVER_PER_SECOND = 40.00") {
		t.Fatalf("missing expected CottenMax fields in:\n%s", resMax.Config)
	}
	if len(resMax.Warnings) == 0 {
		t.Fatalf("expected long domain warning for %d-char domain", len(longDomain))
	}

	// 4. Soar JSON preview
	soarProf := model.Profile{
		Protocol: "dnstunnel",
		Settings: model.ProfileSettings{
			DNSTunnel: &model.DNSTunnelProfileConfig{
				Engine:        "soar",
				Domains:       []string{"s.example.com"},
				EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)),
				Soar:          &model.SoarConfig{Preset: "conservative"},
			},
		},
	}
	resSoar, err := RenderConfig(soarProf, 1839, "", "info")
	if err != nil {
		t.Fatalf("RenderConfig soar: %v", err)
	}
	if resSoar.Format != "json" || !strings.Contains(resSoar.Config, `"max_qname": 101`) {
		t.Fatalf("unexpected soar preview:\n%s", resSoar.Config)
	}
}

func TestParseTOMLProfileRoundTrip(t *testing.T) {
	toml := `
DOMAINS = ["t1.example.com", "t2.example.com"]
DATA_ENCRYPTION_METHOD = 3
ENCRYPTION_KEY = "my-secret-key"
TUNNEL_MODE = "cottenmax"
CONFIG_PRESET = "speed"
RESOLVER_TRANSPORT = "auto"
COTTENMAX_FEC_DOWNLOAD_ENABLED = true
COTTENMAX_FEC_DATA_SHARDS = 6
COTTENMAX_FEC_PARITY_SHARDS = 2
`
	p, err := ParseTOMLProfile(toml)
	if err != nil {
		t.Fatalf("ParseTOMLProfile: %v", err)
	}
	if p.Protocol != "dnstunnel" || p.Address != "t1.example.com" || p.Settings.DNSTunnel == nil {
		t.Fatalf("unexpected profile: %+v", p)
	}
	dt := p.Settings.DNSTunnel
	if dt.Engine != EngineCottenDNS || dt.EncryptionMethod != 3 || dt.EncryptionKey != "my-secret-key" {
		t.Fatalf("unexpected dnstunnel fields: %+v", dt)
	}
	if dt.Cotten == nil || dt.Cotten.TunnelMode != "cottenmax" || dt.CottenMax == nil || !dt.CottenMax.FECDownloadEnabled || dt.CottenMax.FECDataShards != 6 {
		t.Fatalf("unexpected cottenmax fields: %+v %+v", dt.Cotten, dt.CottenMax)
	}
}

func TestParseSoarPublicKey(t *testing.T) {
	raw := make([]byte, ed25519.PublicKeySize)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	variants := []string{
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
	}
	for _, v := range variants {
		k, err := parseSoarPublicKey(v)
		if err != nil || len(k) != ed25519.PublicKeySize {
			t.Fatalf("parseSoarPublicKey(%q) failed: %v", v, err)
		}
	}
	if _, err := parseSoarPublicKey("not-a-valid-key"); err == nil {
		t.Fatalf("expected error for invalid public key")
	}
}

func TestFileResolverCache(t *testing.T) {
	cache := newFileResolverCache(filepath.Join(t.TempDir(), "soar_cache.json"))
	cache.Store([]string{"1.1.1.1", "8.8.8.8:53", "1.1.1.1:53"})
	got := cache.Load()
	if len(got) != 2 || got[0] != "1.1.1.1:53" || got[1] != "8.8.8.8:53" {
		t.Fatalf("unexpected cached resolvers: %+v", got)
	}
}

func TestSoarRunnerSOCKS5RejectsUnsupportedAuthAndUDP(t *testing.T) {
	r := &soarRunner{}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		r.handleSOCKS5Conn(t.Context(), c1)
		close(done)
	}()

	// Greeting offering no-auth (0x00)
	if _, err := c2.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var methodResp [2]byte
	if _, err := c2.Read(methodResp[:]); err != nil {
		t.Fatal(err)
	}
	if methodResp != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected SOCKS5 greeting reply: %v", methodResp)
	}

	// Send UDP ASSOCIATE (0x03) header (4 bytes read before 0x07 reply)
	if _, err := c2.Write([]byte{0x05, 0x03, 0x00, 0x01}); err != nil {
		t.Fatal(err)
	}
	var cmdResp [10]byte
	if _, err := c2.Read(cmdResp[:]); err != nil {
		t.Fatal(err)
	}
	if cmdResp[1] != 0x07 {
		t.Fatalf("expected 0x07 command not supported, got 0x%02x", cmdResp[1])
	}
	<-done
}

package hysteria

import (
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestParseHashesFileExactMatch(t *testing.T) {
	hashes := `
69d684480c0fa795cc2e2ee44ea325db9eee4ca98dc2ff5e326a3ac544dd57c9  build/hysteria-windows-amd64-avx.exe
6ee18e99f826670a249ad20400c536900cb6fb5369237e30768df9032ac92d80  build/hysteria-windows-amd64.exe
e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab  build/hysteria-linux-arm64
`
	got, err := ParseHashesFile(hashes, "hysteria-windows-amd64.exe")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "6ee18e99f826670a249ad20400c536900cb6fb5369237e30768df9032ac92d80"
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}

	gotArm, err := ParseHashesFile(hashes, "hysteria-linux-arm64")
	if err != nil {
		t.Fatalf("unexpected error for arm64: %v", err)
	}
	if gotArm != "e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab" {
		t.Fatalf("unexpected arm64 hash: %s", gotArm)
	}

	if _, err := ParseHashesFile(hashes, "hysteria-nonexistent"); err == nil {
		t.Fatal("expected error for missing asset")
	}
}

func TestAssetName(t *testing.T) {
	asset, bin, err := AssetName("linux", "arm64")
	if err != nil || asset != "hysteria-linux-arm64" || bin != "hysteria" {
		t.Fatalf("unexpected linux/arm64 mapping: asset=%s bin=%s err=%v", asset, bin, err)
	}
	asset, bin, err = AssetName("windows", "amd64")
	if err != nil || asset != "hysteria-windows-amd64.exe" || bin != "hysteria.exe" {
		t.Fatalf("unexpected windows/amd64 mapping: asset=%s bin=%s err=%v", asset, bin, err)
	}
}

func TestBuildYAMLBridgeAndAllFields(t *testing.T) {
	p := model.Profile{
		ID:       7,
		Remark:   "TestHy2",
		Protocol: "hysteria2",
		Address:  "2001:db8::1",
		Port:     443,
		Settings: model.ProfileSettings{
			Password:             "secret:pass#1",
			SNI:                  "example.com",
			AllowInsecure:        true,
			PinnedPeerCertSha256: "AA:BB:CC",
			ECHConfigList:        "AEv+DQBHAAAg",
			Obfs:                 "gecko",
			ObfsPassword:         "gecko-pw",
			HyCongestion:         "brutal", // must NOT be emitted as congestion.type
			HyDisablePMTU:        true,
			HyUDPHopPorts:        "20000-50000",
			HyCore:               "hysteria",
			Hysteria: &model.HysteriaProfileConfig{
				MinHopInterval:          "15s",
				MaxHopInterval:          "45s",
				GeckoMinPacketSize:      100,
				GeckoMaxPacketSize:      1200,
				InitStreamReceiveWindow: 8388608,
				MaxStreamReceiveWindow:  8388608,
				InitConnReceiveWindow:   20971520,
				MaxConnReceiveWindow:    20971520,
				MaxIdleTimeoutStr:       "30s",
				KeepAlivePeriodStr:      "10s",
				DisableChromeParrot:     true,
				BindInterface:           "eth0",
				FirewallMark:            1234,
				BandwidthUp:             "100 mbps",
				BandwidthDown:           "500 mbps",
				DisableLossCompensation: true,
				FastOpen:                true,
				Lazy:                    true,
			},
		},
	}

	yamlStr, warnings, err := BuildYAML(p, RunOptions{
		Mode:       "bridge",
		ListenPort: 1829,
	})
	if err != nil {
		t.Fatalf("BuildYAML failed: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}

	checks := []string{
		`server: "[2001:db8::1]:20000-50000"`,
		`auth: "secret:pass#1"`,
		`minHopInterval: "15s"`,
		`maxHopInterval: "45s"`,
		`type: gecko`,
		`minPacketSize: 100`,
		`maxPacketSize: 1200`,
		`pinSHA256: "AA:BB:CC"`,
		`ech: "AEv+DQBHAAAg"`,
		`disableChromeParrot: true`,
		`bindInterface: "eth0"`,
		`fwmark: 1234`,
		`up: "100 mbps"`,
		`down: "500 mbps"`,
		`disableLossCompensation: true`,
		`fastOpen: true`,
		`lazy: true`,
		`listen: "127.0.0.1:1829"`,
	}
	for _, want := range checks {
		if !strings.Contains(yamlStr, want) {
			t.Fatalf("expected YAML to contain %q, got:\n%s", want, yamlStr)
		}
	}
	if strings.Contains(yamlStr, `type: "brutal"`) {
		t.Fatalf("congestion.type must not be brutal, got:\n%s", yamlStr)
	}
}

func TestBuildYAMLStandaloneAndValidation(t *testing.T) {
	p := model.Profile{
		ID:       8,
		Protocol: "hysteria2",
		Address:  "example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			Password:     "pw",
			HyCongestion: "bbr",
			HyCore:       "hysteria",
			Hysteria: &model.HysteriaProfileConfig{
				RunMode:          "standalone",
				BBRProfile:       "aggressive",
				Socks5DisableUDP: true,
				HTTPRealm:        "TestRealm",
				TCPForwarding: []model.HysteriaForwardEntry{
					{Listen: "127.0.0.1:8088", Remote: "internal.example.com:80"},
				},
				UDPForwarding: []model.HysteriaForwardEntry{
					{Listen: "127.0.0.1:5353", Remote: "internal.example.com:53", Timeout: "50s"},
				},
				TUN: &model.HysteriaTUNConfig{
					Enabled:   true,
					Name:      "hytun",
					MTU:       1500,
					IPv4:      "100.100.100.101/30",
					RouteIPv4: []string{"0.0.0.0/0"},
				},
				Realm: &model.HysteriaRealmConfig{
					STUNServers:        []string{"stun1.example.com:3478"},
					IPMode:             "v4",
					PortMappingEnabled: true,
				},
			},
		},
	}

	yamlStr, _, err := BuildYAML(p, RunOptions{
		Mode: "standalone",
		Inbounds: model.InboundSettings{
			SocksPort:     1088,
			HTTPPort:      1089,
			AllowLAN:      true,
			SocksUDP:      true,
			SocksAuth:     true,
			SocksUsername: "u1",
			SocksPassword: "p1",
		},
	})
	if err != nil {
		t.Fatalf("BuildYAML standalone failed: %v", err)
	}

	for _, want := range []string{
		`listen: "0.0.0.0:1088"`,
		`listen: "0.0.0.0:1089"`,
		`realm: "TestRealm"`,
		`bbrProfile: "aggressive"`,
		`tcpForwarding:`,
		`udpForwarding:`,
		`name: "hytun"`,
		`stunServers:`,
		`portMapping:`,
	} {
		if !strings.Contains(yamlStr, want) {
			t.Fatalf("expected standalone YAML to contain %q, got:\n%s", want, yamlStr)
		}
	}

	// Mutually exclusive hopInterval + minHopInterval
	bad := p
	bad.Settings.HyUDPHopInterval = "30s"
	badCopy := *p.Settings.Hysteria
	badCopy.MinHopInterval = "10s"
	badCopy.MaxHopInterval = "20s"
	bad.Settings.Hysteria = &badCopy
	if _, _, err := BuildYAML(bad, RunOptions{Mode: "bridge"}); err == nil {
		t.Fatal("expected error when both hopInterval and min/maxHopInterval are set")
	}

	// Mimic + port hopping conflict
	badMimic := model.Profile{
		Protocol: "hysteria2",
		Address:  "example.com",
		Port:     443,
		Settings: model.ProfileSettings{
			HyUDPHopPorts: "10000-20000",
			Hysteria: &model.HysteriaProfileConfig{
				Mimic: &model.HysteriaMimicConfig{Enabled: true, Interface: "eth0"},
			},
		},
	}
	if _, _, err := BuildYAML(badMimic, RunOptions{Mode: "bridge"}); err == nil {
		t.Fatal("expected error when mimic is combined with port hopping")
	}
}

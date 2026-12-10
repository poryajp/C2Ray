package firefoxvpn

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"c2ray/internal/model"
)

func TestParseChecksumFile(t *testing.T) {
	sums := `# Arman VPN release checksums
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  Arman-VPN-Windows-x64.zip
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *arman-vpn-core-linux-arm64.tar.gz
`
	gotWin, err := ParseChecksumFile(sums, "Arman-VPN-Windows-x64.zip")
	if err != nil {
		t.Fatalf("ParseChecksumFile windows: %v", err)
	}
	if gotWin != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected windows sha256: %s", gotWin)
	}

	gotArm, err := ParseChecksumFile(sums, "arman-vpn-core-linux-arm64.tar.gz")
	if err != nil {
		t.Fatalf("ParseChecksumFile arm64: %v", err)
	}
	if gotArm != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("unexpected arm64 sha256: %s", gotArm)
	}

	if _, err := ParseChecksumFile(sums, "missing.zip"); err == nil {
		t.Fatalf("expected error for missing asset in SHA256SUMS")
	}
}

func TestInstallFromReaderSkipsZeroByteStub(t *testing.T) {
	binDir := filepath.Join(t.TempDir(), "bin")
	tmpDir := filepath.Join(t.TempDir(), "tmp")

	if runtime.GOOS == "windows" {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)

		// 0-byte legacy stub MUST be skipped
		stubW, err := zw.Create("Arman VPN/core/firefox-vpn-core.exe")
		if err != nil {
			t.Fatal(err)
		}
		_ = stubW

		// Unrelated file MUST be skipped
		otherW, err := zw.Create("Arman VPN/README.txt")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = otherW.Write([]byte("notes"))

		// Real binary MUST be extracted
		realW, err := zw.Create("Arman VPN/core/arman-vpn-core.exe")
		if err != nil {
			t.Fatal(err)
		}
		realPayload := []byte("MZ-dummy-arman-vpn-core-binary-payload")
		_, _ = realW.Write(realPayload)

		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}

		info, err := InstallFromReader(context.Background(), bytes.NewReader(buf.Bytes()), "Arman-VPN-Windows-x64.zip", binDir, tmpDir, true)
		if err != nil {
			t.Fatalf("InstallFromReader zip failed: %v", err)
		}
		installedPath := filepath.Join(binDir, "arman-vpn-core.exe")
		if !info.Installed || info.Path != installedPath {
			t.Fatalf("unexpected InstalledCoreInfo: %+v", info)
		}
		got, err := os.ReadFile(installedPath)
		if err != nil || !bytes.Equal(got, realPayload) {
			t.Fatalf("installed payload mismatch: err=%v len=%d", err, len(got))
		}
		if _, err := os.Stat(filepath.Join(binDir, "firefox-vpn-core.exe")); !os.IsNotExist(err) {
			t.Fatalf("legacy 0-byte firefox-vpn-core.exe stub must not be written")
		}
		return
	}

	// Non-Windows platforms: synthetic tar.gz archive
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	realPayload := []byte("#!/bin/sh\necho arman-vpn-core\n")
	if err := tw.WriteHeader(&tar.Header{
		Name: "bin/firefox-vpn-core",
		Mode: 0o755,
		Size: 0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name: "bin/arman-vpn-core",
		Mode: 0o755,
		Size: int64(len(realPayload)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(realPayload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	info, err := InstallFromReader(context.Background(), bytes.NewReader(buf.Bytes()), "arman-vpn-core-linux-arm64.tar.gz", binDir, tmpDir, true)
	if err != nil {
		t.Fatalf("InstallFromReader tar.gz failed: %v", err)
	}
	installedPath := filepath.Join(binDir, "arman-vpn-core")
	if !info.Installed || info.Path != installedPath {
		t.Fatalf("unexpected InstalledCoreInfo: %+v", info)
	}
	got, err := os.ReadFile(installedPath)
	if err != nil || !bytes.Equal(got, realPayload) {
		t.Fatalf("installed payload mismatch: err=%v", err)
	}
}

func TestBuildDaemonConfigInvariants(t *testing.T) {
	p := model.Profile{
		Remark:   "FF Test",
		Protocol: "firefoxvpn",
		Settings: model.ProfileSettings{
			FirefoxVPN: &model.FirefoxVPNProfileConfig{
				SelectionMode:       "country",
				Country:             "de",
				Transport:           "h3",
				IPVersion:           "dual",
				UpstreamConnections: 4,
				MaxConnections:      512,
				IdleSleep:           "10m",
				HelloSplit:          "sni",
				APIRelayEnabled:     true,
				APIRelay:            "https://relay.example.com/?secret=abc",
				APIRelayECH:         "require",
				WarpEnabled:         boolPtr(true),
				WarpAlways:          true,
				DNSServers:          []string{"https://1.1.1.1/dns-query"},
			},
		},
	}

	existing := &DaemonConfig{
		Accounts: AccountsConfig{
			SwitchThresholdPercent: 90,
			Order:                  []AccountRef{{ID: "acc-1", Enabled: true}},
		},
		Network: NetworkConfig{
			Edge: "162.159.193.1",
		},
	}

	cfg, warnings := BuildDaemonConfig(existing, p, RunOptions{
		ListenPort: 1849,
		APIPort:    1850,
	})
	if len(warnings) != 0 {
		t.Fatalf("expected zero warnings on direct profile, got %v", warnings)
	}
	if cfg.Version != 2 {
		t.Fatalf("expected version 2, got %d", cfg.Version)
	}
	if cfg.Routing.Enabled {
		t.Fatalf("bridge mode must enforce routing.enabled=false")
	}
	if cfg.Routing.GeoSiteURL != DefaultGeoSiteURL || cfg.Routing.GeoIPURL != DefaultGeoIPURL {
		t.Fatalf("expected https routing asset URLs, got geosite=%q geoip=%q", cfg.Routing.GeoSiteURL, cfg.Routing.GeoIPURL)
	}
	if cfg.SystemProxy.Mode != "clear" {
		t.Fatalf("bridge mode must enforce system_proxy.mode=clear, got %q", cfg.SystemProxy.Mode)
	}
	if cfg.Dashboard.Listen != "127.0.0.1:1850" || cfg.Proxy.Listen != "127.0.0.1:1849" {
		t.Fatalf("unexpected listen addresses: api=%s proxy=%s", cfg.Dashboard.Listen, cfg.Proxy.Listen)
	}
	if cfg.Proxy.Country != "DE" || cfg.Proxy.Transport != "h3" || !cfg.Network.WarpEnabled || !cfg.Network.WarpAlways {
		t.Fatalf("unexpected proxy/network mapping: %+v %+v", cfg.Proxy, cfg.Network)
	}
	if len(cfg.Accounts.Order) != 1 || cfg.Accounts.Order[0].ID != "acc-1" || cfg.Network.Edge != "162.159.193.1" {
		t.Fatalf("expected existing accounts and edge preserved: %+v", cfg)
	}

	// Upstream proxy + WARP mutual exclusion and h3 notice
	cfgChained, chainWarnings := BuildDaemonConfig(existing, p, RunOptions{
		ListenPort:  1849,
		APIPort:     1850,
		UpstreamURL: "socks5://127.0.0.1:1821",
	})
	if !cfgChained.Network.UpstreamProxyEnabled || cfgChained.Network.UpstreamProxy != "127.0.0.1:1821" {
		t.Fatalf("expected upstream proxy configured, got %+v", cfgChained.Network)
	}
	if cfgChained.Network.WarpEnabled || cfgChained.Network.WarpAlways || cfgChained.Network.WarpOnly {
		t.Fatalf("WARP must be disabled when upstream proxy is active")
	}
	if len(chainWarnings) < 2 {
		t.Fatalf("expected warnings for WARP disabled and H3 over upstream proxy, got %v", chainWarnings)
	}

	// Selection modes: fastest / recommended / server
	for _, tc := range []struct {
		mode       string
		server     string
		wantCtry   string
		wantServer string
	}{
		{"fastest", "", "fastest", ""},
		{"recommended", "", "", ""},
		{"server", "de-fra-wg-001.mullvad.net", "", "de-fra-wg-001.mullvad.net"},
	} {
		sp := model.Profile{
			Protocol: "firefoxvpn",
			Settings: model.ProfileSettings{
				FirefoxVPN: &model.FirefoxVPNProfileConfig{
					SelectionMode: tc.mode,
					Server:        tc.server,
				},
			},
		}
		gotCfg, _ := BuildDaemonConfig(nil, sp, RunOptions{})
		if gotCfg.Proxy.Country != tc.wantCtry || gotCfg.Proxy.Server != tc.wantServer {
			t.Fatalf("mode %s mismatch: country=%q server=%q", tc.mode, gotCfg.Proxy.Country, gotCfg.Proxy.Server)
		}
	}
}

func TestClientEndpointsAndStreaming(t *testing.T) {
	dataDir := t.TempDir()
	const expectedToken = "secret-local-token-xyz"
	if err := os.WriteFile(filepath.Join(dataDir, "local-api.token"), []byte(expectedToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Local-Token") != expectedToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(DaemonStatusView{
			Selection: "DE",
			Version:   "1.0.22",
			State:     DaemonState{Phase: "running"},
		})
	})
	mux.HandleFunc("/api/accounts", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Local-Token") != expectedToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(AccountsResponse{
			SwitchThresholdPercent: 95,
			Accounts: []AccountView{
				{ID: "a1", Email: "user@example.com", Status: "ready", Enabled: true},
			},
		})
	})
	mux.HandleFunc("/api/locations/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		lines := []PingStreamEvent{
			{Type: "start", Codes: []string{"de"}},
			{Type: "ping", Location: &LocationView{Code: "de", Name: "Germany", PingMS: 42}},
			{Type: "result", Result: &LocationPingResult{Locations: []LocationView{{Code: "de", Name: "Germany", PingMS: 42}}}},
		}
		for _, ev := range lines {
			b, _ := json.Marshal(ev)
			_, _ = w.Write(append(b, '\n'))
		}
	})
	mux.HandleFunc("/api/relay/test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		lines := []RelayStreamEvent{
			{Type: "step", Step: &RelayTestStep{Stage: "dns", Status: "pass", Detail: "ok", ElapsedMS: 12}},
			{Type: "result", Result: &RelayTestResult{OK: true, Host: "relay.example", TotalMS: 45, Steps: []RelayTestStep{{Stage: "dns", Status: "pass", Detail: "ok", ElapsedMS: 12}}}},
		}
		for _, ev := range lines {
			b, _ := json.Marshal(ev)
			_, _ = w.Write(append(b, '\n'))
		}
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := &Client{
		baseURL:    ts.URL,
		dataDir:    dataDir,
		httpClient: ts.Client(),
	}

	ctx := context.Background()
	st, err := client.Status(ctx)
	if err != nil || st.Selection != "DE" || st.Version != "1.0.22" {
		t.Fatalf("Status failed: st=%+v err=%v", st, err)
	}

	accs, err := client.ListAccounts(ctx)
	if err != nil || len(accs.Accounts) != 1 || accs.Accounts[0].Email != "user@example.com" {
		t.Fatalf("ListAccounts failed: accs=%+v err=%v", accs, err)
	}

	var pingEvents []string
	pingRes, err := client.PingLocationsStream(ctx, []string{"de"}, true, func(ev PingStreamEvent) {
		pingEvents = append(pingEvents, ev.Type)
	})
	if err != nil || len(pingEvents) != 3 || len(pingRes.Locations) != 1 || pingRes.Locations[0].PingMS != 42 {
		t.Fatalf("PingLocationsStream failed: events=%v res=%+v err=%v", pingEvents, pingRes, err)
	}

	var relayEvents []string
	relayRes, err := client.TestRelayStream(ctx, "https://relay.example/", func(ev RelayStreamEvent) {
		relayEvents = append(relayEvents, ev.Type)
	})
	if err != nil || len(relayEvents) != 2 || !relayRes.OK || relayRes.TotalMS != 45 {
		t.Fatalf("TestRelayStream failed: events=%v res=%+v err=%v", relayEvents, relayRes, err)
	}
}

func TestManagerHotApplyCountrySwitchAndProbe(t *testing.T) {
	tmpRoot := t.TempDir()
	binDir := filepath.Join(tmpRoot, "bin")
	dataDir := filepath.Join(tmpRoot, "data")
	tmpDir := filepath.Join(tmpRoot, "tmp")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Create dummy binary file so Stat(BinPath()) succeeds.
	if err := os.WriteFile(filepath.Join(binDir, BinaryName()), []byte("dummy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "local-api.token"), []byte("tok-hotapply"), 0o600); err != nil {
		t.Fatal(err)
	}

	curSelection := "REC"
	curSettings := DefaultDaemonConfig(1849, 1850)
	var setLocationCalled string

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DaemonStatusView{
			Selection: curSelection,
			DataDir:   dataDir,
			State:     DaemonState{Phase: "running"},
		})
	})
	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DaemonSettingsView{
			Config:  curSettings,
			DataDir: dataDir,
		})
	})
	mux.HandleFunc("PUT /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Config DaemonConfig `json:"config"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		curSettings = body.Config
		// Simulate arman-vpn-core not restarting immediately so Manager verifies Selection and calls /api/location
		_ = json.NewEncoder(w).Encode(UpdateSettingsResult{Saved: true, ProxyRestarted: false})
	})
	mux.HandleFunc("POST /api/power", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("POST /api/location", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Country string `json:"country"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		setLocationCalled = body.Country
		curSelection = body.Country
		_, _ = w.Write([]byte(`{"saved":true}`))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	_, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	apiPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(binDir, dataDir, tmpDir, nil)
	ctx := context.Background()

	// EnsureDaemon adopts the running daemon without error.
	c, err := mgr.EnsureDaemon(ctx, apiPort-1, "")
	if err != nil || c == nil {
		t.Fatalf("EnsureDaemon failed: %v", err)
	}

	// Start with DE profile must update settings and force SetLocation("DE") since live status was REC.
	prof := model.Profile{
		ID:       42,
		Remark:   "FF Germany",
		Protocol: "firefoxvpn",
		Settings: model.ProfileSettings{
			FirefoxVPN: &model.FirefoxVPNProfileConfig{
				SelectionMode: "country",
				Country:       "DE",
			},
		},
	}
	if err := mgr.Start(ctx, prof, RunOptions{ListenPort: apiPort - 1, APIPort: apiPort}); err != nil {
		t.Fatalf("Start hot-apply failed: %v", err)
	}
	if setLocationCalled != "DE" || curSettings.Proxy.Country != "DE" {
		t.Fatalf("expected DE applied via hot-apply + SetLocation, got location=%q settingsCountry=%q", setLocationCalled, curSettings.Proxy.Country)
	}
	if snap := mgr.Status(); !snap.Running || snap.ActiveProfileID != 42 || snap.Selection != "DE" {
		t.Fatalf("unexpected manager status after hot-apply: %+v", snap)
	}
}

func TestEnsureDaemonAndSyncDaemonBypass(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	dataDir := filepath.Join(tmp, "firefoxvpn")
	tmpDir := filepath.Join(tmp, "tmp")
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.MkdirAll(dataDir, 0o755)
	_ = os.WriteFile(filepath.Join(binDir, BinaryName()), []byte("fake"), 0o755)
	_ = os.WriteFile(filepath.Join(dataDir, "local-api.token"), []byte("tok"), 0o600)

	curSettings := DefaultDaemonConfig(DefaultListenPort, DefaultListenPort+1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DaemonStatusView{
			UpstreamProxy: func() string {
				if curSettings.Network.UpstreamProxyEnabled {
					return curSettings.Network.UpstreamProxy
				}
				return ""
			}(),
			DataDir: dataDir,
			State:   DaemonState{Phase: "idle"},
		})
	})
	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DaemonSettingsView{
			Config:  curSettings,
			DataDir: dataDir,
		})
	})
	mux.HandleFunc("PUT /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Config DaemonConfig `json:"config"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		curSettings = body.Config
		_ = json.NewEncoder(w).Encode(UpdateSettingsResult{Saved: true, ProxyRestarted: false})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	_, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	apiPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(binDir, dataDir, tmpDir, nil)
	ctx := context.Background()

	// 1. EnsureDaemon with active TUN bypass URL sets network.upstream_proxy and disables built-in WARP.
	c, err := mgr.EnsureDaemon(ctx, apiPort-1, "socks5://127.0.0.1:41823")
	if err != nil || c == nil {
		t.Fatalf("EnsureDaemon with bypass failed: %v", err)
	}
	if !curSettings.Network.UpstreamProxyEnabled || curSettings.Network.UpstreamProxy != "127.0.0.1:41823" ||
		curSettings.Network.UpstreamProxyType != "socks5" || curSettings.Network.WarpEnabled {
		t.Fatalf("unexpected network settings after TUN bypass EnsureDaemon: %+v", curSettings.Network)
	}

	// 2. SyncDaemonBypass("") clears upstream proxy and restores built-in WARP when TUN stops.
	mgr.SyncDaemonBypass(ctx, "")
	if curSettings.Network.UpstreamProxyEnabled || curSettings.Network.UpstreamProxy != "" || !curSettings.Network.WarpEnabled {
		t.Fatalf("expected bypass cleared and WarpEnabled restored, got: %+v", curSettings.Network)
	}
}

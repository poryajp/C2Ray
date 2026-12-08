package psiphon

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestBuildConfigModesAndUpstream(t *testing.T) {
	tmp := t.TempDir()
	p := model.Profile{
		ID:       1,
		Remark:   "Psiphon DE",
		Protocol: "psiphon",
		Settings: model.ProfileSettings{
			Psiphon: &model.PsiphonProfileConfig{
				Mode:     "cdn",
				Region:   "de",
				CDNSets:  []string{"built-in-cloudflare", "built-in-fastly"},
				CDNIPs:   "104.16.0.1, 104.16.0.2",
				CDNSNI:   "cdn.example.com",
				ServerEntries: "0 0 0 0 {}\n",
			},
		},
	}

	cfgStr, entriesPath, warnings, err := BuildConfig(p, RunOptions{
		Mode:             "bridge",
		ListenPort:       1821,
		UpstreamURL:      "socks5://127.0.0.1:1824",
		PsiphonDir:       tmp,
		MaterializeFiles: true,
	})
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if entriesPath == "" {
		t.Fatal("expected materialized server_entries.txt path")
	}
	if _, err := os.Stat(entriesPath); err != nil {
		t.Fatalf("server_entries.txt not created: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(cfgStr), &parsed); err != nil {
		t.Fatalf("invalid generated JSON: %v", err)
	}
	if parsed["EgressRegion"] != "DE" {
		t.Fatalf("expected EgressRegion=DE, got %v", parsed["EgressRegion"])
	}
	if parsed["UpstreamProxyURL"] != "socks5://127.0.0.1:1824" {
		t.Fatalf("expected UpstreamProxyURL, got %v", parsed["UpstreamProxyURL"])
	}
	if parsed["DisableTactics"] != true {
		t.Fatalf("expected DisableTactics=true when upstream set, got %v", parsed["DisableTactics"])
	}
	if parsed["DisableLocalHTTPProxy"] != true {
		t.Fatalf("expected DisableLocalHTTPProxy=true in bridge mode, got %v", parsed["DisableLocalHTTPProxy"])
	}
	if int(parsed["LocalSocksProxyPort"].(float64)) != 1821 {
		t.Fatalf("expected LocalSocksProxyPort=1821, got %v", parsed["LocalSocksProxyPort"])
	}

	rawProtos, ok := parsed["LimitTunnelProtocols"].([]any)
	if !ok || len(rawProtos) == 0 {
		t.Fatalf("expected non-empty LimitTunnelProtocols, got %v", parsed["LimitTunnelProtocols"])
	}
	for _, rp := range rawProtos {
		s := rp.(string)
		if strings.Contains(s, "QUIC") {
			t.Fatalf("unexpected QUIC protocol %q when chained through upstream proxy", s)
		}
	}
}

func TestBuildConfigStandaloneAndJSONCOverlay(t *testing.T) {
	tmp := t.TempDir()
	p := model.Profile{
		ID:       2,
		Remark:   "Psiphon Standalone",
		Protocol: "psiphon",
		Settings: model.ProfileSettings{
			Psiphon: &model.PsiphonProfileConfig{
				RunMode: "standalone",
				Mode:    "direct",
				CustomConfigJSON: `{
					// comment should be stripped
					"ConnectionWorkerPoolSize": 6,
					"ListenInterface": "eth99" /* should be overridden by AllowLAN */
				}`,
			},
		},
	}

	cfgStr, _, _, err := BuildConfig(p, RunOptions{
		Mode:       "standalone",
		PsiphonDir: tmp,
		Inbounds: model.InboundSettings{
			SocksPort: 1088,
			HTTPPort:  1089,
			AllowLAN:  true,
		},
	})
	if err != nil {
		t.Fatalf("BuildConfig standalone failed: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(cfgStr), &parsed); err != nil {
		t.Fatalf("invalid generated JSON: %v", err)
	}
	if int(parsed["LocalSocksProxyPort"].(float64)) != 1088 {
		t.Fatalf("expected socks port 1088, got %v", parsed["LocalSocksProxyPort"])
	}
	if int(parsed["LocalHttpProxyPort"].(float64)) != 1089 {
		t.Fatalf("expected http port 1089, got %v", parsed["LocalHttpProxyPort"])
	}
	if parsed["DisableLocalHTTPProxy"] != false {
		t.Fatalf("expected DisableLocalHTTPProxy=false, got %v", parsed["DisableLocalHTTPProxy"])
	}
	if parsed["ListenInterface"] != "any" {
		t.Fatalf("expected ListenInterface=any, got %v", parsed["ListenInterface"])
	}
	if int(parsed["ConnectionWorkerPoolSize"].(float64)) != 6 {
		t.Fatalf("expected ConnectionWorkerPoolSize=6 from overlay, got %v", parsed["ConnectionWorkerPoolSize"])
	}
}

func TestExtractOnlyPsiphonFromArchives(t *testing.T) {
	tmp := t.TempDir()
	targetBin := BinaryName()
	wantContent := []byte("psiphon-binary-payload")

	// Zip test
	zipPath := filepath.Join(tmp, "bundle.zip")
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for name, data := range map[string][]byte{
		"aether.exe":               []byte("aether-skip"),
		"pt/lyrebird.exe":          []byte("tor-pt-skip"),
		"pt/" + targetBin:          wantContent,
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	_ = zw.Close()
	if err := os.WriteFile(zipPath, zbuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	outZip := filepath.Join(tmp, "extracted-zip")
	if err := extractBinaryFromZip(zipPath, targetBin, outZip); err != nil {
		t.Fatalf("extractBinaryFromZip failed: %v", err)
	}
	got, err := os.ReadFile(outZip)
	if err != nil || !bytes.Equal(got, wantContent) {
		t.Fatalf("unexpected extracted zip content: %q, err=%v", got, err)
	}

	// Tar.gz test
	var tbuf bytes.Buffer
	gzw := gzip.NewWriter(&tbuf)
	tw := tar.NewWriter(gzw)
	for name, data := range map[string][]byte{
		"aether":          []byte("aether-skip"),
		"pt/lyrebird":     []byte("tor-pt-skip"),
		"pt/" + targetBin: wantContent,
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data))})
		_, _ = tw.Write(data)
	}
	_ = tw.Close()
	_ = gzw.Close()

	outTar := filepath.Join(tmp, "extracted-tar")
	if err := extractBinaryFromTarGz(&tbuf, targetBin, outTar); err != nil {
		t.Fatalf("extractBinaryFromTarGz failed: %v", err)
	}
	gotTar, err := os.ReadFile(outTar)
	if err != nil || !bytes.Equal(gotTar, wantContent) {
		t.Fatalf("unexpected extracted tar content: %q, err=%v", gotTar, err)
	}
}

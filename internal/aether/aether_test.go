package aether

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestAssetName(t *testing.T) {
	p, fb, bin, err := AssetName("linux", "arm64")
	if err != nil || p != "aether-linux-aarch64-musl.tar.gz" || fb != "aether-linux-arm64.tar.gz" || bin != "aether" {
		t.Fatalf("unexpected linux/arm64 asset: p=%s fb=%s bin=%s err=%v", p, fb, bin, err)
	}
	p, _, bin, err = AssetName("windows", "amd64")
	if err != nil || p != "aether-windows-x86_64.zip" || bin != "aether.exe" {
		t.Fatalf("unexpected windows/amd64 asset: p=%s bin=%s err=%v", p, bin, err)
	}
}

func TestBuildArgsProtocolsAndRestrictions(t *testing.T) {
	p := model.Profile{
		Protocol: "aether",
		Address:  "162.159.192.1",
		Port:     443,
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{
				Protocol:      "masque",
				Transport:     "h2",
				ScanMode:      "turbo",
				Noize:         "firewall",
				IPVersion:     "both",
				MasqueSNI:     "custom.example.com",
				Fragment:      true,
				FragmentSize:  "8-16",
				FragmentDelay: "2-10",
				ECH:           true,
				ECHDNS:        "https://1.1.1.1/dns-query",
				ECHDomain:     "cloudflare-ech.com",
				Fingerprint:   "firefox",
				ExitLoc:       "!ir,ru",
				DNS:           "1.1.1.1,8.8.8.8",
				Team:          "myorg",
				Gateway:       true,
				Perf:          "low",
			},
		},
	}

	args, err := BuildArgs(p, RunOptions{ListenPort: 1819, ConfigPath: "/data/aether/aether.toml"})
	if err != nil {
		t.Fatalf("BuildArgs error: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--bind 127.0.0.1:1819",
		"--protocol masque",
		"--scan turbo",
		"--ip both",
		"--h2",
		"--fragment",
		"--fragment-size 8-16",
		"--fragment-delay 2-10",
		"--ech auto",
		"--ech-dns https://1.1.1.1/dns-query",
		"--masque-sni custom.example.com",
		"--disable-grease",
		"--exit-loc !IR,RU",
		"--peer 162.159.192.1:443",
		"--team myorg",
		"--gateway",
		"--perf low",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in args: %s", want, joined)
		}
	}
	// Obfuscation (--noize) must be omitted for MASQUE over HTTP/2
	if strings.Contains(joined, "--noize") {
		t.Fatalf("expected --noize omitted on MASQUE HTTP/2, got: %s", joined)
	}

	// Two-hop classic gool
	goolProf := model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{
				Protocol:      "gool",
				OuterEndpoint: "162.159.192.1:2408",
				InnerEndpoint: "188.114.96.1:2408",
			},
		},
	}
	gArgs, err := BuildArgs(goolProf, RunOptions{ListenPort: 1819})
	if err != nil {
		t.Fatalf("gool BuildArgs error: %v", err)
	}
	gJoined := strings.Join(gArgs, " ")
	if !strings.Contains(gJoined, "--gool-classic") || !strings.Contains(gJoined, "--wiw-outer 162.159.192.1:2408") || !strings.Contains(gJoined, "--wiw-inner 188.114.96.1:2408") {
		t.Fatalf("unexpected gool args: %s", gJoined)
	}

	// Tor and Psiphon flags must be rejected in custom args
	badProf := model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{CustomArgs: "--masque --tor"},
		},
	}
	if _, err := BuildArgs(badProf, RunOptions{ListenPort: 1819}); err == nil {
		t.Fatalf("expected --tor custom flag to be rejected")
	}
	badProf.Settings.Aether.CustomArgs = "--masque --psiphon"
	if _, err := BuildArgs(badProf, RunOptions{ListenPort: 1819}); err == nil {
		t.Fatalf("expected --psiphon custom flag to be rejected")
	}
}

func TestParseScanLineAndIdentityTOML(t *testing.T) {
	if res, ok := ParseScanLine("masque", "INFO selected MASQUE gateway 162.159.198.2:443"); !ok || res.Endpoint != "162.159.198.2:443" {
		t.Fatalf("masque scan parse failed: %+v %v", res, ok)
	}
	if res, ok := ParseScanLine("wg", "INFO selected WireGuard endpoint 162.159.192.1:2408"); !ok || res.Endpoint != "162.159.192.1:2408" {
		t.Fatalf("wg scan parse failed: %+v %v", res, ok)
	}
	if res, ok := ParseScanLine("gool", "using cloudflare edge 162.159.192.1:2408 (outer) and 188.114.96.1:2408 (inner)"); !ok || res.Endpoint != "162.159.192.1:2408" || res.InnerEndpoint != "188.114.96.1:2408" {
		t.Fatalf("gool scan parse failed: %+v %v", res, ok)
	}
	if res, ok := ParseScanLine("mim", "masque-in-masque ready: 162.159.198.1:443 (outer) and 162.159.198.2:443 (inner)"); !ok || res.InnerEndpoint != "162.159.198.2:443" {
		t.Fatalf("mim scan parse failed: %+v %v", res, ok)
	}
	if res, ok := ParseScanLine("wg-over-masque", "gool ready: masque 162.159.198.1:443 carries wireguard 162.159.192.5:2408"); !ok || res.Endpoint != "162.159.198.1:443" || res.InnerEndpoint != "162.159.192.5:2408" {
		t.Fatalf("wg-over-masque scan parse failed: %+v %v", res, ok)
	}

	dir := t.TempDir()
	sampleTOML := `
device_id = "dev-12345"
ipv4 = "172.16.0.2"
ipv6 = "2606:4700:110::1"
private_key = """
multiline
device_id = "ignored"
"""
`
	if err := os.WriteFile(filepath.Join(dir, MasqueKeyFile), []byte(sampleTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, WireGuardKeyFile), []byte(sampleTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, WireGuardInnerFile), []byte(sampleTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	keys := ListKeys(dir)
	foundMasque, foundWG, foundWGInner := false, false, false
	for _, k := range keys {
		if k.File == MasqueKeyFile && k.Exists && k.DeviceID == "dev-12345" && k.IPv4 == "172.16.0.2" {
			foundMasque = true
		}
		if k.File == "aether.toml" && k.Exists && k.DeviceID == "dev-12345" {
			foundWG = true
		}
		if k.File == "aether-secondary.toml" && k.Exists && k.DeviceID == "dev-12345" {
			foundWGInner = true
		}
	}
	if !foundMasque || !foundWG || !foundWGInner {
		t.Fatalf("expected parsed masque/wg/wg-inner identities in ListKeys: %+v", keys)
	}
}

func TestInstallFromArchivesIgnoresPTFolder(t *testing.T) {
	binName := BinaryName()
	binDir := t.TempDir()
	tmpDir := t.TempDir()

	// 1. Test .zip extraction
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	ptw, _ := zw.Create("pt/" + binName)
	_, _ = ptw.Write([]byte("wrong-pt-binary"))
	bw, _ := zw.Create(binName)
	_, _ = bw.Write([]byte("real-aether-zip"))
	_ = zw.Close()

	info, err := InstallFromReader(context.Background(), bytes.NewReader(zipBuf.Bytes()), "aether.zip", binDir, tmpDir, true)
	if err != nil {
		t.Fatalf("InstallFromReader zip failed: %v", err)
	}
	got, _ := os.ReadFile(info.Path)
	if string(got) != "real-aether-zip" {
		t.Fatalf("unexpected zip binary content: %q", string(got))
	}

	// 2. Test .tar.gz extraction
	var tarBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gzw)
	writeTarEntry := func(name, content string) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))})
		_, _ = tw.Write([]byte(content))
	}
	writeTarEntry("pt/psiphon-tunnel-core", "ignored")
	writeTarEntry(binName, "real-aether-targz")
	_ = tw.Close()
	_ = gzw.Close()

	info2, err := InstallFromReader(context.Background(), bytes.NewReader(tarBuf.Bytes()), "aether.tar.gz", binDir, tmpDir, true)
	if err != nil {
		t.Fatalf("InstallFromReader tar.gz failed: %v", err)
	}
	got2, _ := os.ReadFile(info2.Path)
	if string(got2) != "real-aether-targz" {
		t.Fatalf("unexpected tar.gz binary content: %q", string(got2))
	}
}

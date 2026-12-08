package aether

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"runtime"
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

	// Tor flags must still be rejected in custom args, while --psiphon is allowed and receives --psiphon-bin
	badProf := model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{CustomArgs: "--masque --tor"},
		},
	}
	if _, err := BuildArgs(badProf, RunOptions{ListenPort: 1819}); err == nil {
		t.Fatalf("expected --tor custom flag to be rejected")
	}
	psiCustomProf := model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{CustomArgs: "--masque --psiphon"},
		},
	}
	psiCustomArgs, err := BuildArgs(psiCustomProf, RunOptions{ListenPort: 1819, PsiphonBinPath: "/data/bin/psiphon-tunnel-core"})
	if err != nil {
		t.Fatalf("expected --psiphon custom flag to be allowed, got: %v", err)
	}
	if !strings.Contains(strings.Join(psiCustomArgs, " "), "--psiphon-bin /data/bin/psiphon-tunnel-core") {
		t.Fatalf("expected --psiphon-bin auto-injected, got: %v", psiCustomArgs)
	}

	// Structured Psiphon modes: chain, reverse, only
	chainProf := model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{
				Protocol:    "masque",
				PsiphonMode: "chain",
				Psiphon: &model.PsiphonProfileConfig{
					Region:  "de",
					Mode:    "cdn",
					CDNSets: []string{"built-in-cloudflare"},
				},
			},
		},
	}
	cArgs, err := BuildArgs(chainProf, RunOptions{ListenPort: 1819, PsiphonBindPort: 1820, PsiphonBinPath: "/bin/psi"})
	if err != nil {
		t.Fatalf("chain BuildArgs error: %v", err)
	}
	cJoined := strings.Join(cArgs, " ")
	for _, want := range []string{"--psiphon", "--psiphon-bind 127.0.0.1:1820", "--psiphon-bin /bin/psi", "--psiphon-region DE", "--psiphon-mode cdn", "--psiphon-cdn-sets built-in-cloudflare"} {
		if !strings.Contains(cJoined, want) {
			t.Fatalf("expected %q in chain args: %s", want, cJoined)
		}
	}

	revProf := model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{
				Protocol:    "masque",
				Transport:   "h3",
				PsiphonMode: "reverse",
			},
		},
	}
	rArgs, err := BuildArgs(revProf, RunOptions{ListenPort: 1819, PsiphonBinPath: "/bin/psi"})
	if err != nil {
		t.Fatalf("reverse BuildArgs error: %v", err)
	}
	rJoined := strings.Join(rArgs, " ")
	if !strings.Contains(rJoined, "--psiphon-reverse") || !strings.Contains(rJoined, "--h2") || strings.Contains(rJoined, "--h3") {
		t.Fatalf("expected --psiphon-reverse to force --h2, got: %s", rJoined)
	}

	wgRevProf := model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{
				Protocol:    "wg",
				PsiphonMode: "reverse",
			},
		},
	}
	if _, err := BuildArgs(wgRevProf, RunOptions{ListenPort: 1819}); err == nil {
		t.Fatalf("expected wg + reverse to be rejected")
	}

	onlyProf := model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{
				Protocol:    "masque",
				PsiphonMode: "only",
				Psiphon:     &model.PsiphonProfileConfig{Region: "nl"},
			},
		},
	}
	oArgs, err := BuildArgs(onlyProf, RunOptions{ListenPort: 1819, PsiphonBinPath: "/bin/psi"})
	if err != nil {
		t.Fatalf("only BuildArgs error: %v", err)
	}
	oJoined := strings.Join(oArgs, " ")
	if !strings.Contains(oJoined, "--psiphon-only") || !strings.Contains(oJoined, "--psiphon-region NL") || strings.Contains(oJoined, "--protocol") {
		t.Fatalf("unexpected only args: %s", oJoined)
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
	psiName := psiphonBinaryName()
	torName := "lyrebird"
	if runtime.GOOS == "windows" {
		torName = "lyrebird.exe"
	}
	binDir := t.TempDir()
	tmpDir := t.TempDir()

	// 1. Test .zip extraction: extracts aether + pt/psiphon-tunnel-core, skips pt/aether decoy and Tor/lyrebird.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	ptw, _ := zw.Create("pt/" + binName)
	_, _ = ptw.Write([]byte("wrong-pt-binary"))
	psiw, _ := zw.Create("pt/" + psiName)
	_, _ = psiw.Write([]byte("real-psiphon-zip"))
	torw, _ := zw.Create("pt/" + torName)
	_, _ = torw.Write([]byte("tor-must-be-skipped"))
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
	gotPsi, err := os.ReadFile(filepath.Join(binDir, psiName))
	if err != nil || string(gotPsi) != "real-psiphon-zip" {
		t.Fatalf("expected psiphon binary extracted from zip, err=%v got=%q", err, string(gotPsi))
	}
	if _, err := os.Stat(filepath.Join(binDir, torName)); !os.IsNotExist(err) {
		t.Fatalf("tor binary %s must NEVER be extracted", torName)
	}

	// 2. Test .tar.gz extraction
	var tarBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gzw)
	writeTarEntry := func(name, content string) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))})
		_, _ = tw.Write([]byte(content))
	}
	writeTarEntry("pt/"+binName, "ignored-decoy")
	writeTarEntry("pt/"+psiName, "real-psiphon-targz")
	writeTarEntry("pt/"+torName, "tor-must-be-skipped")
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
	gotPsi2, err := os.ReadFile(filepath.Join(binDir, psiName))
	if err != nil || string(gotPsi2) != "real-psiphon-targz" {
		t.Fatalf("expected psiphon binary extracted from tar.gz, err=%v got=%q", err, string(gotPsi2))
	}
	if _, err := os.Stat(filepath.Join(binDir, torName)); !os.IsNotExist(err) {
		t.Fatalf("tor binary %s must NEVER be extracted", torName)
	}
}

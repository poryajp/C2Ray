package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestCoreAssetName(t *testing.T) {
	zipName, binName, err := CoreAssetName("linux", "arm64")
	if err != nil {
		t.Fatalf("linux/arm64 failed: %v", err)
	}
	if zipName != "Xray-linux-arm64-v8a.zip" || binName != "xray" {
		t.Fatalf("unexpected linux/arm64 asset: %s / %s", zipName, binName)
	}

	zipName, binName, err = CoreAssetName("windows", "amd64")
	if err != nil {
		t.Fatalf("windows/amd64 failed: %v", err)
	}
	if zipName != "Xray-windows-64.zip" || binName != "xray.exe" {
		t.Fatalf("unexpected windows/amd64 asset: %s / %s", zipName, binName)
	}
}

func TestParseDigestSHA256(t *testing.T) {
	sample := `
MD5= 1234567890abcdef1234567890abcdef
SHA1= 1234567890abcdef1234567890abcdef12345678
SHA2-256= AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
`
	got, err := ParseDigestSHA256(sample)
	if err != nil {
		t.Fatalf("ParseDigestSHA256 failed: %v", err)
	}
	if got != strings.Repeat("a", 64) {
		t.Fatalf("got %q, want 64 a's", got)
	}
}

func makeFakeXrayZip(t *testing.T, binName string, payload []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, err := zw.Create(binName)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := fw.Write(payload); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestInstallCoreAndUpdateGeoFiles(t *testing.T) {
	zipName, binName, err := CoreAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skipf("skipping on unsupported test platform: %v", err)
	}

	zipBytes, validSHA := makeFakeXrayZip(t, binName, []byte("fake-xray-binary-content"))
	badDigest := false

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/XTLS/Xray-core/releases":
			resp := []map[string]any{
				{
					"tag_name":     "v25.1.30",
					"name":         "Xray v25.1.30",
					"prerelease":   false,
					"published_at": "2025-01-30T00:00:00Z",
					"assets": []map[string]any{
						{
							"name":                 zipName,
							"browser_download_url": srv.URL + "/dl/" + zipName,
							"size":                 len(zipBytes),
						},
						{
							"name":                 zipName + ".dgst",
							"browser_download_url": srv.URL + "/dl/" + zipName + ".dgst",
							"size":                 128,
						},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		case "/dl/" + zipName:
			_, _ = w.Write(zipBytes)
		case "/dl/" + zipName + ".dgst":
			sha := validSHA
			if badDigest {
				sha = strings.Repeat("0", 64)
			}
			_, _ = fmt.Fprintf(w, "SHA2-256= %s\n", sha)
		case "/geo/geoip.dat":
			_, _ = w.Write(bytes.Repeat([]byte("G"), 2048))
		case "/geo/geosite.dat":
			_, _ = w.Write(bytes.Repeat([]byte("S"), 2048))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	tmpDir := filepath.Join(tmp, "tmp")
	assetsDir := filepath.Join(tmp, "assets")

	// Valid install with live progress callback
	var coreEvents []DownloadProgress
	info, err := InstallCore(context.Background(), InstallOptions{
		Version:        "v25.1.30",
		BinDir:         binDir,
		TmpDir:         tmpDir,
		APIBase:        srv.URL,
		Client:         srv.Client(),
		SkipExecVerify: true,
		OnProgress: func(p DownloadProgress) {
			coreEvents = append(coreEvents, p)
		},
	})
	if err != nil {
		t.Fatalf("InstallCore valid failed: %v", err)
	}
	if !info.Installed {
		t.Fatalf("expected Installed=true")
	}
	if len(coreEvents) < 3 || coreEvents[len(coreEvents)-1].Stage != "done" || coreEvents[len(coreEvents)-1].Percent != 100 {
		t.Fatalf("expected core progress events ending in done/100, got %+v", coreEvents)
	}
	gotBytes, err := os.ReadFile(filepath.Join(binDir, binName))
	if err != nil || string(gotBytes) != "fake-xray-binary-content" {
		t.Fatalf("unexpected installed binary: err=%v len=%d", err, len(gotBytes))
	}

	// Corrupt SHA256 must fail
	badDigest = true
	_, err = InstallCore(context.Background(), InstallOptions{
		Version:        "latest",
		BinDir:         binDir,
		TmpDir:         tmpDir,
		APIBase:        srv.URL,
		Client:         srv.Client(),
		SkipExecVerify: true,
	})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got %v", err)
	}

	// Geo files update with progress callback
	geoCfg := model.GeoSettings{
		Source:     "chocolate4u/Iran-v2ray-rules",
		GeoIPURL:   srv.URL + "/geo/geoip.dat",
		GeoSiteURL: srv.URL + "/geo/geosite.dat",
	}
	var geoEvents []DownloadProgress
	geoStatus, err := UpdateGeoFilesWithProgress(context.Background(), geoCfg, assetsDir, tmpDir, srv.Client(), "", func(p DownloadProgress) {
		geoEvents = append(geoEvents, p)
	})
	if err != nil {
		t.Fatalf("UpdateGeoFiles failed: %v", err)
	}
	if !geoStatus.GeoIP.Exists || geoStatus.GeoIP.Size != 2048 || !geoStatus.GeoSite.Exists || geoStatus.GeoSite.Size != 2048 {
		t.Fatalf("unexpected geo status: %+v", geoStatus)
	}
	if len(geoEvents) < 3 || geoEvents[len(geoEvents)-1].Stage != "done" || geoEvents[len(geoEvents)-1].Percent != 100 {
		t.Fatalf("expected geo progress events ending in done/100, got %+v", geoEvents)
	}
}


func TestInstallCorePatternihaSource(t *testing.T) {
	zipName, binName, err := CoreAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skipf("skipping on unsupported test platform: %v", err)
	}
	if id, repo := NormalizeCoreSource("patterniha"); id != SourcePatterniha || repo != "patterniha/Xray-core" {
		t.Fatalf("unexpected NormalizeCoreSource(patterniha): %s / %s", id, repo)
	}
	if id, repo := NormalizeCoreSource(""); id != SourceXTLS || repo != "XTLS/Xray-core" {
		t.Fatalf("unexpected NormalizeCoreSource(\"\"): %s / %s", id, repo)
	}

	zipBytes, validSHA := makeFakeXrayZip(t, binName, []byte("fake-patterniha-xray"))
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/patterniha/Xray-core/releases":
			resp := []map[string]any{
				{
					"tag_name":     "v26.12.15",
					"name":         "Patterniha/Xray-core v26.12.15",
					"prerelease":   false,
					"published_at": "2026-12-14T08:06:21Z",
					"assets": []map[string]any{
						{
							"name":                 zipName,
							"browser_download_url": srv.URL + "/dl/" + zipName,
							"size":                 len(zipBytes),
						},
						{
							"name":                 zipName + ".dgst",
							"browser_download_url": srv.URL + "/dl/" + zipName + ".dgst",
							"size":                 128,
						},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		case "/dl/" + zipName:
			_, _ = w.Write(zipBytes)
		case "/dl/" + zipName + ".dgst":
			_, _ = fmt.Fprintf(w, "SHA2-256= %s\n", validSHA)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	tmpDir := filepath.Join(tmp, "tmp")

	info, err := InstallCore(context.Background(), InstallOptions{
		Version:        "v26.12.15",
		Source:         SourcePatterniha,
		BinDir:         binDir,
		TmpDir:         tmpDir,
		APIBase:        srv.URL,
		Client:         srv.Client(),
		SkipExecVerify: true,
	})
	if err != nil {
		t.Fatalf("InstallCore patterniha failed: %v", err)
	}
	if info.Source != SourcePatterniha {
		t.Fatalf("expected info.Source=%q, got %q", SourcePatterniha, info.Source)
	}
	if got := GetInstalledSource(binDir); got != SourcePatterniha {
		t.Fatalf("GetInstalledSource = %q, want %q", got, SourcePatterniha)
	}
}

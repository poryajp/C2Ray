package aether

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"c2ray/internal/xray/updater"
)

const defaultGitHubAPIBase = "https://api.github.com"

// AssetName returns the primary (static musl on Linux) and optional fallback release archive names
// from CluvexStudio/Aether along with the executable filename for a target OS/Arch.
func AssetName(goos, goarch string) (primary, fallback, binName string, err error) {
	switch goos + "/" + goarch {
	case "windows/amd64":
		return "aether-windows-x86_64.zip", "", "aether.exe", nil
	case "linux/arm64":
		return "aether-linux-aarch64-musl.tar.gz", "aether-linux-arm64.tar.gz", "aether", nil
	case "linux/amd64":
		return "aether-linux-x86_64-musl.tar.gz", "aether-linux-x86_64.tar.gz", "aether", nil
	case "linux/arm":
		return "aether-linux-armv7-musl.tar.gz", "aether-linux-armv7.tar.gz", "aether", nil
	case "darwin/arm64":
		return "aether-macos-arm64.tar.gz", "", "aether", nil
	case "darwin/amd64":
		return "aether-macos-x86_64.tar.gz", "", "aether", nil
	default:
		return "", "", "", fmt.Errorf("unsupported platform for Aether: %s/%s", goos, goarch)
	}
}

// BinaryName returns the expected Aether executable name for the current OS.
func BinaryName() string {
	if runtime.GOOS == "windows" {
		return "aether.exe"
	}
	return "aether"
}

func psiphonBinaryName() string {
	if runtime.GOOS == "windows" {
		return "psiphon-tunnel-core.exe"
	}
	return "psiphon-tunnel-core"
}

func isTargetPsiphonBinary(base, targetBin string) bool {
	if strings.EqualFold(base, targetBin) {
		return true
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(base, "psiphon.exe")
	}
	return strings.EqualFold(base, "psiphon")
}

var (
	aetherVerRe = regexp.MustCompile(`(?i)\bv?(\d+\.\d+\.\d+(?:[-+][0-9a-zA-Z.-]+)?)\b`)
	sha256HexRe = regexp.MustCompile(`(?i)\b([a-f0-9]{64})\b`)
)

// GetInstalledVersion executes `<binPath> --version` and returns the parsed version string.
func GetInstalledVersion(ctx context.Context, binPath string) (string, bool) {
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() {
		return "", false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	out, err := exec.CommandContext(runCtx, binPath, "--version").CombinedOutput()
	if err != nil {
		return "installed", true
	}
	if m := aetherVerRe.FindStringSubmatch(string(out)); len(m) == 2 {
		return m[1], true
	}
	firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	if firstLine != "" {
		return firstLine, true
	}
	return "installed", true
}

type ghRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	Prerelease  bool   `json:"prerelease"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	} `json:"assets"`
}

// ListReleases fetches recent CluvexStudio/Aether releases matching the current platform.
func ListReleases(ctx context.Context, client *http.Client, apiBase string, limit int) ([]updater.ReleaseInfo, error) {
	if client == nil {
		client = updater.HTTPClient(false, 0, 30*time.Second)
	}
	if strings.TrimSpace(apiBase) == "" {
		apiBase = defaultGitHubAPIBase
	}
	if limit <= 0 || limit > 30 {
		limit = 15
	}

	primary, fallback, _, err := AssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/repos/CluvexStudio/Aether/releases?per_page=%d", strings.TrimRight(apiBase, "/"), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create aether releases request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "c2ray/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch aether releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("github aether releases returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var releases []ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode aether releases json: %w", err)
	}

	out := make([]updater.ReleaseInfo, 0, len(releases))
	for _, r := range releases {
		assetMap := make(map[string]struct {
			url  string
			size int64
		}, len(r.Assets))
		for _, a := range r.Assets {
			assetMap[a.Name] = struct {
				url  string
				size int64
			}{url: a.BrowserDownloadURL, size: a.Size}
		}

		chosenName := ""
		if _, ok := assetMap[primary]; ok {
			chosenName = primary
		} else if fallback != "" {
			if _, ok := assetMap[fallback]; ok {
				chosenName = fallback
			}
		}
		if chosenName == "" {
			continue
		}

		chosen := assetMap[chosenName]
		digestURL := ""
		if d, ok := assetMap[chosenName+".sha256"]; ok {
			digestURL = d.url
		} else if d, ok := assetMap["SHA256SUMS.txt"]; ok {
			digestURL = d.url
		}

		out = append(out, updater.ReleaseInfo{
			TagName:     r.TagName,
			Name:        r.Name,
			Prerelease:  r.Prerelease,
			PublishedAt: r.PublishedAt,
			AssetName:   chosenName,
			AssetURL:    chosen.url,
			DigestURL:   digestURL,
			AssetSize:   chosen.size,
		})
	}
	return out, nil
}

// ParseChecksumFile extracts the expected SHA-256 hex digest for assetName from a .sha256 or SHA256SUMS.txt file.
func ParseChecksumFile(content, assetName string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	var firstHex string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		m := sha256HexRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		hash := strings.ToLower(m[1])
		if firstHex == "" {
			firstHex = hash
		}
		if assetName != "" && strings.Contains(line, assetName) {
			return hash, nil
		}
	}
	if firstHex != "" {
		return firstHex, nil
	}
	return "", errors.New("sha256 checksum not found")
}

// Install downloads, SHA-256 verifies, extracts aether and pt/psiphon-tunnel-core (skipping Tor/lyrebird), and installs them atomically.
func Install(ctx context.Context, opts updater.InstallOptions) (*updater.InstalledCoreInfo, error) {
	emit := func(p updater.DownloadProgress) {
		if opts.OnProgress != nil {
			opts.OnProgress(p)
		}
	}
	fail := func(filename string, err error) (*updater.InstalledCoreInfo, error) {
		emit(updater.DownloadProgress{
			Task:      "aether",
			Stage:     "error",
			Filename:  filename,
			FileIndex: 1,
			FileCount: 1,
			Message:   err.Error(),
		})
		return nil, err
	}

	client := opts.Client
	if client == nil {
		client = updater.HTTPClient(false, 0, 5*time.Minute)
	}
	if opts.BinDir == "" || opts.TmpDir == "" {
		return fail("", errors.New("binDir and tmpDir are required"))
	}
	if err := os.MkdirAll(opts.BinDir, 0o755); err != nil {
		return fail("", err)
	}
	if err := os.MkdirAll(opts.TmpDir, 0o755); err != nil {
		return fail("", err)
	}

	emit(updater.DownloadProgress{
		Task:      "aether",
		Stage:     "resolving",
		FileIndex: 1,
		FileCount: 1,
		Percent:   2,
		Message:   "Fetching CluvexStudio/Aether release metadata...",
	})

	releases, err := ListReleases(ctx, client, opts.APIBase, 20)
	if err != nil {
		return fail("", err)
	}
	if len(releases) == 0 {
		return fail("", errors.New("no compatible Aether releases found for current platform"))
	}

	var target *updater.ReleaseInfo
	wantVer := strings.TrimSpace(opts.Version)
	if wantVer == "" || strings.EqualFold(wantVer, "latest") {
		for i := range releases {
			if !releases[i].Prerelease {
				target = &releases[i]
				break
			}
		}
		if target == nil {
			target = &releases[0]
		}
	} else {
		normWant := strings.TrimPrefix(wantVer, "v")
		for i := range releases {
			if releases[i].TagName == wantVer || strings.TrimPrefix(releases[i].TagName, "v") == normWant {
				target = &releases[i]
				break
			}
		}
	}
	if target == nil {
		return fail("", fmt.Errorf("aether release %q not found", opts.Version))
	}

	archivePath := filepath.Join(opts.TmpDir, target.AssetName)
	defer os.Remove(archivePath)

	downloadURL := applyMirror(target.AssetURL, opts.MirrorURL)
	actualSHA, err := downloadWithSHA256(ctx, client, downloadURL, archivePath, target.AssetSize, func(dl, total, speed int64) {
		var filePct float64
		var overallPct float64 = 5
		if total > 0 {
			filePct = math.Min(100, float64(dl)*100.0/float64(total))
			overallPct = 5.0 + (filePct * 0.78)
		}
		emit(updater.DownloadProgress{
			Task:            "aether",
			Stage:           "downloading",
			Filename:        target.AssetName,
			FileIndex:       1,
			FileCount:       1,
			DownloadedBytes: dl,
			TotalBytes:      total,
			Percent:         math.Round(overallPct*10) / 10,
			FilePercent:     math.Round(filePct*10) / 10,
			SpeedBps:        speed,
			Message:         fmt.Sprintf("Downloading %s (%s)", target.AssetName, target.TagName),
		})
	})
	if err != nil {
		return fail(target.AssetName, err)
	}

	if target.DigestURL != "" {
		emit(updater.DownloadProgress{
			Task:      "aether",
			Stage:     "verifying",
			Filename:  target.AssetName,
			FileIndex: 1,
			FileCount: 1,
			Percent:   85,
			Message:   "Verifying SHA-256 checksum...",
		})
		sumText, err := fetchText(ctx, client, applyMirror(target.DigestURL, opts.MirrorURL))
		if err != nil {
			return fail(target.AssetName, fmt.Errorf("download checksum: %w", err))
		}
		expectedSHA, err := ParseChecksumFile(sumText, target.AssetName)
		if err != nil {
			return fail(target.AssetName, err)
		}
		if !strings.EqualFold(expectedSHA, actualSHA) {
			return fail(target.AssetName, fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedSHA, actualSHA))
		}
	}

	emit(updater.DownloadProgress{
		Task:      "aether",
		Stage:     "extracting",
		Filename:  target.AssetName,
		FileIndex: 1,
		FileCount: 1,
		Percent:   92,
		Message:   "Extracting Aether binary...",
	})

	f, err := os.Open(archivePath)
	if err != nil {
		return fail(target.AssetName, err)
	}
	defer f.Close()

	info, err := installFromArchiveOrRaw(ctx, f, target.AssetName, opts.BinDir, opts.TmpDir, opts.SkipExecVerify, opts.BeforeSwap)
	if err != nil {
		return fail(target.AssetName, err)
	}
	if info.Version == "" || info.Version == "installed" {
		info.Version = strings.TrimPrefix(target.TagName, "v")
	}

	emit(updater.DownloadProgress{
		Task:      "aether",
		Stage:     "done",
		Filename:  target.AssetName,
		FileIndex: 1,
		FileCount: 1,
		Percent:   100,
		Message:   fmt.Sprintf("Installed Aether v%s", info.Version),
	})
	return info, nil
}

// InstallFromReader installs Aether from an uploaded .zip, .tar.gz/.tgz, or raw executable stream.
func InstallFromReader(ctx context.Context, r io.Reader, filename, binDir, tmpDir string, skipVerify bool) (*updater.InstalledCoreInfo, error) {
	return installFromArchiveOrRaw(ctx, r, filename, binDir, tmpDir, skipVerify, nil)
}

func installFromArchiveOrRaw(ctx context.Context, r io.Reader, filename, binDir, tmpDir string, skipVerify bool, beforeSwap func() error) (*updater.InstalledCoreInfo, error) {
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return nil, err
	}

	binName := BinaryName()
	psiBinName := psiphonBinaryName()
	stagedPath := filepath.Join(tmpDir, fmt.Sprintf("%s.staged-%d", binName, time.Now().UnixNano()))
	defer os.Remove(stagedPath)
	stagedPsiphonPath := filepath.Join(tmpDir, fmt.Sprintf("%s.staged-%d", psiBinName, time.Now().UnixNano()))
	defer os.Remove(stagedPsiphonPath)
	extractedPsiphon := false

	lower := strings.ToLower(strings.TrimSpace(filename))
	switch {
	case strings.HasSuffix(lower, ".zip"):
		tmpZip := filepath.Join(tmpDir, fmt.Sprintf("aether-upload-%d.zip", time.Now().UnixNano()))
		defer os.Remove(tmpZip)
		if err := copyToFile(tmpZip, r); err != nil {
			return nil, err
		}
		var err error
		extractedPsiphon, err = extractBinariesFromZip(tmpZip, binName, stagedPath, psiBinName, stagedPsiphonPath)
		if err != nil {
			return nil, err
		}
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		var err error
		extractedPsiphon, err = extractBinariesFromTarGz(r, binName, stagedPath, psiBinName, stagedPsiphonPath)
		if err != nil {
			return nil, err
		}
	default:
		if err := copyToFile(stagedPath, r); err != nil {
			return nil, err
		}
	}

	if err := os.Chmod(stagedPath, 0o755); err != nil && runtime.GOOS != "windows" {
		return nil, err
	}
	if extractedPsiphon {
		if err := os.Chmod(stagedPsiphonPath, 0o755); err != nil && runtime.GOOS != "windows" {
			return nil, err
		}
	}

	version := "uploaded"
	if !skipVerify {
		v, ok := GetInstalledVersion(ctx, stagedPath)
		if !ok {
			return nil, errors.New("staged aether binary failed verification")
		}
		version = v
	}

	if beforeSwap != nil {
		if err := beforeSwap(); err != nil {
			return nil, fmt.Errorf("stop existing aether before swap: %w", err)
		}
	}

	destPath := filepath.Join(binDir, binName)
	if err := atomicSwapFile(stagedPath, destPath); err != nil {
		return nil, err
	}
	if extractedPsiphon {
		psiDest := filepath.Join(binDir, psiBinName)
		if err := atomicSwapFile(stagedPsiphonPath, psiDest); err != nil {
			return nil, err
		}
	}

	return &updater.InstalledCoreInfo{
		Installed: true,
		Version:   version,
		Path:      destPath,
	}, nil
}

func extractBinariesFromZip(zipPath, targetBin, destPath, psiphonBin, psiphonDestPath string) (bool, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return false, fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	foundMain := false
	foundPsiphon := false
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		norm := filepath.ToSlash(f.Name)
		low := strings.ToLower(norm)
		inPT := strings.HasPrefix(low, "pt/") || strings.Contains(low, "/pt/")
		base := filepath.Base(norm)

		switch {
		case !inPT && strings.EqualFold(base, targetBin):
			rc, err := f.Open()
			if err != nil {
				return false, err
			}
			err = copyToFile(destPath, rc)
			_ = rc.Close()
			if err != nil {
				return false, err
			}
			foundMain = true
		case isTargetPsiphonBinary(base, psiphonBin):
			// Extract psiphon-tunnel-core (typically inside pt/), while strictly skipping Tor (lyrebird).
			rc, err := f.Open()
			if err != nil {
				return false, err
			}
			err = copyToFile(psiphonDestPath, rc)
			_ = rc.Close()
			if err != nil {
				return false, err
			}
			foundPsiphon = true
		}
	}
	if !foundMain {
		return false, fmt.Errorf("binary %q not found in zip archive", targetBin)
	}
	return foundPsiphon, nil
}

func extractBinariesFromTarGz(r io.Reader, targetBin, destPath, psiphonBin, psiphonDestPath string) (bool, error) {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return false, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	foundMain := false
	foundPsiphon := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, fmt.Errorf("read tar stream: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		norm := filepath.ToSlash(hdr.Name)
		low := strings.ToLower(norm)
		inPT := strings.HasPrefix(low, "pt/") || strings.Contains(low, "/pt/")
		base := filepath.Base(norm)

		switch {
		case !inPT && strings.EqualFold(base, targetBin):
			if err := copyToFile(destPath, tr); err != nil {
				return false, err
			}
			foundMain = true
		case isTargetPsiphonBinary(base, psiphonBin):
			if err := copyToFile(psiphonDestPath, tr); err != nil {
				return false, err
			}
			foundPsiphon = true
		}
	}
	if !foundMain {
		return false, fmt.Errorf("binary %q not found in tar.gz archive", targetBin)
	}
	return foundPsiphon, nil
}

func copyToFile(dst string, r io.Reader) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func atomicSwapFile(src, dst string) error {
	if runtime.GOOS == "windows" {
		_ = os.Remove(dst)
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// Fallback cross-device copy
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := copyToFile(dst, in); err != nil {
		return err
	}
	_ = os.Remove(src)
	return nil
}

func applyMirror(rawURL, mirrorPrefix string) string {
	m := strings.TrimSpace(mirrorPrefix)
	if m == "" {
		return rawURL
	}
	if !strings.HasSuffix(m, "/") {
		m += "/"
	}
	return m + rawURL
}

func fetchText(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "c2ray/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, rawURL)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return string(b), err
}

func downloadWithSHA256(
	ctx context.Context,
	client *http.Client,
	rawURL, destPath string,
	expectedSize int64,
	onProgress func(downloaded, total, speedBps int64),
) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "c2ray/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 {
		total = expectedSize
	}

	out, err := os.Create(destPath)
	if err != nil {
		return "", err
	}
	defer out.Close()

	hasher := sha256.New()
	mw := io.MultiWriter(out, hasher)
	buf := make([]byte, 32*1024)
	var downloaded int64
	started := time.Now()
	lastEmit := started

	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := mw.Write(buf[:n]); werr != nil {
				return "", werr
			}
			downloaded += int64(n)
			now := time.Now()
			if onProgress != nil && now.Sub(lastEmit) >= 180*time.Millisecond {
				elapsed := now.Sub(started).Seconds()
				var speed int64
				if elapsed > 0.05 {
					speed = int64(float64(downloaded) / elapsed)
				}
				onProgress(downloaded, total, speed)
				lastEmit = now
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}

	if onProgress != nil {
		elapsed := time.Since(started).Seconds()
		var speed int64
		if elapsed > 0.05 {
			speed = int64(float64(downloaded) / elapsed)
		}
		onProgress(downloaded, total, speed)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

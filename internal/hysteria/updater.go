package hysteria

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

// AssetName returns the official HyNetworks/hysteria release asset name and local executable filename
// for the given OS and architecture.
func AssetName(goos, goarch string) (assetName, binName string, err error) {
	switch goos + "/" + goarch {
	case "windows/amd64":
		return "hysteria-windows-amd64.exe", "hysteria.exe", nil
	case "windows/arm64":
		return "hysteria-windows-arm64.exe", "hysteria.exe", nil
	case "windows/386":
		return "hysteria-windows-386.exe", "hysteria.exe", nil
	case "linux/arm64":
		return "hysteria-linux-arm64", "hysteria", nil
	case "linux/amd64":
		return "hysteria-linux-amd64", "hysteria", nil
	case "linux/arm":
		return "hysteria-linux-arm", "hysteria", nil
	case "linux/386":
		return "hysteria-linux-386", "hysteria", nil
	case "darwin/arm64":
		return "hysteria-darwin-arm64", "hysteria", nil
	case "darwin/amd64":
		return "hysteria-darwin-amd64", "hysteria", nil
	default:
		return "", "", fmt.Errorf("unsupported platform for Hysteria 2: %s/%s", goos, goarch)
	}
}

// BinaryName returns the expected local Hysteria executable name for the current OS.
func BinaryName() string {
	if runtime.GOOS == "windows" {
		return "hysteria.exe"
	}
	return "hysteria"
}

var (
	hyVersionLineRe = regexp.MustCompile(`(?im)^Version:\s*v?(\S+)`)
	hySemverRe      = regexp.MustCompile(`(?i)\bv?(\d+\.\d+\.\d+(?:[-+][0-9a-zA-Z.-]+)?)\b`)
	sha256HexRe     = regexp.MustCompile(`(?i)^([a-f0-9]{64})$`)
)

// GetInstalledVersion executes `<binPath> version` and returns the parsed version string.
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

	out, err := exec.CommandContext(runCtx, binPath, "version").CombinedOutput()
	if err != nil {
		return "installed", true
	}
	text := string(out)
	if m := hyVersionLineRe.FindStringSubmatch(text); len(m) == 2 {
		ver := strings.TrimPrefix(strings.TrimSpace(m[1]), "v")
		if ver != "" && !strings.EqualFold(ver, "Unknown") {
			return ver, true
		}
	}
	if m := hySemverRe.FindStringSubmatch(text); len(m) == 2 {
		return m[1], true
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

// ListReleases fetches recent HyNetworks/hysteria releases matching the current platform.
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

	assetName, _, err := AssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/repos/HyNetworks/hysteria/releases?per_page=%d", strings.TrimRight(apiBase, "/"), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create hysteria releases request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "c2ray/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch hysteria releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("github hysteria releases returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var releases []ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode hysteria releases json: %w", err)
	}

	out := make([]updater.ReleaseInfo, 0, len(releases))
	for _, r := range releases {
		var chosenURL string
		var chosenSize int64
		var digestURL string
		for _, a := range r.Assets {
			if a.Name == assetName {
				chosenURL = a.BrowserDownloadURL
				chosenSize = a.Size
			} else if a.Name == "hashes.txt" {
				digestURL = a.BrowserDownloadURL
			}
		}
		if chosenURL == "" {
			continue
		}
		out = append(out, updater.ReleaseInfo{
			TagName:     r.TagName,
			Name:        r.Name,
			Prerelease:  r.Prerelease,
			PublishedAt: r.PublishedAt,
			AssetName:   assetName,
			AssetURL:    chosenURL,
			DigestURL:   digestURL,
			AssetSize:   chosenSize,
		})
	}
	return out, nil
}

// ParseHashesFile extracts the SHA-256 hex digest for assetName from Hysteria's hashes.txt.
// Matches exact file basename so e.g. hysteria-windows-amd64.exe never matches hysteria-windows-amd64-avx.exe.
func ParseHashesFile(content, assetName string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(strings.TrimSpace(fields[0]))
		if !sha256HexRe.MatchString(hash) {
			continue
		}
		filePath := strings.TrimPrefix(fields[len(fields)-1], "*")
		base := filepath.Base(filepath.ToSlash(filePath))
		if base == assetName {
			return hash, nil
		}
	}
	return "", fmt.Errorf("sha256 checksum for %q not found in hashes.txt", assetName)
}

func normalizeVersionTag(tag string) string {
	v := strings.TrimSpace(tag)
	v = strings.TrimPrefix(v, "app/")
	v = strings.TrimPrefix(v, "v")
	return v
}

// Install downloads, SHA-256 verifies against hashes.txt, and atomically installs the Hysteria 2 binary.
func Install(ctx context.Context, opts updater.InstallOptions) (*updater.InstalledCoreInfo, error) {
	emit := func(p updater.DownloadProgress) {
		if opts.OnProgress != nil {
			opts.OnProgress(p)
		}
	}
	fail := func(filename string, err error) (*updater.InstalledCoreInfo, error) {
		emit(updater.DownloadProgress{
			Task:      "hysteria",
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
		Task:      "hysteria",
		Stage:     "resolving",
		FileIndex: 1,
		FileCount: 1,
		Percent:   2,
		Message:   "Fetching HyNetworks/hysteria release metadata...",
	})

	releases, err := ListReleases(ctx, client, opts.APIBase, 20)
	if err != nil {
		return fail("", err)
	}
	if len(releases) == 0 {
		return fail("", errors.New("no compatible Hysteria 2 releases found for current platform"))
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
		normWant := normalizeVersionTag(wantVer)
		for i := range releases {
			if releases[i].TagName == wantVer || normalizeVersionTag(releases[i].TagName) == normWant {
				target = &releases[i]
				break
			}
		}
	}
	if target == nil {
		return fail("", fmt.Errorf("hysteria release %q not found", opts.Version))
	}

	tmpPath := filepath.Join(opts.TmpDir, fmt.Sprintf("%s.dl-%d", target.AssetName, time.Now().UnixNano()))
	defer os.Remove(tmpPath)

	downloadURL := applyMirror(target.AssetURL, opts.MirrorURL)
	actualSHA, err := downloadWithSHA256(ctx, client, downloadURL, tmpPath, target.AssetSize, func(dl, total, speed int64) {
		var filePct float64
		var overallPct float64 = 5
		if total > 0 {
			filePct = math.Min(100, float64(dl)*100.0/float64(total))
			overallPct = 5.0 + (filePct * 0.80)
		}
		emit(updater.DownloadProgress{
			Task:            "hysteria",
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
			Task:      "hysteria",
			Stage:     "verifying",
			Filename:  target.AssetName,
			FileIndex: 1,
			FileCount: 1,
			Percent:   88,
			Message:   "Verifying SHA-256 checksum (hashes.txt)...",
		})
		sumText, err := fetchText(ctx, client, applyMirror(target.DigestURL, opts.MirrorURL))
		if err != nil {
			return fail(target.AssetName, fmt.Errorf("download hashes.txt: %w", err))
		}
		expectedSHA, err := ParseHashesFile(sumText, target.AssetName)
		if err != nil {
			return fail(target.AssetName, err)
		}
		if !strings.EqualFold(expectedSHA, actualSHA) {
			return fail(target.AssetName, fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedSHA, actualSHA))
		}
	}

	emit(updater.DownloadProgress{
		Task:      "hysteria",
		Stage:     "extracting",
		Filename:  target.AssetName,
		FileIndex: 1,
		FileCount: 1,
		Percent:   94,
		Message:   "Installing Hysteria 2 binary...",
	})

	f, err := os.Open(tmpPath)
	if err != nil {
		return fail(target.AssetName, err)
	}
	defer f.Close()

	info, err := installFromArchiveOrRaw(ctx, f, target.AssetName, opts.BinDir, opts.TmpDir, opts.SkipExecVerify, opts.BeforeSwap)
	if err != nil {
		return fail(target.AssetName, err)
	}
	if info.Version == "" || info.Version == "installed" || info.Version == "uploaded" {
		info.Version = normalizeVersionTag(target.TagName)
	}

	emit(updater.DownloadProgress{
		Task:      "hysteria",
		Stage:     "done",
		Filename:  target.AssetName,
		FileIndex: 1,
		FileCount: 1,
		Percent:   100,
		Message:   fmt.Sprintf("Installed Hysteria v%s", info.Version),
	})
	return info, nil
}

// InstallFromReader installs Hysteria 2 from an uploaded raw executable, .zip, or .tar.gz/.tgz stream.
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
	stagedPath := filepath.Join(tmpDir, fmt.Sprintf("%s.staged-%d", binName, time.Now().UnixNano()))
	defer os.Remove(stagedPath)

	lower := strings.ToLower(strings.TrimSpace(filename))
	switch {
	case strings.HasSuffix(lower, ".zip"):
		tmpZip := filepath.Join(tmpDir, fmt.Sprintf("hysteria-upload-%d.zip", time.Now().UnixNano()))
		defer os.Remove(tmpZip)
		if err := copyToFile(tmpZip, r); err != nil {
			return nil, err
		}
		if err := extractBinaryFromZip(tmpZip, binName, stagedPath); err != nil {
			return nil, err
		}
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		if err := extractBinaryFromTarGz(r, binName, stagedPath); err != nil {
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

	version := "uploaded"
	if !skipVerify {
		v, ok := GetInstalledVersion(ctx, stagedPath)
		if !ok {
			return nil, errors.New("staged hysteria binary failed verification")
		}
		version = v
	}

	if beforeSwap != nil {
		if err := beforeSwap(); err != nil {
			return nil, fmt.Errorf("stop existing hysteria before swap: %w", err)
		}
	}

	destPath := filepath.Join(binDir, binName)
	if err := atomicSwapFile(stagedPath, destPath); err != nil {
		return nil, err
	}

	return &updater.InstalledCoreInfo{
		Installed: true,
		Version:   version,
		Path:      destPath,
	}, nil
}

func matchesHysteriaBinary(base, targetBin string) bool {
	low := strings.ToLower(base)
	if low == strings.ToLower(targetBin) {
		return true
	}
	if runtime.GOOS == "windows" {
		return strings.HasPrefix(low, "hysteria") && strings.HasSuffix(low, ".exe")
	}
	return strings.HasPrefix(low, "hysteria-") && !strings.Contains(low, ".")
}

func extractBinaryFromZip(zipPath, targetBin, destPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(filepath.ToSlash(f.Name))
		if matchesHysteriaBinary(base, targetBin) {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			return copyToFile(destPath, rc)
		}
	}
	return fmt.Errorf("binary %q not found in zip archive", targetBin)
}

func extractBinaryFromTarGz(r io.Reader, targetBin, destPath string) error {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar stream: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(filepath.ToSlash(hdr.Name))
		if matchesHysteriaBinary(base, targetBin) {
			return copyToFile(destPath, tr)
		}
	}
	return fmt.Errorf("binary %q not found in tar.gz archive", targetBin)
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

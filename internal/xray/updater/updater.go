package updater

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"c2ray/internal/model"
)

const (
	defaultGitHubAPIBase = "https://api.github.com"

	// SourceXTLS is the official XTLS/Xray-core GitHub repository.
	SourceXTLS = "xtls"
	// SourcePatterniha is the patterniha/Xray-core fork (adds dialMode / Decoy222 SNI-Spoofing).
	SourcePatterniha = "patterniha"
	// SourceCustom denotes a manually uploaded Xray binary.
	SourceCustom = "custom"

	sourceMarkerFile = ".xray-source"
)

// NormalizeCoreSource maps a core source identifier to its canonical ID and GitHub owner/repo.
func NormalizeCoreSource(source string) (id, repo string) {
	s := strings.ToLower(strings.TrimSpace(source))
	if s == "patterniha" || s == "patterniha/xray-core" {
		return SourcePatterniha, "patterniha/Xray-core"
	}
	return SourceXTLS, "XTLS/Xray-core"
}

// GetInstalledSource returns the recorded core source ("xtls", "patterniha", "custom", or "" if unknown).
func GetInstalledSource(binDir string) string {
	if strings.TrimSpace(binDir) == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(binDir, sourceMarkerFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func writeInstalledSource(binDir, source string) {
	if strings.TrimSpace(binDir) == "" || strings.TrimSpace(source) == "" {
		return
	}
	_ = os.WriteFile(filepath.Join(binDir, sourceMarkerFile), []byte(strings.TrimSpace(source)+"\n"), 0o644)
}

// ReleaseInfo summarizes an XTLS/Xray-core GitHub release and its matching platform asset.
type ReleaseInfo struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	Prerelease  bool   `json:"prerelease"`
	PublishedAt string `json:"published_at"`
	AssetName   string `json:"asset_name"`
	AssetURL    string `json:"asset_url"`
	DigestURL   string `json:"digest_url,omitempty"`
	AssetSize   int64  `json:"asset_size"`
}

// InstalledCoreInfo describes the currently installed Xray binary.
type InstalledCoreInfo struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	Source    string `json:"source,omitempty"`
	Path      string `json:"path"`
}

// GeoFileStatus reports presence and metadata for a single .dat file.
type GeoFileStatus struct {
	Exists    bool       `json:"exists"`
	Size      int64      `json:"size"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// GeoStatus summarizes geoip.dat and geosite.dat in the assets directory.
type GeoStatus struct {
	GeoIP   GeoFileStatus `json:"geoip"`
	GeoSite GeoFileStatus `json:"geosite"`
}

// DownloadProgress describes live download, verification, and extraction progress.
type DownloadProgress struct {
	Task            string  `json:"task"`             // "core" or "geo"
	Stage           string  `json:"stage"`            // "resolving", "downloading", "verifying", "extracting", "done", "error"
	Filename        string  `json:"filename"`
	FileIndex       int     `json:"file_index"`
	FileCount       int     `json:"file_count"`
	DownloadedBytes int64   `json:"downloaded_bytes"`
	TotalBytes      int64   `json:"total_bytes"`
	Percent         float64 `json:"percent"`
	FilePercent     float64 `json:"file_percent"`
	SpeedBps        int64   `json:"speed_bps"`
	Message         string  `json:"message,omitempty"`
}

// ProgressFunc receives live download progress events.
type ProgressFunc func(DownloadProgress)

// InstallOptions controls how InstallCore fetches, verifies, and swaps Xray.
type InstallOptions struct {
	Version        string
	Source         string
	BinDir         string
	TmpDir         string
	APIBase        string
	MirrorURL      string
	Client         *http.Client
	SkipExecVerify bool
	OnProgress     ProgressFunc
	// BeforeSwap is called right after download+verification succeeds and before swapping the binary on disk.
	// This allows stopping a running Xray process AFTER downloading through it when use_proxy is enabled.
	BeforeSwap func() error
}

// CoreAssetName returns the official XTLS/Xray-core release zip and binary filename for a target OS/Arch.
func CoreAssetName(goos, goarch string) (zipName, binName string, err error) {
	switch goos + "/" + goarch {
	case "linux/arm64":
		return "Xray-linux-arm64-v8a.zip", "xray", nil
	case "linux/amd64":
		return "Xray-linux-64.zip", "xray", nil
	case "linux/arm":
		return "Xray-linux-arm32-v7a.zip", "xray", nil
	case "windows/amd64":
		return "Xray-windows-64.zip", "xray.exe", nil
	case "windows/arm64":
		return "Xray-windows-arm64-v8a.zip", "xray.exe", nil
	case "darwin/arm64":
		return "Xray-macos-arm64-v8a.zip", "xray", nil
	case "darwin/amd64":
		return "Xray-macos-64.zip", "xray", nil
	default:
		return "", "", fmt.Errorf("unsupported platform for Xray-core: %s/%s", goos, goarch)
	}
}

// BinaryName returns the expected Xray executable name for the current OS.
func BinaryName() string {
	if runtime.GOOS == "windows" {
		return "xray.exe"
	}
	return "xray"
}

// HTTPClient creates an HTTP client optionally routed through the local SOCKS5 proxy.
func HTTPClient(useProxy bool, socksPort int, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 15 * time.Second,
	}

	if useProxy && socksPort > 0 {
		addr := fmt.Sprintf("127.0.0.1:%d", socksPort)
		if dialer, err := proxy.SOCKS5("tcp", addr, nil, proxy.Direct); err == nil {
			if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
				transport.Proxy = nil
				transport.DialContext = ctxDialer.DialContext
			} else {
				transport.Proxy = nil
				transport.DialContext = func(_ context.Context, network, target string) (net.Conn, error) {
					return dialer.Dial(network, target)
				}
			}
		}
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
}

type githubRelease struct {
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

// ListReleases fetches recent XTLS/Xray-core releases matching the current platform.
func ListReleases(ctx context.Context, client *http.Client, apiBase string, limit int) ([]ReleaseInfo, error) {
	return ListReleasesForSource(ctx, client, apiBase, SourceXTLS, limit)
}

// ListReleasesForSource fetches recent Xray-core releases for the given source ("xtls" or "patterniha").
func ListReleasesForSource(ctx context.Context, client *http.Client, apiBase, source string, limit int) ([]ReleaseInfo, error) {
	if client == nil {
		client = HTTPClient(false, 0, 30*time.Second)
	}
	if strings.TrimSpace(apiBase) == "" {
		apiBase = defaultGitHubAPIBase
	}
	if limit <= 0 || limit > 30 {
		limit = 15
	}

	zipName, _, err := CoreAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	dgstName := zipName + ".dgst"

	_, repo := NormalizeCoreSource(source)
	endpoint := fmt.Sprintf("%s/repos/%s/releases?per_page=%d", strings.TrimRight(apiBase, "/"), repo, limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create releases request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "c2ray/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("github releases returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var ghReleases []githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&ghReleases); err != nil {
		return nil, fmt.Errorf("decode releases json: %w", err)
	}

	out := make([]ReleaseInfo, 0, len(ghReleases))
	for _, r := range ghReleases {
		info := ReleaseInfo{
			TagName:     r.TagName,
			Name:        r.Name,
			Prerelease:  r.Prerelease,
			PublishedAt: r.PublishedAt,
			AssetName:   zipName,
		}
		for _, a := range r.Assets {
			switch a.Name {
			case zipName:
				info.AssetURL = a.BrowserDownloadURL
				info.AssetSize = a.Size
			case dgstName:
				info.DigestURL = a.BrowserDownloadURL
			}
		}
		if info.AssetURL != "" {
			out = append(out, info)
		}
	}

	return out, nil
}

var sha256HexRe = regexp.MustCompile(`(?i)\b([a-f0-9]{64})\b`)

// ParseDigestSHA256 extracts the SHA-256 hex digest from an Xray .dgst file.
func ParseDigestSHA256(dgstContent string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(dgstContent))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "SHA2-256") || strings.Contains(upper, "SHA256") {
			if m := sha256HexRe.FindStringSubmatch(line); len(m) == 2 {
				return strings.ToLower(m[1]), nil
			}
		}
	}
	return "", errors.New("sha256 digest not found in .dgst content")
}

// InstallCore downloads, verifies, extracts, and atomically installs Xray-core.
func InstallCore(ctx context.Context, opts InstallOptions) (*InstalledCoreInfo, error) {
	emit := func(p DownloadProgress) {
		if opts.OnProgress != nil {
			opts.OnProgress(p)
		}
	}
	fail := func(filename string, err error) (*InstalledCoreInfo, error) {
		emit(DownloadProgress{
			Task:      "core",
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
		client = HTTPClient(false, 0, 5*time.Minute)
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

	srcID, repo := NormalizeCoreSource(opts.Source)
	emit(DownloadProgress{
		Task:      "core",
		Stage:     "resolving",
		FileIndex: 1,
		FileCount: 1,
		Percent:   2,
		Message:   fmt.Sprintf("Fetching %s release metadata...", repo),
	})

	releases, err := ListReleasesForSource(ctx, client, opts.APIBase, srcID, 20)
	if err != nil {
		return fail("", err)
	}
	if len(releases) == 0 {
		return fail("", errors.New("no compatible Xray-core releases found for current platform"))
	}

	var target *ReleaseInfo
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
		return fail("", fmt.Errorf("release %q not found", opts.Version))
	}

	zipPath := filepath.Join(opts.TmpDir, target.AssetName)
	defer os.Remove(zipPath)

	downloadURL := applyMirror(target.AssetURL, opts.MirrorURL)
	actualSHA, err := downloadFileWithSHA256(ctx, client, downloadURL, zipPath, target.AssetSize, func(dl, total, speed int64) {
		var filePct float64
		var overallPct float64 = 5
		if total > 0 {
			filePct = float64(dl) * 100.0 / float64(total)
			if filePct > 100 {
				filePct = 100
			}
			overallPct = 5.0 + (filePct * 0.78)
		}
		emit(DownloadProgress{
			Task:            "core",
			Stage:           "downloading",
			Filename:        target.AssetName,
			FileIndex:       1,
			FileCount:       1,
			DownloadedBytes: dl,
			TotalBytes:      total,
			Percent:         round1(overallPct),
			FilePercent:     round1(filePct),
			SpeedBps:        speed,
			Message:         fmt.Sprintf("Downloading %s (%s)", target.AssetName, target.TagName),
		})
	})
	if err != nil {
		return fail(target.AssetName, fmt.Errorf("download %s: %w", target.AssetName, err))
	}

	if target.DigestURL != "" {
		emit(DownloadProgress{
			Task:            "core",
			Stage:           "verifying",
			Filename:        target.AssetName,
			FileIndex:       1,
			FileCount:       1,
			DownloadedBytes: target.AssetSize,
			TotalBytes:      target.AssetSize,
			Percent:         86,
			FilePercent:     100,
			Message:         "Verifying SHA-256 digest...",
		})
		dgstURL := applyMirror(target.DigestURL, opts.MirrorURL)
		dgstBytes, err := fetchSmallBytes(ctx, client, dgstURL, 64*1024)
		if err != nil {
			return fail(target.AssetName, fmt.Errorf("download digest: %w", err))
		}
		expectedSHA, err := ParseDigestSHA256(string(dgstBytes))
		if err != nil {
			return fail(target.AssetName, err)
		}
		if !strings.EqualFold(actualSHA, expectedSHA) {
			return fail(target.AssetName, fmt.Errorf("sha256 mismatch for %s: got %s want %s", target.AssetName, actualSHA, expectedSHA))
		}
	}

	emit(DownloadProgress{
		Task:            "core",
		Stage:           "extracting",
		Filename:        target.AssetName,
		FileIndex:       1,
		FileCount:       1,
		DownloadedBytes: target.AssetSize,
		TotalBytes:      target.AssetSize,
		Percent:         93,
		FilePercent:     100,
		Message:         "Extracting and activating Xray binary...",
	})

	if opts.BeforeSwap != nil {
		if err := opts.BeforeSwap(); err != nil {
			return fail(target.AssetName, err)
		}
	}

	_, binName, err := CoreAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return fail(target.AssetName, err)
	}
	info, err := installFromZipPath(ctx, zipPath, binName, opts.BinDir, opts.SkipExecVerify)
	if err != nil {
		return fail(target.AssetName, err)
	}
	writeInstalledSource(opts.BinDir, srcID)
	info.Source = srcID

	emit(DownloadProgress{
		Task:            "core",
		Stage:           "done",
		Filename:        target.AssetName,
		FileIndex:       1,
		FileCount:       1,
		DownloadedBytes: target.AssetSize,
		TotalBytes:      target.AssetSize,
		Percent:         100,
		FilePercent:     100,
		Message:         fmt.Sprintf("Installed %s v%s", repo, info.Version),
	})
	return info, nil
}

// InstallCoreFromReader installs Xray from an uploaded .zip archive or raw executable binary.
func InstallCoreFromReader(ctx context.Context, r io.Reader, filename, binDir, tmpDir string, skipExecVerify bool) (*InstalledCoreInfo, error) {
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return nil, err
	}

	binName := BinaryName()
	tmpUpload := filepath.Join(tmpDir, "upload-"+fmt.Sprintf("%d", time.Now().UnixNano()))
	defer os.Remove(tmpUpload)

	f, err := os.OpenFile(tmpUpload, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(f, io.LimitReader(r, 128*1024*1024)); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("write uploaded file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	if strings.HasSuffix(strings.ToLower(filename), ".zip") || isZipFile(tmpUpload) {
		info, err := installFromZipPath(ctx, tmpUpload, binName, binDir, skipExecVerify)
		if err != nil {
			return nil, err
		}
		writeInstalledSource(binDir, SourceCustom)
		info.Source = SourceCustom
		return info, nil
	}

	info, err := swapBinaryAtomic(ctx, tmpUpload, filepath.Join(binDir, binName), skipExecVerify)
	if err != nil {
		return nil, err
	}
	writeInstalledSource(binDir, SourceCustom)
	info.Source = SourceCustom
	return info, nil
}

func installFromZipPath(ctx context.Context, zipPath, binName, binDir string, skipExecVerify bool) (*InstalledCoreInfo, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open zip %s: %w", zipPath, err)
	}
	defer zr.Close()

	var targetFile *zip.File
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		if strings.EqualFold(base, binName) && !f.FileInfo().IsDir() {
			targetFile = f
			break
		}
	}
	if targetFile == nil {
		return nil, fmt.Errorf("binary %q not found inside zip", binName)
	}

	rc, err := targetFile.Open()
	if err != nil {
		return nil, fmt.Errorf("open %s in zip: %w", binName, err)
	}
	defer rc.Close()

	destPath := filepath.Join(binDir, binName)
	stagedPath := destPath + ".new"
	_ = os.Remove(stagedPath)

	out, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return nil, fmt.Errorf("create staged binary: %w", err)
	}
	if _, err := io.Copy(out, io.LimitReader(rc, 256*1024*1024)); err != nil {
		_ = out.Close()
		_ = os.Remove(stagedPath)
		return nil, fmt.Errorf("extract %s: %w", binName, err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(stagedPath)
		return nil, err
	}

	return swapBinaryAtomic(ctx, stagedPath, destPath, skipExecVerify)
}

func swapBinaryAtomic(ctx context.Context, stagedPath, destPath string, skipExecVerify bool) (*InstalledCoreInfo, error) {
	if err := os.Chmod(stagedPath, 0o755); err != nil {
		_ = os.Remove(stagedPath)
		return nil, err
	}

	if !skipExecVerify {
		if ver, ok := GetInstalledVersion(ctx, stagedPath); !ok || ver == "" {
			_ = os.Remove(stagedPath)
			return nil, errors.New("staged xray binary failed version verification")
		}
	}

	backupPath := destPath + ".bak"
	hadExisting := false
	if _, err := os.Stat(destPath); err == nil {
		hadExisting = true
		_ = os.Remove(backupPath)
		if err := os.Rename(destPath, backupPath); err != nil {
			_ = os.Remove(stagedPath)
			return nil, fmt.Errorf("backup existing xray: %w", err)
		}
	}

	if err := os.Rename(stagedPath, destPath); err != nil {
		if hadExisting {
			_ = os.Rename(backupPath, destPath)
		}
		_ = os.Remove(stagedPath)
		return nil, fmt.Errorf("activate new xray binary: %w", err)
	}
	_ = os.Remove(backupPath)

	ver := "custom"
	if !skipExecVerify {
		if v, ok := GetInstalledVersion(ctx, destPath); ok {
			ver = v
		}
	}

	return &InstalledCoreInfo{
		Installed: true,
		Version:   ver,
		Path:      destPath,
	}, nil
}

var xrayVerRe = regexp.MustCompile(`Xray\s+([0-9]+\.[0-9]+\.[0-9]+[^\s]*)`)

// GetInstalledVersion executes `<binPath> version` and parses the semantic version.
func GetInstalledVersion(ctx context.Context, binPath string) (string, bool) {
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() {
		return "", false
	}

	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, "version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", false
	}
	if m := xrayVerRe.FindStringSubmatch(string(out)); len(m) == 2 {
		return m[1], true
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	if line != "" {
		return line, true
	}
	return "unknown", true
}

// UpdateGeoFiles downloads geoip.dat and geosite.dat and replaces them atomically.
func UpdateGeoFiles(ctx context.Context, geo model.GeoSettings, assetsDir, tmpDir string, client *http.Client, mirrorURL string) (GeoStatus, error) {
	return UpdateGeoFilesWithProgress(ctx, geo, assetsDir, tmpDir, client, mirrorURL, nil)
}

// UpdateGeoFilesWithProgress downloads geoip.dat and geosite.dat while streaming live download progress.
func UpdateGeoFilesWithProgress(
	ctx context.Context,
	geo model.GeoSettings,
	assetsDir, tmpDir string,
	client *http.Client,
	mirrorURL string,
	onProgress ProgressFunc,
) (GeoStatus, error) {
	emit := func(p DownloadProgress) {
		if onProgress != nil {
			onProgress(p)
		}
	}
	fail := func(name string, idx, count int, err error) (GeoStatus, error) {
		emit(DownloadProgress{
			Task:      "geo",
			Stage:     "error",
			Filename:  name,
			FileIndex: idx,
			FileCount: count,
			Message:   err.Error(),
		})
		return GetGeoStatus(assetsDir), err
	}

	if client == nil {
		client = HTTPClient(false, 0, 3*time.Minute)
	}
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		return fail("", 0, 0, err)
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return fail("", 0, 0, err)
	}

	type geoTarget struct {
		name string
		url  string
	}
	var files []geoTarget
	if strings.TrimSpace(geo.GeoIPURL) != "" {
		files = append(files, geoTarget{"geoip.dat", geo.GeoIPURL})
	}
	if strings.TrimSpace(geo.GeoSiteURL) != "" {
		files = append(files, geoTarget{"geosite.dat", geo.GeoSiteURL})
	}
	totalFiles := len(files)
	if totalFiles == 0 {
		return GetGeoStatus(assetsDir), nil
	}

	for idx, item := range files {
		fileNum := idx + 1
		tmpFile := filepath.Join(tmpDir, item.name+".part")
		destFile := filepath.Join(assetsDir, item.name)
		_ = os.Remove(tmpFile)

		emit(DownloadProgress{
			Task:      "geo",
			Stage:     "downloading",
			Filename:  item.name,
			FileIndex: fileNum,
			FileCount: totalFiles,
			Percent:   round1((float64(idx) / float64(totalFiles)) * 96.0),
			Message:   fmt.Sprintf("Downloading %s (%d/%d)...", item.name, fileNum, totalFiles),
		})

		dlURL := applyMirror(item.url, mirrorURL)
		if _, err := downloadFileWithSHA256(ctx, client, dlURL, tmpFile, 0, func(dl, total, speed int64) {
			var fileFrac float64
			var filePct float64
			if total > 0 {
				fileFrac = float64(dl) / float64(total)
				if fileFrac > 1 {
					fileFrac = 1
				}
				filePct = fileFrac * 100.0
			}
			overall := ((float64(idx) + fileFrac) / float64(totalFiles)) * 96.0
			emit(DownloadProgress{
				Task:            "geo",
				Stage:           "downloading",
				Filename:        item.name,
				FileIndex:       fileNum,
				FileCount:       totalFiles,
				DownloadedBytes: dl,
				TotalBytes:      total,
				Percent:         round1(overall),
				FilePercent:     round1(filePct),
				SpeedBps:        speed,
				Message:         fmt.Sprintf("Downloading %s (%d/%d)", item.name, fileNum, totalFiles),
			})
		}); err != nil {
			_ = os.Remove(tmpFile)
			return fail(item.name, fileNum, totalFiles, fmt.Errorf("download %s: %w", item.name, err))
		}
		fi, err := os.Stat(tmpFile)
		if err != nil || fi.Size() < 1024 {
			_ = os.Remove(tmpFile)
			return fail(item.name, fileNum, totalFiles, fmt.Errorf("%s appears corrupt or empty", item.name))
		}
		emit(DownloadProgress{
			Task:            "geo",
			Stage:           "verifying",
			Filename:        item.name,
			FileIndex:       fileNum,
			FileCount:       totalFiles,
			DownloadedBytes: fi.Size(),
			TotalBytes:      fi.Size(),
			Percent:         round1((float64(fileNum) / float64(totalFiles)) * 98.0),
			FilePercent:     100,
			Message:         fmt.Sprintf("Activating %s...", item.name),
		})
		_ = os.Remove(destFile + ".bak")
		if _, err := os.Stat(destFile); err == nil {
			_ = os.Rename(destFile, destFile+".bak")
		}
		if err := os.Rename(tmpFile, destFile); err != nil {
			_ = os.Rename(destFile+".bak", destFile)
			_ = os.Remove(tmpFile)
			return fail(item.name, fileNum, totalFiles, fmt.Errorf("replace %s: %w", item.name, err))
		}
		_ = os.Remove(destFile + ".bak")
	}

	status := GetGeoStatus(assetsDir)
	emit(DownloadProgress{
		Task:            "geo",
		Stage:           "done",
		Filename:        files[totalFiles-1].name,
		FileIndex:       totalFiles,
		FileCount:       totalFiles,
		DownloadedBytes: status.GeoIP.Size + status.GeoSite.Size,
		TotalBytes:      status.GeoIP.Size + status.GeoSite.Size,
		Percent:         100,
		FilePercent:     100,
		Message:         "GeoIP & GeoSite assets updated",
	})
	return status, nil
}

// GetGeoStatus checks whether geoip.dat and geosite.dat exist in assetsDir.
func GetGeoStatus(assetsDir string) GeoStatus {
	return GeoStatus{
		GeoIP:   statGeoFile(filepath.Join(assetsDir, "geoip.dat")),
		GeoSite: statGeoFile(filepath.Join(assetsDir, "geosite.dat")),
	}
}

func statGeoFile(path string) GeoFileStatus {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return GeoFileStatus{Exists: false}
	}
	t := fi.ModTime().UTC()
	return GeoFileStatus{
		Exists:    true,
		Size:      fi.Size(),
		UpdatedAt: &t,
	}
}

func applyMirror(rawURL, mirrorURL string) string {
	m := strings.TrimSpace(mirrorURL)
	if m == "" {
		return rawURL
	}
	if !strings.HasSuffix(m, "/") {
		m += "/"
	}
	return m + rawURL
}

type progressWriter struct {
	total         int64
	downloaded    int64
	startedAt     time.Time
	lastEmitAt    time.Time
	lastEmitBytes int64
	onChunk       func(downloaded, total, speedBps int64)
}

func (pw *progressWriter) Write(p []byte) (int, error) {
	n := len(p)
	pw.downloaded += int64(n)
	if pw.onChunk == nil {
		return n, nil
	}
	now := time.Now()
	if pw.lastEmitAt.IsZero() || now.Sub(pw.lastEmitAt) >= 120*time.Millisecond {
		var speed int64
		if !pw.lastEmitAt.IsZero() {
			dt := now.Sub(pw.lastEmitAt).Seconds()
			if dt > 0 {
				speed = int64(float64(pw.downloaded-pw.lastEmitBytes) / dt)
			}
		} else {
			dt := now.Sub(pw.startedAt).Seconds()
			if dt > 0 {
				speed = int64(float64(pw.downloaded) / dt)
			}
		}
		pw.lastEmitAt = now
		pw.lastEmitBytes = pw.downloaded
		pw.onChunk(pw.downloaded, pw.total, speed)
	}
	return n, nil
}

func (pw *progressWriter) FlushFinal() {
	if pw.onChunk == nil {
		return
	}
	dt := time.Since(pw.startedAt).Seconds()
	var speed int64
	if dt > 0 {
		speed = int64(float64(pw.downloaded) / dt)
	}
	total := pw.total
	if total <= 0 {
		total = pw.downloaded
	}
	pw.onChunk(pw.downloaded, total, speed)
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}

func downloadFileWithSHA256(
	ctx context.Context,
	client *http.Client,
	urlStr, destPath string,
	expectedTotal int64,
	onChunk func(downloaded, total, speedBps int64),
) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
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
		return "", fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 && expectedTotal > 0 {
		total = expectedTotal
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}

	hasher := sha256.New()
	pw := &progressWriter{
		total:     total,
		startedAt: time.Now(),
		onChunk:   onChunk,
	}
	writer := io.MultiWriter(f, hasher, pw)
	if _, err := io.Copy(writer, resp.Body); err != nil {
		_ = f.Close()
		return "", err
	}
	pw.FlushFinal()
	if err := f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func fetchSmallBytes(ctx context.Context, client *http.Client, urlStr string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "c2ray/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func isZipFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var header [4]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return false
	}
	return header[0] == 'P' && header[1] == 'K'
}

package dnstunnel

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
	"runtime/debug"
	"strings"
	"time"

	"c2ray/internal/xray/updater"
)

const defaultGitHubAPIBase = "https://api.github.com"

var (
	versionRe   = regexp.MustCompile(`(?i)\bv?(\d+\.\d+\.\d+(?:[-+._][0-9a-zA-Z.-]+)?)\b`)
	sha256HexRe = regexp.MustCompile(`(?i)^([a-f0-9]{64})$`)
)

// GetInstalledVersion returns the installed version and availability for the requested engine.
func GetInstalledVersion(ctx context.Context, engine, binPath string) (string, bool) {
	norm := NormalizeEngine(engine)
	if norm == EngineSoar {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, dep := range info.Deps {
				if dep.Path == "github.com/getlantern/soar" && dep.Version != "" {
					return dep.Version + "-native", true
				}
			}
		}
		return "v0.2.6-native", true
	}

	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() {
		return "", false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	out, err := exec.CommandContext(runCtx, binPath, "-version").CombinedOutput()
	if err != nil {
		return "installed", true
	}
	text := strings.TrimSpace(string(out))
	if m := versionRe.FindStringSubmatch(text); len(m) == 2 {
		return m[1], true
	}
	if text != "" {
		first := strings.SplitN(text, "\n", 2)[0]
		if len(first) <= 48 {
			return strings.TrimSpace(first), true
		}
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

// ListReleases fetches recent GitHub releases for an external DNS tunnel engine matching the current platform.
func ListReleases(ctx context.Context, engine string, client *http.Client, apiBase string, limit int) ([]updater.ReleaseInfo, error) {
	norm := NormalizeEngine(engine)
	meta, ok := GetEngineMeta(norm)
	if !ok || meta.Native {
		return nil, fmt.Errorf("engine %q does not use external GitHub releases", engine)
	}
	if client == nil {
		client = updater.HTTPClient(false, 0, 30*time.Second)
	}
	if strings.TrimSpace(apiBase) == "" {
		apiBase = defaultGitHubAPIBase
	}
	if limit <= 0 || limit > 30 {
		limit = 15
	}

	assetName, _, err := AssetName(norm, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=%d", strings.TrimRight(apiBase, "/"), meta.RepoOwner, meta.RepoName, limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "c2ray/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s releases: %w", meta.DisplayName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("github releases returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var ghRels []ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&ghRels); err != nil {
		return nil, fmt.Errorf("decode releases JSON: %w", err)
	}

	out := make([]updater.ReleaseInfo, 0, len(ghRels))
	for _, r := range ghRels {
		var matchedAsset, shaURL string
		var matchedSize int64
		for _, a := range r.Assets {
			if a.Name == assetName {
				matchedAsset = a.BrowserDownloadURL
				matchedSize = a.Size
			} else if strings.EqualFold(a.Name, "SHA256SUMS.txt") || strings.EqualFold(a.Name, assetName+".sha256") {
				shaURL = a.BrowserDownloadURL
			}
		}
		if matchedAsset == "" {
			continue
		}
		out = append(out, updater.ReleaseInfo{
			TagName:     r.TagName,
			Name:        r.Name,
			Prerelease:  r.Prerelease,
			PublishedAt: r.PublishedAt,
			AssetName:   assetName,
			AssetURL:    matchedAsset,
			DigestURL:   shaURL,
			AssetSize:   matchedSize,
		})
	}
	return out, nil
}

// Install downloads, SHA-256 verifies, extracts, and installs an external DNS tunnel engine binary.
func Install(ctx context.Context, engine string, opts updater.InstallOptions) (updater.InstalledCoreInfo, error) {
	norm := NormalizeEngine(engine)
	meta, ok := GetEngineMeta(norm)
	if !ok || meta.Native {
		return updater.InstalledCoreInfo{}, fmt.Errorf("engine %q cannot be installed as an external binary", engine)
	}
	if opts.Client == nil {
		opts.Client = updater.HTTPClient(false, 0, 5*time.Minute)
	}
	emit := func(p updater.DownloadProgress) {
		p.Task = norm
		if opts.OnProgress != nil {
			opts.OnProgress(p)
		}
	}

	assetName, binName, err := AssetName(norm, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		emit(updater.DownloadProgress{Stage: "error", Message: err.Error()})
		return updater.InstalledCoreInfo{}, err
	}

	emit(updater.DownloadProgress{
		Stage:     "resolving",
		Filename:  assetName,
		FileIndex: 1,
		FileCount: 1,
		Message:   fmt.Sprintf("Resolving %s release...", meta.DisplayName),
	})

	rels, err := ListReleases(ctx, norm, opts.Client, "", 20)
	if err != nil {
		emit(updater.DownloadProgress{Stage: "error", Filename: assetName, Message: err.Error()})
		return updater.InstalledCoreInfo{}, err
	}
	if len(rels) == 0 {
		err = fmt.Errorf("no matching %s release found for %s/%s", meta.DisplayName, runtime.GOOS, runtime.GOARCH)
		emit(updater.DownloadProgress{Stage: "error", Filename: assetName, Message: err.Error()})
		return updater.InstalledCoreInfo{}, err
	}

	selected := rels[0]
	wantVer := strings.TrimSpace(opts.Version)
	if wantVer != "" && !strings.EqualFold(wantVer, "latest") {
		found := false
		for _, r := range rels {
			if strings.EqualFold(r.TagName, wantVer) || strings.EqualFold(strings.TrimPrefix(r.TagName, "v"), strings.TrimPrefix(wantVer, "v")) {
				selected = r
				found = true
				break
			}
		}
		if !found {
			err = fmt.Errorf("%s release %q not found", meta.DisplayName, wantVer)
			emit(updater.DownloadProgress{Stage: "error", Filename: assetName, Message: err.Error()})
			return updater.InstalledCoreInfo{}, err
		}
	}

	if err := os.MkdirAll(opts.BinDir, 0o755); err != nil {
		return updater.InstalledCoreInfo{}, err
	}
	if err := os.MkdirAll(opts.TmpDir, 0o755); err != nil {
		return updater.InstalledCoreInfo{}, err
	}

	archivePath := filepath.Join(opts.TmpDir, fmt.Sprintf("%s-%d-%s", norm, time.Now().UnixNano(), assetName))
	defer os.Remove(archivePath)

	downloadURL := applyMirror(selected.AssetURL, opts.MirrorURL)
	if err := downloadWithProgress(ctx, opts.Client, downloadURL, archivePath, selected.AssetSize, func(done, total, speed int64) {
		pct := 0.0
		if total > 0 {
			pct = math.Min(90.0, float64(done)/float64(total)*90.0)
		}
		emit(updater.DownloadProgress{
			Stage:           "downloading",
			Filename:        assetName,
			FileIndex:       1,
			FileCount:       1,
			DownloadedBytes: done,
			TotalBytes:      total,
			Percent:         pct,
			FilePercent:     pct,
			SpeedBps:        speed,
		})
	}); err != nil {
		emit(updater.DownloadProgress{Stage: "error", Filename: assetName, Message: err.Error()})
		return updater.InstalledCoreInfo{}, err
	}

	if selected.DigestURL != "" {
		emit(updater.DownloadProgress{
			Stage:     "verifying",
			Filename:  assetName,
			FileIndex: 1,
			FileCount: 1,
			Percent:   92,
			Message:   "Verifying SHA-256 checksum...",
		})
		digestURL := applyMirror(selected.DigestURL, opts.MirrorURL)
		if expectedHash, fetchErr := fetchExpectedSHA256(ctx, opts.Client, digestURL, assetName); fetchErr == nil && expectedHash != "" {
			if err := verifyFileSHA256(archivePath, expectedHash); err != nil {
				emit(updater.DownloadProgress{Stage: "error", Filename: assetName, Message: err.Error()})
				return updater.InstalledCoreInfo{}, err
			}
		}
	}

	emit(updater.DownloadProgress{
		Stage:     "extracting",
		Filename:  assetName,
		FileIndex: 1,
		FileCount: 1,
		Percent:   96,
		Message:   fmt.Sprintf("Installing %s binary...", meta.DisplayName),
	})

	stagedBin := filepath.Join(opts.TmpDir, fmt.Sprintf("%s-bin-%d", norm, time.Now().UnixNano()))
	defer os.Remove(stagedBin)

	if err := extractBinary(archivePath, assetName, stagedBin); err != nil {
		emit(updater.DownloadProgress{Stage: "error", Filename: assetName, Message: err.Error()})
		return updater.InstalledCoreInfo{}, err
	}

	if opts.BeforeSwap != nil {
		if err := opts.BeforeSwap(); err != nil {
			emit(updater.DownloadProgress{Stage: "error", Filename: assetName, Message: err.Error()})
			return updater.InstalledCoreInfo{}, err
		}
	}

	destPath := filepath.Join(opts.BinDir, binName)
	if abs, absErr := filepath.Abs(destPath); absErr == nil {
		destPath = abs
	}
	if err := replaceBinary(stagedBin, destPath); err != nil {
		emit(updater.DownloadProgress{Stage: "error", Filename: assetName, Message: err.Error()})
		return updater.InstalledCoreInfo{}, err
	}

	ver, installed := GetInstalledVersion(ctx, norm, destPath)
	if ver == "" || ver == "installed" {
		ver = strings.TrimPrefix(selected.TagName, "v")
	}

	emit(updater.DownloadProgress{
		Stage:       "done",
		Filename:    assetName,
		FileIndex:   1,
		FileCount:   1,
		Percent:     100,
		FilePercent: 100,
		Message:     fmt.Sprintf("Installed %s %s", meta.DisplayName, ver),
	})

	return updater.InstalledCoreInfo{
		Installed: installed,
		Version:   ver,
		Path:      destPath,
	}, nil
}

// InstallFromReader installs a manually uploaded archive or binary for an external DNS tunnel engine.
func InstallFromReader(ctx context.Context, engine string, r io.Reader, filename, binDir, tmpDir string) (updater.InstalledCoreInfo, error) {
	norm := NormalizeEngine(engine)
	meta, ok := GetEngineMeta(norm)
	if !ok || meta.Native {
		return updater.InstalledCoreInfo{}, fmt.Errorf("engine %q does not support manual binary upload", engine)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return updater.InstalledCoreInfo{}, err
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return updater.InstalledCoreInfo{}, err
	}

	safeName := filepath.Base(strings.TrimSpace(filename))
	if safeName == "" || safeName == "." {
		safeName = norm + "-upload"
	}
	uploadPath := filepath.Join(tmpDir, fmt.Sprintf("%s-upload-%d-%s", norm, time.Now().UnixNano(), safeName))
	defer os.Remove(uploadPath)

	f, err := os.OpenFile(uploadPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return updater.InstalledCoreInfo{}, err
	}
	_, copyErr := io.Copy(f, io.LimitReader(r, 96*1024*1024))
	closeErr := f.Close()
	if copyErr != nil {
		return updater.InstalledCoreInfo{}, copyErr
	}
	if closeErr != nil {
		return updater.InstalledCoreInfo{}, closeErr
	}

	stagedBin := filepath.Join(tmpDir, fmt.Sprintf("%s-bin-%d", norm, time.Now().UnixNano()))
	defer os.Remove(stagedBin)

	lower := strings.ToLower(safeName)
	if strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		if err := extractBinary(uploadPath, safeName, stagedBin); err != nil {
			return updater.InstalledCoreInfo{}, err
		}
	} else {
		if err := copyFile(uploadPath, stagedBin); err != nil {
			return updater.InstalledCoreInfo{}, err
		}
	}

	destPath := filepath.Join(binDir, BinaryName(norm))
	if abs, absErr := filepath.Abs(destPath); absErr == nil {
		destPath = abs
	}
	if err := replaceBinary(stagedBin, destPath); err != nil {
		return updater.InstalledCoreInfo{}, err
	}

	ver, installed := GetInstalledVersion(ctx, norm, destPath)
	return updater.InstalledCoreInfo{
		Installed: installed,
		Version:   ver,
		Path:      destPath,
	}, nil
}

func extractBinary(archivePath, archiveName, destBin string) error {
	lower := strings.ToLower(archiveName)
	if strings.HasSuffix(lower, ".zip") {
		return extractFromZip(archivePath, destBin)
	}
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		return extractFromTarGz(archivePath, destBin)
	}
	return fmt.Errorf("unsupported archive format: %s", archiveName)
}

func isCandidateExecutable(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if base == "" || strings.HasSuffix(base, ".toml") || strings.HasSuffix(base, ".txt") ||
		strings.HasSuffix(base, ".md") || strings.HasSuffix(base, ".json") ||
		strings.HasSuffix(base, ".sh") || strings.HasSuffix(base, ".service") {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.HasSuffix(base, ".exe")
	}
	return !strings.Contains(base, ".") || strings.HasSuffix(base, "-client") || strings.Contains(base, "client")
}

func extractFromZip(zipPath, destBin string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	var best *zip.File
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if isCandidateExecutable(f.Name) {
			if best == nil || f.UncompressedSize64 > best.UncompressedSize64 {
				best = f
			}
		}
	}
	if best == nil {
		return errors.New("no client executable found inside zip archive")
	}

	rc, err := best.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	out, err := os.OpenFile(destBin, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, io.LimitReader(rc, 96*1024*1024))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func extractFromTarGz(tgzPath, destBin string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var bestSize int64 = -1
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if !isCandidateExecutable(hdr.Name) {
			continue
		}
		if hdr.Size > bestSize {
			bestSize = hdr.Size
			out, err := os.OpenFile(destBin, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, io.LimitReader(tr, 96*1024*1024))
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
	if bestSize < 0 {
		return errors.New("no client executable found inside tar.gz archive")
	}
	return nil
}

func downloadWithProgress(ctx context.Context, client *http.Client, url, dest string, expectedSize int64, onChunk func(done, total, speed int64)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "c2ray/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 {
		total = expectedSize
	}

	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	buf := make([]byte, 32*1024)
	var done int64
	lastTick := time.Now()
	var lastBytes int64
	var speed int64

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := f.Write(buf[:n]); wErr != nil {
				return wErr
			}
			done += int64(n)
			now := time.Now()
			if elapsed := now.Sub(lastTick); elapsed >= 200*time.Millisecond {
				speed = int64(float64(done-lastBytes) / elapsed.Seconds())
				lastTick = now
				lastBytes = done
				if onChunk != nil {
					onChunk(done, total, speed)
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if onChunk != nil {
		onChunk(done, total, speed)
	}
	return nil
}

func fetchExpectedSHA256(ctx context.Context, client *http.Client, url, assetName string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "c2ray/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("checksum HTTP %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 512*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 1 && sha256HexRe.MatchString(fields[0]) {
			return strings.ToLower(fields[0]), nil
		}
		if len(fields) >= 2 && sha256HexRe.MatchString(fields[0]) {
			name := strings.TrimPrefix(fields[1], "*")
			if filepath.Base(name) == assetName {
				return strings.ToLower(fields[0]), nil
			}
		}
	}
	return "", nil
}

func verifyFileSHA256(path, expectedHex string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, expectedHex) {
		return fmt.Errorf("SHA-256 mismatch: expected %s, got %s", expectedHex, actual)
	}
	return nil
}

func applyMirror(rawURL, mirrorURL string) string {
	m := strings.TrimSpace(mirrorURL)
	if m == "" {
		return rawURL
	}
	m = strings.TrimRight(m, "/")
	if strings.HasPrefix(rawURL, "https://github.com/") {
		return m + "/" + rawURL
	}
	return rawURL
}

func replaceBinary(src, dst string) error {
	_ = os.Chmod(src, 0o755)
	if err := os.Rename(src, dst); err == nil {
		return os.Chmod(dst, 0o755)
	}
	if err := copyFile(src, dst); err != nil {
		return err
	}
	return os.Chmod(dst, 0o755)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

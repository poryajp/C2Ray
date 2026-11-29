//go:build windows

package tun

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	wintunZipURL    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	wintunZipSHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
)

func wintunZipEntryForArch(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "wintun/bin/amd64/wintun.dll", nil
	case "arm64":
		return "wintun/bin/arm64/wintun.dll", nil
	case "386":
		return "wintun/bin/x86/wintun.dll", nil
	case "arm":
		return "wintun/bin/arm/wintun.dll", nil
	default:
		return "", fmt.Errorf("unsupported Windows architecture for Wintun: %s", goarch)
	}
}

func installWintun(ctx context.Context, opts WintunInstallOptions) (string, error) {
	if strings.TrimSpace(opts.BinDir) == "" || strings.TrimSpace(opts.TmpDir) == "" {
		return "", errors.New("binDir and tmpDir are required")
	}
	entryPath, err := wintunZipEntryForArch(runtime.GOARCH)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(opts.BinDir, 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(opts.TmpDir, 0o755); err != nil {
		return "", err
	}

	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}

	dlURL := wintunZipURL
	if mirror := strings.TrimSpace(opts.MirrorURL); mirror != "" {
		if !strings.HasSuffix(mirror, "/") {
			mirror += "/"
		}
		dlURL = mirror + wintunZipURL
	}

	emit := func(stage string, dl, total int64) {
		if opts.OnProgress != nil {
			opts.OnProgress(stage, dl, total)
		}
	}

	emit("downloading", 0, 0)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "c2ray/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download wintun: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download wintun: unexpected HTTP status %d", resp.StatusCode)
	}

	tmpZip := filepath.Join(opts.TmpDir, fmt.Sprintf("wintun-0.14.1-%d.zip.part", time.Now().UnixNano()))
	defer os.Remove(tmpZip)

	f, err := os.OpenFile(tmpZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, 32*1024*1024))
	closeErr := f.Close()
	if copyErr != nil {
		return "", fmt.Errorf("save wintun zip: %w", copyErr)
	}
	if closeErr != nil {
		return "", closeErr
	}
	emit("verifying", n, n)

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA, wintunZipSHA256) {
		return "", fmt.Errorf("wintun.zip sha256 mismatch: got %s want %s", actualSHA, wintunZipSHA256)
	}

	emit("extracting", n, n)
	zr, err := zip.OpenReader(tmpZip)
	if err != nil {
		return "", fmt.Errorf("open wintun zip: %w", err)
	}
	defer zr.Close()

	var dllFile *zip.File
	for _, zf := range zr.File {
		if strings.EqualFold(filepath.ToSlash(zf.Name), entryPath) && !zf.FileInfo().IsDir() {
			dllFile = zf
			break
		}
	}
	if dllFile == nil {
		return "", fmt.Errorf("%s not found inside wintun archive", entryPath)
	}

	rc, err := dllFile.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()

	destPath := filepath.Join(opts.BinDir, "wintun.dll")
	stagedPath := destPath + ".new"
	_ = os.Remove(stagedPath)

	out, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", fmt.Errorf("create staged wintun.dll: %w", err)
	}
	if _, err := io.Copy(out, io.LimitReader(rc, 16*1024*1024)); err != nil {
		_ = out.Close()
		_ = os.Remove(stagedPath)
		return "", fmt.Errorf("extract wintun.dll: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(stagedPath)
		return "", err
	}

	backupPath := destPath + ".bak"
	hadExisting := false
	if _, err := os.Stat(destPath); err == nil {
		hadExisting = true
		_ = os.Remove(backupPath)
		if err := os.Rename(destPath, backupPath); err != nil {
			_ = os.Remove(stagedPath)
			return "", fmt.Errorf("backup existing wintun.dll: %w", err)
		}
	}

	if err := os.Rename(stagedPath, destPath); err != nil {
		if hadExisting {
			_ = os.Rename(backupPath, destPath)
		}
		_ = os.Remove(stagedPath)
		return "", fmt.Errorf("install wintun.dll: %w", err)
	}
	_ = os.Remove(backupPath)

	emit("done", n, n)
	return destPath, nil
}

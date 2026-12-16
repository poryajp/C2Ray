//go:build windows

package driver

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

	"golang.org/x/sys/windows"
)

const (
	winDivertVersion   = "2.2.2"
	winDivertZipURL    = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
	winDivertZipSHA256 = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
)

func winDivertZipEntriesForArch(goarch string) (dllEntry, sysEntry, sysName string, err error) {
	switch goarch {
	case "amd64":
		return "WinDivert-2.2.2-A/x64/WinDivert.dll", "WinDivert-2.2.2-A/x64/WinDivert64.sys", "WinDivert64.sys", nil
	case "386":
		return "WinDivert-2.2.2-A/x86/WinDivert.dll", "WinDivert-2.2.2-A/x86/WinDivert32.sys", "WinDivert32.sys", nil
	case "arm64":
		return "", "", "", errors.New("WinDivert 2.2.2 has no official signed kernel driver for Windows ARM64 (only windows/amd64 and windows/386 are supported)")
	default:
		return "", "", "", fmt.Errorf("unsupported Windows architecture for WinDivert: %s", goarch)
	}
}

func resolveDriverDirPlatform(binDir string) (string, bool) {
	_, _, sysName, err := winDivertZipEntriesForArch(runtime.GOARCH)
	if err != nil {
		return "", false
	}
	var candidates []string
	if strings.TrimSpace(binDir) != "" {
		candidates = append(candidates, filepath.Join(binDir, "windivert"), binDir)
	}
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		candidates = append(candidates, filepath.Dir(exe))
	}
	for _, dir := range candidates {
		dllPath := filepath.Join(dir, "WinDivert.dll")
		sysPath := filepath.Join(dir, sysName)
		dllInfo, dllErr := os.Stat(dllPath)
		sysInfo, sysErr := os.Stat(sysPath)
		if dllErr == nil && !dllInfo.IsDir() && dllInfo.Size() > 0 &&
			sysErr == nil && !sysInfo.IsDir() && sysInfo.Size() > 0 {
			return dir, true
		}
	}
	return "", false
}

func detectPlatform(binDir string) Capabilities {
	isAdmin := windows.GetCurrentProcessToken().IsElevated()
	_, _, sysName, archErr := winDivertZipEntriesForArch(runtime.GOARCH)
	driverDir, driverReady := resolveDriverDirPlatform(binDir)

	caps := Capabilities{
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		Backend:          "windivert",
		AdminPrivileges:  isAdmin,
		NetRaw:           isAdmin,
		DriverReady:      driverReady,
		FirewallReady:    true,
		CanInstallDriver: archErr == nil && !driverReady && strings.TrimSpace(binDir) != "",
		CanElevate:       !isAdmin,
		DriverDir:        driverDir,
	}
	if driverReady {
		caps.DriverVersion = winDivertVersion
	}

	var missing []string
	var hints []string
	if archErr != nil {
		missing = append(missing, archErr.Error())
	}
	if !isAdmin {
		missing = append(missing, "Administrator privileges required")
		hints = append(hints, "Click 'Restart as Administrator' or run c2ray.exe as Administrator.")
	}
	if archErr == nil && !driverReady {
		missing = append(missing, fmt.Sprintf("WinDivert.dll and %s not found", sysName))
		hints = append(hints, "Click 'Install WinDivert' (or press Start to auto-download WinDivert 2.2.2).")
	}

	if len(missing) == 0 {
		caps.Supported = true
	} else {
		caps.Reason = strings.Join(missing, "; ")
		caps.Hints = hints
	}
	return caps
}

func installPlatform(ctx context.Context, opts InstallOptions) (string, error) {
	if strings.TrimSpace(opts.BinDir) == "" || strings.TrimSpace(opts.TmpDir) == "" {
		return "", errors.New("binDir and tmpDir are required")
	}
	dllEntry, sysEntry, sysName, err := winDivertZipEntriesForArch(runtime.GOARCH)
	if err != nil {
		return "", err
	}

	destDir := filepath.Join(opts.BinDir, "windivert")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(opts.TmpDir, 0o755); err != nil {
		return "", err
	}

	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}

	dlURL := winDivertZipURL
	if mirror := strings.TrimSpace(opts.MirrorURL); mirror != "" {
		if !strings.HasSuffix(mirror, "/") {
			mirror += "/"
		}
		dlURL = mirror + winDivertZipURL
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
		return "", fmt.Errorf("download WinDivert: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download WinDivert: unexpected HTTP status %d", resp.StatusCode)
	}

	tmpZip := filepath.Join(opts.TmpDir, fmt.Sprintf("windivert-%s-%d.zip.part", winDivertVersion, time.Now().UnixNano()))
	defer os.Remove(tmpZip)

	f, err := os.OpenFile(tmpZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, 32*1024*1024))
	closeErr := f.Close()
	if copyErr != nil {
		return "", fmt.Errorf("save WinDivert zip: %w", copyErr)
	}
	if closeErr != nil {
		return "", closeErr
	}
	emit("verifying", n, n)

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA, winDivertZipSHA256) {
		return "", fmt.Errorf("WinDivert zip sha256 mismatch: got %s want %s", actualSHA, winDivertZipSHA256)
	}

	emit("extracting", n, n)
	zr, err := zip.OpenReader(tmpZip)
	if err != nil {
		return "", fmt.Errorf("open WinDivert zip: %w", err)
	}
	defer zr.Close()

	if err := extractZipEntryAtomic(zr.File, dllEntry, filepath.Join(destDir, "WinDivert.dll")); err != nil {
		return "", err
	}
	if err := extractZipEntryAtomic(zr.File, sysEntry, filepath.Join(destDir, sysName)); err != nil {
		return "", err
	}

	emit("done", n, n)
	return destDir, nil
}

func extractZipEntryAtomic(files []*zip.File, entryPath, destPath string) error {
	var target *zip.File
	for _, zf := range files {
		if strings.EqualFold(filepath.ToSlash(zf.Name), entryPath) && !zf.FileInfo().IsDir() {
			target = zf
			break
		}
	}
	if target == nil {
		return fmt.Errorf("%s not found inside WinDivert archive", entryPath)
	}

	rc, err := target.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	stagedPath := destPath + ".new"
	_ = os.Remove(stagedPath)
	out, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return fmt.Errorf("create staged %s: %w", filepath.Base(destPath), err)
	}
	if _, err := io.Copy(out, io.LimitReader(rc, 16*1024*1024)); err != nil {
		_ = out.Close()
		_ = os.Remove(stagedPath)
		return fmt.Errorf("extract %s: %w", filepath.Base(destPath), err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(stagedPath)
		return err
	}

	backupPath := destPath + ".bak"
	hadExisting := false
	if _, err := os.Stat(destPath); err == nil {
		hadExisting = true
		_ = os.Remove(backupPath)
		if err := os.Rename(destPath, backupPath); err != nil {
			_ = os.Remove(stagedPath)
			return fmt.Errorf("backup existing %s: %w", filepath.Base(destPath), err)
		}
	}
	if err := os.Rename(stagedPath, destPath); err != nil {
		if hadExisting {
			_ = os.Rename(backupPath, destPath)
		}
		_ = os.Remove(stagedPath)
		return fmt.Errorf("install %s: %w", filepath.Base(destPath), err)
	}
	_ = os.Remove(backupPath)
	return nil
}

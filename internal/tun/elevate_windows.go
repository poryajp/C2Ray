//go:build windows

package tun

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func waitForPIDExit(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		// Process already exited or handle unavailable.
		return
	}
	defer windows.CloseHandle(h)

	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 1000
	}
	_, _ = windows.WaitForSingleObject(h, ms)
}

func elevateSelf(dataDir string) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	if abs, absErr := filepath.Abs(exePath); absErr == nil {
		exePath = abs
	}

	cwd, err := os.Getwd()
	if err != nil || strings.TrimSpace(cwd) == "" {
		cwd = filepath.Dir(exePath)
	}

	args := BuildElevatedArgs(os.Args[1:], dataDir, os.Getpid())
	escaped := make([]string, 0, len(args))
	for _, a := range args {
		escaped = append(escaped, syscall.EscapeArg(a))
	}
	argLine := strings.Join(escaped, " ")

	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	argsPtr, err := windows.UTF16PtrFromString(argLine)
	if err != nil {
		return err
	}
	cwdPtr, err := windows.UTF16PtrFromString(cwd)
	if err != nil {
		return err
	}

	if err := windows.ShellExecute(0, verbPtr, exePtr, argsPtr, cwdPtr, windows.SW_SHOWNORMAL); err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return errors.New("UAC elevation was cancelled or denied")
		}
		return fmt.Errorf("UAC elevation failed: %w", err)
	}
	return nil
}

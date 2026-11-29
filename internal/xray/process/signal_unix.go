//go:build !windows

package process

import (
	"os/exec"
	"syscall"
	"time"
)

func configureCmdForGracefulStop(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	cmd.WaitDelay = 3 * time.Second
}

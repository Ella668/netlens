//go:build darwin

package netdiag

import (
	"context"
	"os/exec"
	"syscall"
	"time"
)

// runCmd executes a child process in its own process group and kills the entire group on cancel/timeout.
func runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 300 * time.Millisecond
	return cmd.CombinedOutput()
}

// runCmdOutput executes a child process in its own process group and returns stdout only.
func runCmdOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 300 * time.Millisecond
	return cmd.Output()
}

//go:build unix

package main

import (
	"context"
	"os/exec"
	"syscall"
)

// shellCommand runs in its own process group, so the time limit also stops
// anything the agent started.
func shellCommand(ctx context.Context, s string) *exec.Cmd {
	c := exec.CommandContext(ctx, "sh", "-c", s)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	return c
}

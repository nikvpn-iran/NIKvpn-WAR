//go:build !windows

package engine

import (
	"os/exec"
	"sync"
	"syscall"
)

type childProcess struct {
	pid  int
	once sync.Once
}

func startChild(cmd *exec.Cmd) (*childProcess, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &childProcess{pid: cmd.Process.Pid}, nil
}

func (child *childProcess) Kill() {
	child.once.Do(func() { syscall.Kill(-child.pid, syscall.SIGKILL) })
}

func (child *childProcess) Close() { child.Kill() }

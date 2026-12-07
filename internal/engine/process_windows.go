//go:build windows

package engine

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

// A kill-on-close Job Object owns the complete process tree. The process starts
// suspended, is assigned to the job, then resumes, so it cannot spawn children
// in the gap between CreateProcess and AssignProcessToJobObject.
var kernel32 = syscall.NewLazyDLL("kernel32.dll")
var createJobObject = kernel32.NewProc("CreateJobObjectW")
var setJobInformation = kernel32.NewProc("SetInformationJobObject")
var assignToJob = kernel32.NewProc("AssignProcessToJobObject")
var resumeProcess = syscall.NewLazyDLL("ntdll.dll").NewProc("NtResumeProcess")

type jobBasicLimit struct {
	ProcessTime, JobTime int64
	Flags                uint32
	MinWorkingSet        uintptr
	MaxWorkingSet        uintptr
	ActiveProcessLimit   uint32
	Affinity             uintptr
	PriorityClass        uint32
	SchedulingClass      uint32
}

type jobExtendedLimit struct {
	Basic                                                      jobBasicLimit
	IOCounters                                                 [6]uint64
	ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory uintptr
}

type childProcess struct {
	job  syscall.Handle
	once sync.Once
}

func startChild(cmd *exec.Cmd) (*childProcess, error) {
	if err := resumeProcess.Find(); err != nil {
		return nil, errors.New("suspended process resume is unavailable")
	}
	job, _, _ := createJobObject.Call(0, 0)
	if job == 0 {
		return nil, errors.New("cannot create process job")
	}
	child := &childProcess{job: syscall.Handle(job)}
	limits := jobExtendedLimit{}
	limits.Basic.Flags = 0x2000 // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	ok, _, _ := setJobInformation.Call(job, 9, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits))
	if ok == 0 {
		child.Close()
		return nil, errors.New("cannot configure process job")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000004 | 0x08000000, HideWindow: true} // CREATE_SUSPENDED | CREATE_NO_WINDOW
	if err := cmd.Start(); err != nil {
		child.Close()
		return nil, err
	}
	process, err := syscall.OpenProcess(0x0100|0x0001|0x0800, false, uint32(cmd.Process.Pid)) // SET_QUOTA, TERMINATE, SUSPEND_RESUME
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		child.Close()
		return nil, err
	}
	defer syscall.CloseHandle(process)
	ok, _, _ = assignToJob.Call(job, uintptr(process))
	if ok == 0 {
		cmd.Process.Kill()
		cmd.Wait()
		child.Close()
		return nil, errors.New("cannot confine process to job")
	}
	status, _, _ := resumeProcess.Call(uintptr(process))
	if status != 0 {
		child.Close()
		cmd.Wait()
		return nil, errors.New("cannot resume confined process")
	}
	return child, nil
}

func (child *childProcess) Kill() {
	child.once.Do(func() { syscall.CloseHandle(child.job) })
}

func (child *childProcess) Close() { child.Kill() }

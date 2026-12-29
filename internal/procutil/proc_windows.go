//go:build windows

package procutil

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

var (
	kernel32     = syscall.NewLazyDLL("kernel32.dll")
	createJob    = kernel32.NewProc("CreateJobObjectW")
	setJob       = kernel32.NewProc("SetInformationJobObject")
	assignJob    = kernel32.NewProc("AssignProcessToJobObject")
	threadFirst  = kernel32.NewProc("Thread32First")
	threadNext   = kernel32.NewProc("Thread32Next")
	openThread   = kernel32.NewProc("OpenThread")
	resumeThread = kernel32.NewProc("ResumeThread")
)

// JOBOBJECT_EXTENDED_LIMIT_INFORMATION layout for amd64 and arm64.
type jobLimits struct {
	ProcessTime, JobTime                                       int64
	LimitFlags                                                 uint32
	MinimumWorkingSet, MaximumWorkingSet                       uintptr
	ActiveProcessLimit                                         uint32
	Affinity                                                   uintptr
	PriorityClass, SchedulingClass                             uint32
	IO                                                         [6]uint64
	ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory uintptr
}

func createKillOnCloseJob(pid uint32) (syscall.Handle, error) {
	const jobObjectExtendedLimitInformation = 9
	const killOnClose = 0x2000
	const processSetQuotaAndTerminate = 0x100 | 1

	proc, err := syscall.OpenProcess(processSetQuotaAndTerminate, false, pid)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(proc)

	h, _, err := createJob.Call(0, 0)
	if h == 0 {
		return 0, err
	}
	limits := jobLimits{LimitFlags: killOnClose}
	ok, _, err := setJob.Call(h, jobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits))
	if ok != 0 {
		ok, _, err = assignJob.Call(h, uintptr(proc))
	}
	if ok == 0 {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return 0, err
	}
	return syscall.Handle(h), nil
}

func resumePrimaryThread(pid uint32) error {
	snapshot, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(snapshot)

	var entry struct {
		Size, Usage, ID, OwnerPID, BasePriority, DeltaPriority, Flags uint32
	}
	for next := threadFirst; ; next = threadNext {
		entry.Size = uint32(unsafe.Sizeof(entry))
		ok, _, err := next.Call(uintptr(snapshot), uintptr(unsafe.Pointer(&entry)))
		if ok == 0 {
			return err
		}
		if entry.OwnerPID != pid {
			continue
		}
		const threadSuspendResume = 2
		h, _, err := openThread.Call(threadSuspendResume, 0, uintptr(entry.ID))
		if h == 0 {
			return err
		}
		defer syscall.CloseHandle(syscall.Handle(h))
		if n, _, err := resumeThread.Call(h); uint32(n) == 0xffffffff {
			return err
		}
		return nil
	}
}

// StartProcessTree starts cmd suspended, binds it to a kill-on-close Job Object so
// grandchildren cannot outlive or hold inherited pipes, and resumes the child.
func StartProcessTree(cmd *exec.Cmd, hideWindow bool, logf func(string, ...any)) (*ProcessHandle, error) {
	const (
		createSuspended = 0x00000004
		createNoWindow  = 0x08000000
	)
	flags := uint32(createSuspended)
	if hideWindow {
		flags |= createNoWindow
	}
	attr := &syscall.SysProcAttr{
		HideWindow:    hideWindow,
		CreationFlags: flags,
	}
	if cmd.SysProcAttr != nil {
		attr.CmdLine = cmd.SysProcAttr.CmdLine
		attr.CreationFlags |= cmd.SysProcAttr.CreationFlags
		attr.HideWindow = attr.HideWindow || cmd.SysProcAttr.HideWindow
	}
	cmd.SysProcAttr = attr

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := uint32(cmd.Process.Pid)
	job, err := createKillOnCloseJob(pid)
	if err != nil && logf != nil {
		logf("Job Object assignment failed, supervising direct child only: %v", err)
	}
	stop := func() {
		if job != 0 {
			_ = syscall.CloseHandle(job)
		} else if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	if err := resumePrimaryThread(pid); err != nil {
		stop()
		_ = cmd.Wait()
		return nil, fmt.Errorf("resume child: %w", err)
	}
	return &ProcessHandle{
		cmd:    cmd,
		stopFn: stop,
	}, nil
}

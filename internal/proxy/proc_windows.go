//go:build windows

package proxy

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

var (
	kernel       = syscall.NewLazyDLL("kernel32.dll")
	createJob    = kernel.NewProc("CreateJobObjectW")
	setJob       = kernel.NewProc("SetInformationJobObject")
	assignJob    = kernel.NewProc("AssignProcessToJobObject")
	threadFirst  = kernel.NewProc("Thread32First")
	threadNext   = kernel.NewProc("Thread32Next")
	openThread   = kernel.NewProc("OpenThread")
	resumeThread = kernel.NewProc("ResumeThread")
)

// JOBOBJECT_EXTENDED_LIMIT_INFORMATION for amd64 and arm64.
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

func ownJob(pid uint32) (syscall.Handle, error) {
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
		syscall.CloseHandle(syscall.Handle(h))
		return 0, err
	}
	return syscall.Handle(h), nil
}

// os/exec closes the primary thread handle. Locate it while the child is
// suspended so it cannot launch descendants before assignment.
func resumeChild(pid uint32) error {
	snapshot, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(snapshot)
	var entry struct{ Size, Usage, ID, OwnerPID, BasePriority, DeltaPriority, Flags uint32 }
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

func startChild(cmd *exec.Cmd, logf func(string, ...any)) (func(), error) {
	return startWindowsChild(cmd, logf, ownJob)
}
func startWindowsChild(cmd *exec.Cmd, logf func(string, ...any), assign func(uint32) (syscall.Handle, error)) (func(), error) {
	const createSuspended = 4
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createSuspended}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := uint32(cmd.Process.Pid)
	job, err := assign(pid)
	if err != nil {
		logf("Job Object assignment failed, supervising direct child only: %v", err)
	}
	stop := func() {
		if job != 0 {
			syscall.CloseHandle(job)
		} else {
			_ = cmd.Process.Kill()
		}
	}
	if err := resumeChild(pid); err != nil {
		stop()
		_ = cmd.Wait()
		return nil, fmt.Errorf("resume child: %w", err)
	}
	return stop, nil
}

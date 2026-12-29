//go:build windows

package autostart

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	hkeyCurrentUser = uintptr(0x80000001)
	keyQueryValue   = 0x0001
	keySetValue     = 0x0002
	regSZ           = 1
	regExpandSZ     = 2
	maxRunCmdLen    = 260
	errFileNotFound = syscall.Errno(2)
	runRegSubKey    = `Software\Microsoft\Windows\CurrentVersion\Run`
)

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKey  = advapi32.NewProc("RegOpenKeyExW")
	procRegCreate   = advapi32.NewProc("RegCreateKeyExW")
	procRegQueryVal = advapi32.NewProc("RegQueryValueExW")
	procRegSetVal   = advapi32.NewProc("RegSetValueExW")
	procRegDelVal   = advapi32.NewProc("RegDeleteValueW")
	procRegCloseKey = advapi32.NewProc("RegCloseKey")
)

// GetStatus checks whether MCPGuard is registered in HKCU\...\Run and verifies
// registry value type, non-empty command, length, and binary existence (MG-103).
func GetStatus() (Status, error) {
	st := Status{
		Platform: "windows",
		Location: `HKCU\` + runRegSubKey + `\` + AppName,
	}

	val, valType, exists, err := queryRunValue(AppName)
	if err != nil {
		return st, err
	}
	st.Registered = exists
	st.Command = val
	if !exists {
		return st, nil
	}
	if valType != regSZ && valType != regExpandSZ {
		st.ValidationError = fmt.Sprintf("unexpected registry value type %d", valType)
		return st, nil
	}
	if val == "" {
		st.ValidationError = "empty autostart command"
		return st, nil
	}
	if len(val) > maxRunCmdLen {
		st.ValidationError = fmt.Sprintf("autostart command exceeds %d-character Run limit", maxRunCmdLen)
		return st, nil
	}
	exePath := parseFirstExecutable(val)
	if verr := validateTargetBinary(exePath); verr != nil {
		st.ValidationError = verr.Error()
		return st, nil
	}
	st.Valid = true
	st.Enabled = true
	return st, nil
}

// Enable registers MCP-Guard Tray in HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
func Enable() (Status, error) {
	exe, args, err := ResolveTrayCommand()
	if err != nil {
		return Status{}, err
	}
	cmdLine := FormatWindowsCommandLine(exe, args)
	if len(cmdLine) > maxRunCmdLen {
		return Status{}, fmt.Errorf("autostart command length %d exceeds Windows Run limit (%d)", len(cmdLine), maxRunCmdLen)
	}
	if err := setRunValue(AppName, cmdLine); err != nil {
		return Status{}, err
	}
	return GetStatus()
}

// Disable removes MCPGuard from HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
func Disable() (Status, error) {
	if err := deleteRunValue(AppName); err != nil {
		return Status{}, err
	}
	return GetStatus()
}

func queryRunValue(name string) (string, uint32, bool, error) {
	subKey, err := syscall.UTF16PtrFromString(runRegSubKey)
	if err != nil {
		return "", 0, false, err
	}
	var hKey uintptr
	r, _, _ := procRegOpenKey.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(subKey)), 0, keyQueryValue, uintptr(unsafe.Pointer(&hKey)))
	if r != 0 {
		if syscall.Errno(r) == errFileNotFound {
			return "", 0, false, nil
		}
		return "", 0, false, fmt.Errorf("RegOpenKeyExW failed: %w", syscall.Errno(r))
	}
	defer procRegCloseKey.Call(hKey)

	valName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", 0, false, err
	}
	var valType uint32
	var bufSize uint32
	r, _, _ = procRegQueryVal.Call(hKey, uintptr(unsafe.Pointer(valName)), 0, uintptr(unsafe.Pointer(&valType)), 0, uintptr(unsafe.Pointer(&bufSize)))
	if r != 0 {
		if syscall.Errno(r) == errFileNotFound {
			return "", 0, false, nil
		}
		return "", 0, false, fmt.Errorf("RegQueryValueExW size query failed: %w", syscall.Errno(r))
	}
	if bufSize == 0 {
		return "", valType, true, nil
	}
	buf := make([]uint16, (bufSize+1)/2)
	r, _, _ = procRegQueryVal.Call(hKey, uintptr(unsafe.Pointer(valName)), 0, uintptr(unsafe.Pointer(&valType)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bufSize)))
	if r != 0 {
		return "", valType, false, fmt.Errorf("RegQueryValueExW read failed: %w", syscall.Errno(r))
	}
	return syscall.UTF16ToString(buf), valType, true, nil
}

func setRunValue(name, value string) error {
	subKey, err := syscall.UTF16PtrFromString(runRegSubKey)
	if err != nil {
		return err
	}
	var hKey uintptr
	var disp uint32
	r, _, _ := procRegCreate.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKey)),
		0, 0, 0,
		keySetValue,
		0,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if r != 0 {
		return fmt.Errorf("RegCreateKeyExW failed: %w", syscall.Errno(r))
	}
	defer procRegCloseKey.Call(hKey)

	valName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	data, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	byteLen := uint32(len(data) * 2)
	r, _, _ = procRegSetVal.Call(
		hKey,
		uintptr(unsafe.Pointer(valName)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(byteLen),
	)
	if r != 0 {
		return fmt.Errorf("RegSetValueExW failed: %w", syscall.Errno(r))
	}
	return nil
}

func deleteRunValue(name string) error {
	subKey, err := syscall.UTF16PtrFromString(runRegSubKey)
	if err != nil {
		return err
	}
	var hKey uintptr
	r, _, _ := procRegOpenKey.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(subKey)), 0, keySetValue, uintptr(unsafe.Pointer(&hKey)))
	if r != 0 {
		if syscall.Errno(r) == errFileNotFound {
			return nil
		}
		return fmt.Errorf("RegOpenKeyExW failed: %w", syscall.Errno(r))
	}
	defer procRegCloseKey.Call(hKey)

	valName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r, _, _ = procRegDelVal.Call(hKey, uintptr(unsafe.Pointer(valName)))
	if r != 0 && syscall.Errno(r) != errFileNotFound {
		return fmt.Errorf("RegDeleteValueW failed: %w", syscall.Errno(r))
	}
	return nil
}

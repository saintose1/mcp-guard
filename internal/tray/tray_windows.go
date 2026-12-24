//go:build windows

package tray

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/saintose1/mcp-guard/internal/notify"
)

const (
	// Window messages
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmNull           = 0x0000
	wmUser           = 0x0400
	wmTrayCallback   = wmUser + 1
	wmAppUpdateTray  = wmUser + 2
	wmAppShowBalloon = wmUser + 3
	wmLButtonUp      = 0x0202
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	wmContextMenu    = 0x007B

	// Shell_NotifyIcon constants
	nimAdd             = 0x00000000
	nimModify          = 0x00000001
	nimDelete          = 0x00000002
	nifMessage         = 0x00000001
	nifIcon            = 0x00000002
	nifTip             = 0x00000004
	nifInfo            = 0x00000010
	niifInfo           = 0x00000001
	niifWarning        = 0x00000002
	niifError          = 0x00000003
	ninBalloonUserClick = 0x0405

	// Menu flags
	mfString    = 0x00000000
	mfGrayed    = 0x00000001
	mfDisabled  = 0x00000002
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800

	// TrackPopupMenu flags
	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmReturnCmd   = 0x0100

	// Menu command IDs
	cmdPendingApprovals = 1001
	cmdOpenConsole      = 1002
	cmdOpenBrowser      = 1003
	cmdClearAlert       = 1004
	cmdScanHarnesses    = 1005
	cmdRunDemo          = 1006
	cmdToggleMute       = 1007
	cmdToggleAutostart  = 1008
	cmdOpenAuditFolder  = 1009
	cmdQuit             = 1010

	errAlreadyExists = syscall.Errno(183)
	singleInstanceMutexName = `Local\MCPGuardTraySingleInstance`
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	user32                 = syscall.NewLazyDLL("user32.dll")
	shell32                = syscall.NewLazyDLL("shell32.dll")

	procCreateMutexW       = kernel32.NewProc("CreateMutexW")
	procCloseHandle        = kernel32.NewProc("CloseHandle")
	procGetModuleHandleW   = kernel32.NewProc("GetModuleHandleW")

	procRegisterClassExW   = user32.NewProc("RegisterClassExW")
	procCreateWindowExW    = user32.NewProc("CreateWindowExW")
	procDestroyWindow      = user32.NewProc("DestroyWindow")
	procDefWindowProcW     = user32.NewProc("DefWindowProcW")
	procGetMessageW        = user32.NewProc("GetMessageW")
	procTranslateMessage   = user32.NewProc("TranslateMessage")
	procDispatchMessageW   = user32.NewProc("DispatchMessageW")
	procPostMessageW       = user32.NewProc("PostMessageW")
	procPostQuitMessage    = user32.NewProc("PostQuitMessage")
	procRegisterWindowMsgW = user32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu    = user32.NewProc("CreatePopupMenu")
	procAppendMenuW        = user32.NewProc("AppendMenuW")
	procTrackPopupMenu     = user32.NewProc("TrackPopupMenu")
	procDestroyMenu        = user32.NewProc("DestroyMenu")
	procSetForegroundWnd   = user32.NewProc("SetForegroundWindow")
	procGetCursorPos       = user32.NewProc("GetCursorPos")
	procCreateIconFromRes  = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon        = user32.NewProc("DestroyIcon")

	procShellNotifyIconW   = shell32.NewProc("Shell_NotifyIconW")
)

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutOrVer    uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         guid
	hBalloonIcon     uintptr
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	X int32
	Y int32
}

type msg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type winTrayInstance struct {
	ctx            context.Context
	cancel         context.CancelFunc
	ctrl           *Controller
	hwnd           uintptr
	taskbarCreated uint32
	icons          map[IconState]uintptr

	mu             sync.Mutex
	pendingBalloon *notify.Notification
	lastBalloonURL string
}

var (
	activeWinTrayMu sync.Mutex
	activeWinTray   *winTrayInstance
)

// Run launches MCP-Guard in Windows System Tray mode with single-instance protection,
// embedded/attached Hub, live SSE updates, dynamic shield icon, context menu, and
// native Windows Action Center notifications.
func Run(ctx context.Context, opts Options) error {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:4040"
	}

	// Single-instance guard: if another mcp-guard-tray is already running, simply open the console!
	mutexHandle, alreadyRunning, err := acquireSingleInstanceMutex()
	if err == nil && alreadyRunning {
		_ = OpenAppWindow("http://" + opts.ListenAddr)
		return nil
	}
	if mutexHandle != 0 {
		defer procCloseHandle.Call(mutexHandle)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ctrl, err := NewController(opts)
	if err != nil {
		return err
	}
	defer ctrl.Close()

	inst := &winTrayInstance{
		ctx:    runCtx,
		cancel: cancel,
		ctrl:   ctrl,
		icons:  make(map[IconState]uintptr),
	}

	// Wire direct Win32 Shell_NotifyIconW(NIF_INFO) notification backend (zero PowerShell flash!).
	ctrl.SetNotifyBackend(inst)
	ctrl.SetUpdateCallback(func(_ Snapshot) {
		inst.postUpdate()
	})

	// Run Win32 message loop on a dedicated OS-locked thread.
	readyCh := make(chan error, 1)
	doneCh := make(chan error, 1)
	go inst.runWin32Loop(readyCh, doneCh)

	if err := <-readyCh; err != nil {
		return err
	}

	ctrl.StartSSEObserver(runCtx)

	if opts.OpenOnStart {
		ctrl.OpenConsole("#overview")
	}

	// Forward context cancellation to Win32 message loop.
	go func() {
		<-runCtx.Done()
		inst.postClose()
	}()

	return <-doneCh
}

// Send implements notify.Backend using native Win32 Shell_NotifyIconW (NIF_INFO).
func (w *winTrayInstance) Send(n notify.Notification) error {
	w.mu.Lock()
	cp := n
	w.pendingBalloon = &cp
	if n.TargetHash != "" {
		w.lastBalloonURL = n.TargetHash
	}
	hwnd := w.hwnd
	w.mu.Unlock()

	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppShowBalloon, 0, 0)
	}
	return nil
}

func (w *winTrayInstance) postUpdate() {
	w.mu.Lock()
	hwnd := w.hwnd
	w.mu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppUpdateTray, 0, 0)
	}
}

func (w *winTrayInstance) postClose() {
	w.mu.Lock()
	hwnd := w.hwnd
	w.mu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
}

func (w *winTrayInstance) runWin32Loop(readyCh chan<- error, doneCh chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	for _, st := range []IconState{StateCalm, StateAttention, StateAlert} {
		hIcon, err := createIconFromDIB(GenerateShieldDIB(st))
		if err != nil {
			readyCh <- fmt.Errorf("create tray icon (%s): %w", st, err)
			doneCh <- err
			return
		}
		w.icons[st] = hIcon
	}
	defer func() {
		for _, h := range w.icons {
			if h != 0 {
				procDestroyIcon.Call(h)
			}
		}
	}()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString("MCPGuardTrayWindowClass")
	tbMsg, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	tbID, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(tbMsg)))
	w.taskbarCreated = uint32(tbID)

	activeWinTrayMu.Lock()
	activeWinTray = w
	activeWinTrayMu.Unlock()
	defer func() {
		activeWinTrayMu.Lock()
		if activeWinTray == w {
			activeWinTray = nil
		}
		activeWinTrayMu.Unlock()
	}()

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(winTrayWndProc),
		hInstance:     hInst,
		lpszClassName: className,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	titlePtr, _ := syscall.UTF16PtrFromString("MCP-Guard")
	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(titlePtr)),
		0, 0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		err := fmt.Errorf("CreateWindowExW failed: %w", callErr)
		readyCh <- err
		doneCh <- err
		return
	}

	w.mu.Lock()
	w.hwnd = hwnd
	w.mu.Unlock()

	if err := w.addTrayIcon(); err != nil {
		procDestroyWindow.Call(hwnd)
		readyCh <- err
		doneCh <- err
		return
	}
	defer w.deleteTrayIcon()

	readyCh <- nil

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	doneCh <- nil
}

func (w *winTrayInstance) addTrayIcon() error {
	snap := w.ctrl.Snapshot()
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = w.hwnd
	nid.uID = 1
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmTrayCallback
	nid.hIcon = w.icons[snap.State]
	copyUTF16(nid.szTip[:], snap.Tooltip)

	r, _, err := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	if r == 0 {
		return fmt.Errorf("Shell_NotifyIconW(NIM_ADD) failed: %w", err)
	}
	return nil
}

func (w *winTrayInstance) updateTrayIcon() {
	snap := w.ctrl.Snapshot()
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = w.hwnd
	nid.uID = 1
	nid.uFlags = nifIcon | nifTip
	nid.hIcon = w.icons[snap.State]
	copyUTF16(nid.szTip[:], snap.Tooltip)

	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (w *winTrayInstance) showPendingBalloon() {
	w.mu.Lock()
	n := w.pendingBalloon
	w.pendingBalloon = nil
	w.mu.Unlock()
	if n == nil {
		return
	}

	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = w.hwnd
	nid.uID = 1
	nid.uFlags = nifInfo
	copyUTF16(nid.szInfoTitle[:], n.Title)
	copyUTF16(nid.szInfo[:], n.Message)
	switch n.Level {
	case notify.LevelError:
		nid.dwInfoFlags = niifError
	case notify.LevelWarning:
		nid.dwInfoFlags = niifWarning
	default:
		nid.dwInfoFlags = niifInfo
	}

	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (w *winTrayInstance) deleteTrayIcon() {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = w.hwnd
	nid.uID = 1
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (w *winTrayInstance) showContextMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	snap := w.ctrl.Snapshot()
	statusWord := "Running"
	if !snap.Connected {
		statusWord = "Connecting"
	}
	headerText := fmt.Sprintf("MCP-Guard • %s (%s)", statusWord, snap.HubAddr)
	appendMenuItem(hMenu, mfString|mfDisabled|mfGrayed, 0, headerText)

	pendingText := fmt.Sprintf("Pending approvals: %d", snap.PendingCount)
	appendMenuItem(hMenu, mfString, cmdPendingApprovals, pendingText)
	appendMenuItem(hMenu, mfString, cmdOpenConsole, "Open Security Console")
	appendMenuItem(hMenu, mfString, cmdOpenBrowser, "Open in Browser")
	if snap.HasUnreadAlert {
		appendMenuItem(hMenu, mfString, cmdClearAlert, "Clear Alert")
	}

	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdScanHarnesses, "Scan All Harnesses")
	appendMenuItem(hMenu, mfString, cmdRunDemo, "Run Red-Team Demo")

	appendMenuItem(hMenu, mfSeparator, 0, "")
	muteFlags := uint32(mfString)
	if w.ctrl.IsMuted() {
		muteFlags |= mfChecked
	}
	appendMenuItem(hMenu, muteFlags, cmdToggleMute, "Mute Notifications")

	autoFlags := uint32(mfString)
	if w.ctrl.IsAutostartEnabled() {
		autoFlags |= mfChecked
	}
	appendMenuItem(hMenu, autoFlags, cmdToggleAutostart, "Start with Windows")
	appendMenuItem(hMenu, mfString, cmdOpenAuditFolder, "Open Audit Log Folder")

	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdQuit, "Quit MCP-Guard")

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWnd.Call(w.hwnd)

	cmdID, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmBottomAlign|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		w.hwnd,
		0,
	)
	procPostMessageW.Call(w.hwnd, wmNull, 0, 0)

	switch uint32(cmdID) {
	case cmdPendingApprovals:
		w.ctrl.OpenConsole("#approvals")
	case cmdOpenConsole:
		w.ctrl.OpenConsole("#overview")
	case cmdOpenBrowser:
		w.ctrl.OpenInBrowser("#overview")
	case cmdClearAlert:
		w.ctrl.ClearAlert()
	case cmdScanHarnesses:
		w.ctrl.ScanAllHarnesses(w.ctx)
	case cmdRunDemo:
		w.ctrl.RunRedTeamDemo(w.ctx)
	case cmdToggleMute:
		w.ctrl.ToggleMute()
	case cmdToggleAutostart:
		_, _ = w.ctrl.ToggleAutostart()
	case cmdOpenAuditFolder:
		w.ctrl.OpenAuditFolder()
	case cmdQuit:
		w.cancel()
		procPostMessageW.Call(w.hwnd, wmClose, 0, 0)
	}
}

func winTrayWndProc(hwnd uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
	activeWinTrayMu.Lock()
	inst := activeWinTray
	activeWinTrayMu.Unlock()

	if inst != nil {
		if inst.taskbarCreated != 0 && uMsg == inst.taskbarCreated {
			_ = inst.addTrayIcon()
			return 0
		}
		switch uMsg {
		case wmAppUpdateTray:
			inst.updateTrayIcon()
			return 0
		case wmAppShowBalloon:
			inst.showPendingBalloon()
			return 0
		case wmTrayCallback:
			switch uint32(lParam) {
			case wmLButtonUp, wmLButtonDblClk:
				snap := inst.ctrl.Snapshot()
				target := "#overview"
				if snap.PendingCount > 0 {
					target = "#approvals"
				} else if snap.HasUnreadAlert && snap.LastTargetHash != "" {
					target = snap.LastTargetHash
				}
				inst.ctrl.OpenConsole(target)
			case wmRButtonUp, wmContextMenu:
				inst.showContextMenu()
			case ninBalloonUserClick:
				inst.mu.Lock()
				hash := inst.lastBalloonURL
				inst.mu.Unlock()
				if hash == "" {
					hash = "#overview"
				}
				inst.ctrl.OpenConsole(hash)
			}
			return 0
		case wmClose:
			procDestroyWindow.Call(hwnd)
			return 0
		case wmDestroy:
			procPostQuitMessage.Call(0)
			return 0
		}
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(uMsg), wParam, lParam)
	return ret
}

func acquireSingleInstanceMutex() (handle uintptr, alreadyRunning bool, err error) {
	namePtr, err := syscall.UTF16PtrFromString(singleInstanceMutexName)
	if err != nil {
		return 0, false, err
	}
	h, _, lastErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		return 0, false, lastErr
	}
	if lastErr == errAlreadyExists {
		procCloseHandle.Call(h)
		return 0, true, nil
	}
	return h, false, nil
}

func createIconFromDIB(dib []byte) (uintptr, error) {
	if len(dib) == 0 {
		return 0, fmt.Errorf("empty icon DIB")
	}
	hIcon, _, err := procCreateIconFromRes.Call(
		uintptr(unsafe.Pointer(&dib[0])),
		uintptr(len(dib)),
		1,          // fIcon = TRUE
		0x00030000, // dwVer = Windows icon format
		iconSize,
		iconSize,
		0,
	)
	if hIcon == 0 {
		return 0, fmt.Errorf("CreateIconFromResourceEx failed: %w", err)
	}
	return hIcon, nil
}

func appendMenuItem(hMenu uintptr, flags uint32, id uintptr, label string) {
	var ptr uintptr
	if label != "" {
		u, err := syscall.UTF16PtrFromString(label)
		if err == nil {
			ptr = uintptr(unsafe.Pointer(u))
		}
	}
	procAppendMenuW.Call(hMenu, uintptr(flags), id, ptr)
}

func copyUTF16(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		dst[0] = 0
		return
	}
	n := len(u)
	if n > len(dst) {
		n = len(dst)
	}
	copy(dst[:n], u[:n])
	dst[len(dst)-1] = 0
}

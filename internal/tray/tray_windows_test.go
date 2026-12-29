//go:build windows

package tray

import (
	"fmt"
	"runtime"
	"testing"
	"unsafe"

	"github.com/saintose1/mcp-guard/internal/notify"
)

func TestAppendMenuItemAndCopyUTF16UnderGC(t *testing.T) {
	// MG-058: ensure typed *uint16 stays pinned across Win32 AppendMenuW under checkptr=2 & GC.
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		t.Fatalf("CreatePopupMenu returned 0")
	}
	defer procDestroyMenu.Call(hMenu)

	for i := 0; i < 64; i++ {
		label := fmt.Sprintf("Item %d\x00with-nul", i)
		appendMenuItem(hMenu, mfString, uintptr(2000+i), label)
		if i%8 == 0 {
			runtime.GC()
		}
	}

	var dst [16]uint16
	copyUTF16(dst[:], "hello\x00world")
	if dst[0] == 0 {
		t.Fatalf("copyUTF16 cleared string with embedded NUL")
	}
}

func TestWin32ABILayoutSurrogateTruncationAndBalloonQueue(t *testing.T) {
	// MG-096: compile-time / runtime verification of Win32 struct ABI sizes on amd64/arm64.
	if got := unsafe.Sizeof(point{}); got != 8 {
		t.Fatalf("POINT size=%d want 8", got)
	}
	if got := unsafe.Sizeof(msg{}); got != 48 {
		t.Fatalf("MSG size=%d want 48", got)
	}
	if got := unsafe.Sizeof(wndClassExW{}); got != 80 {
		t.Fatalf("WNDCLASSEXW size=%d want 80", got)
	}
	if got := unsafe.Sizeof(notifyIconDataW{}); got != 976 {
		t.Fatalf("NOTIFYICONDATAW size=%d want 976", got)
	}

	// MG-097: copyUTF16 must never leave a dangling UTF-16 high surrogate at the end of buffer.
	var tiny [5]uint16 // 4 code units + NUL: "abc" (3 units) + "🛡" (2 surrogate units) -> must keep "abc" + NUL
	copyUTF16(tiny[:], "abc🛡xyz")
	if tiny[3] != 0 {
		t.Fatalf("copyUTF16 left dangling high surrogate: %x", tiny)
	}

	// MG-097: bounded FIFO balloon queue preserves order and tracks overflow without overwriting earlier alerts.
	inst := &winTrayInstance{icons: make(map[IconState]uintptr)}
	_ = inst.Send(notify.Notification{Title: "First", Message: "m1", TargetHash: "#approvals"})
	_ = inst.Send(notify.Notification{Title: "Second", Message: "m2", TargetHash: "#pins"})
	if len(inst.balloonQueue) != 2 || inst.balloonQueue[0].Title != "First" || inst.balloonQueue[1].Title != "Second" {
		t.Fatalf("balloon FIFO queue did not preserve ordering: %+v", inst.balloonQueue)
	}

	// MG-114: CreateIconFromResourceEx succeeds across HiDPI sizes 16, 20, 24, 32.
	for _, px := range []int{16, 20, 24, 32} {
		h, err := createIconFromDIBSized(GenerateShieldDIBSized(StateCalm, px), px)
		if err != nil || h == 0 {
			t.Fatalf("createIconFromDIBSized(%d) failed: h=%d err=%v", px, h, err)
		}
		procDestroyIcon.Call(h)
	}
}

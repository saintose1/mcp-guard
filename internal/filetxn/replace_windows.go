package filetxn

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var convertSD = syscall.NewLazyDLL("advapi32.dll").NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")

// Mode 0600 alone does not restrict inherited Windows ACLs. Set a protected
// DACL at creation, before writing any secrets into the staging file.
func CreatePrivate(dir, pattern string) (*os.File, error) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return nil, err
	}
	sddl, err := syscall.UTF16PtrFromString("D:P(A;;FA;;;" + sid + ")(A;;FA;;;SY)")
	if err != nil {
		return nil, err
	}
	var sa syscall.SecurityAttributes
	sa.Length = uint32(unsafe.Sizeof(sa))
	ok, _, err := convertSD.Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&sa.SecurityDescriptor)), 0)
	if ok == 0 {
		return nil, err
	}
	defer syscall.LocalFree(syscall.Handle(sa.SecurityDescriptor))
	var suffix [12]byte
	if _, err = rand.Read(suffix[:]); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, strings.Replace(pattern, "*", hex.EncodeToString(suffix[:]), 1))
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_WRITE, 0, &sa, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// Go uses MoveFileExW with MOVEFILE_REPLACE_EXISTING on Windows.
// Never fall back to opening a locked destination for writing.
func replace(from, to string) error { return os.Rename(from, to) }

//go:build !windows

package policy

import (
	"errors"
	"os"
	"syscall"
)

// isMissingPathError reports whether err indicates only that the target leaf
// (or an intermediate non-existent directory component) does not exist.
// Permission errors, symlink loops (ELOOP), and I/O errors return false so
// ResolvePathForSandbox fails closed (MG-035).
func isMissingPathError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, os.ErrPermission) {
		return false
	}
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR)
}

//go:build windows

package policy

import (
	"errors"
	"os"
	"syscall"
)

const (
	winErrFileNotFound        syscall.Errno = 2
	winErrPathNotFound        syscall.Errno = 3
	winErrAccessDenied        syscall.Errno = 5
	winErrCantResolveFilename syscall.Errno = 1921
)

// isMissingPathError reports whether err indicates only that the target leaf
// (or an intermediate non-existent directory component) does not exist.
// Permission errors, symlink/reparse loops (ERROR_CANT_RESOLVE_FILENAME),
// invalid syntax, and I/O errors return false so ResolvePathForSandbox fails closed (MG-035).
func isMissingPathError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if errno == winErrAccessDenied || errno == winErrCantResolveFilename {
			return false
		}
		if errno == winErrFileNotFound || errno == winErrPathNotFound {
			return true
		}
	}
	return errors.Is(err, os.ErrNotExist)
}

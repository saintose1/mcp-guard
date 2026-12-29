//go:build !windows

package filetxn

import "os"

func replace(from, to string) error { return os.Rename(from, to) }

func CreatePrivate(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }

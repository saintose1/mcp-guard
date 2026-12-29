// Package filetxn commits private files without truncating the live destination.
package filetxn

import (
	"io"
	"os"
	"path/filepath"
)

func Write(path string, encode func(io.Writer) error) error {
	f, err := CreatePrivate(filepath.Dir(path), ".mcp-guard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = encode(f)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return replace(f.Name(), path)
}

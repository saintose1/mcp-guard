package filetxn

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestFailedEncodingPreservesDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.sarif")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("encode failed")
	err := Write(path, func(w io.Writer) error { _, _ = io.WriteString(w, "partial"); return fail })
	if b, e := os.ReadFile(path); err != fail || e != nil || string(b) != "original" {
		t.Fatal(err, e, string(b))
	}
}

package filetxn

import "os"

// Lock uses a stable sidecar because replacement changes the destination inode.
// Closing the returned file releases the lock. Never unlink the sidecar.
func Lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lock(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

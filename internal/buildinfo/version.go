package buildinfo

import "sync"

// Version is the single shared release version reported consistently across CLI, Hub, Tray,
// Scanner, and Demo components (MG-090).
var (
	mu      sync.RWMutex
	version = "0.5.0"
)

// Get returns the active build version string.
func Get() string {
	mu.RLock()
	defer mu.RUnlock()
	return version
}

// Set updates the active build version (called by main packages with ldflags-injected version).
func Set(v string) {
	if v == "" {
		return
	}
	mu.Lock()
	version = v
	mu.Unlock()
}

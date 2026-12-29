package tray

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ValidateBrowserURL verifies that rawURL is a safe HTTP(S) URL without control
// characters before handing it to OS launcher helpers (MG-101).
func ValidateBrowserURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", fmt.Errorf("empty URL")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("URL contains control character")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported URL scheme %q (expected http or https)", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("URL missing host")
	}
	return u.String(), nil
}

// startAndReap starts an external UI helper without blocking the caller and reaps
// its process exit status asynchronously so long-lived tray/CLI processes never leak zombies (MG-060).
func startAndReap(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

// OpenAppWindow launches the Security Console in a clean standalone app window
// (`--app=<url> --window-size=1280,820`) via Edge/Chrome/Chromium when installed,
// falling back cleanly to the default OS web browser.
func OpenAppWindow(rawURL string) error {
	safeURL, err := ValidateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	if browserPath := findChromiumAppBrowser(); browserPath != "" {
		cmd := exec.Command(browserPath, "--app="+safeURL, "--window-size=1280,820")
		hideWindowIfNeeded(cmd)
		if err := startAndReap(cmd); err == nil {
			return nil
		}
	}
	return OpenBrowser(safeURL)
}

// OpenBrowser opens rawURL in the user's default system web browser tab.
func OpenBrowser(rawURL string) error {
	safeURL, err := ValidateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", safeURL)
	case "darwin":
		cmd = exec.Command("open", safeURL)
	default:
		cmd = exec.Command("xdg-open", safeURL)
	}
	hideWindowIfNeeded(cmd)
	return startAndReap(cmd)
}

// OpenFolder opens a local directory (such as ~/.mcp-guard) in Explorer / Finder / xdg-open.
func OpenFolder(dir string) error {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" || clean == "." {
		return fmt.Errorf("empty folder path")
	}
	for _, r := range clean {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("folder path contains control character")
		}
	}
	_ = os.MkdirAll(clean, 0o700)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer.exe", clean)
	case "darwin":
		cmd = exec.Command("open", clean)
	default:
		cmd = exec.Command("xdg-open", clean)
	}
	return startAndReap(cmd)
}

func findChromiumAppBrowser() string {
	switch runtime.GOOS {
	case "windows":
		var candidates []string
		addWinCandidate := func(root string, rel ...string) {
			root = strings.TrimSpace(root)
			if root == "" || !filepath.IsAbs(root) {
				return
			}
			parts := append([]string{root}, rel...)
			candidates = append(candidates, filepath.Join(parts...))
		}
		pf86 := os.Getenv("ProgramFiles(x86)")
		pf := os.Getenv("ProgramFiles")
		local := os.Getenv("LOCALAPPDATA")
		addWinCandidate(pf86, "Microsoft", "Edge", "Application", "msedge.exe")
		addWinCandidate(pf, "Microsoft", "Edge", "Application", "msedge.exe")
		addWinCandidate(pf, "Google", "Chrome", "Application", "chrome.exe")
		addWinCandidate(pf86, "Google", "Chrome", "Application", "chrome.exe")
		addWinCandidate(local, "Google", "Chrome", "Application", "chrome.exe")
		addWinCandidate(local, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")
		addWinCandidate(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")

		for _, c := range candidates {
			if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
				return c
			}
		}
		for _, name := range []string{"msedge.exe", "chrome.exe", "brave.exe"} {
			if p, err := exec.LookPath(name); err == nil && filepath.IsAbs(p) {
				return p
			}
		}
	case "darwin":
		candidates := []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
		for _, c := range candidates {
			if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
				return c
			}
		}
	default:
		for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"} {
			if p, err := exec.LookPath(name); err == nil && filepath.IsAbs(p) {
				return p
			}
		}
	}
	return ""
}

// resolveCLIBinary locates the console `mcp-guard` executable so GUI `mcp-guard-tray.exe`
// can spawn `mcp-guard wrap` / `evil-server` for the 1-click Red-Team Demo.
// Never falls back to returning the GUI tray binary itself (MG-101).
func resolveCLIBinary() string {
	exe, err := os.Executable()
	if err != nil {
		if p, lookErr := exec.LookPath("mcp-guard"); lookErr == nil {
			return p
		}
		return ""
	}
	base := strings.ToLower(filepath.Base(exe))
	if base == "mcp-guard-tray.exe" || base == "mcp-guard-tray" {
		name := "mcp-guard"
		if runtime.GOOS == "windows" {
			name = "mcp-guard.exe"
		}
		sibling := filepath.Join(filepath.Dir(exe), name)
		if fi, statErr := os.Stat(sibling); statErr == nil && !fi.IsDir() {
			return sibling
		}
		if p, lookErr := exec.LookPath(name); lookErr == nil {
			return p
		}
		return ""
	}
	return exe
}

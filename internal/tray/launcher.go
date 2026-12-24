package tray

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// OpenAppWindow launches the Security Console in a clean standalone app window
// (`--app=<url> --window-size=1280,820`) via Edge/Chrome/Chromium when installed,
// falling back cleanly to the default OS web browser.
func OpenAppWindow(rawURL string) error {
	if browserPath := findChromiumAppBrowser(); browserPath != "" {
		cmd := exec.Command(browserPath, "--app="+rawURL, "--window-size=1280,820")
		hideWindowIfNeeded(cmd)
		if err := cmd.Start(); err == nil {
			return nil
		}
	}
	return OpenBrowser(rawURL)
}

// OpenBrowser opens rawURL in the user's default system web browser tab.
func OpenBrowser(rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	case "darwin":
		cmd = exec.Command("open", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	hideWindowIfNeeded(cmd)
	return cmd.Start()
}

// OpenFolder opens a local directory (such as ~/.mcp-guard) in Explorer / Finder / xdg-open.
func OpenFolder(dir string) error {
	if dir != "" {
		_ = os.MkdirAll(dir, 0o700)
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer.exe", dir)
	case "darwin":
		cmd = exec.Command("open", dir)
	default:
		cmd = exec.Command("xdg-open", dir)
	}
	return cmd.Start()
}

func findChromiumAppBrowser() string {
	switch runtime.GOOS {
	case "windows":
		pf86 := os.Getenv("ProgramFiles(x86)")
		pf := os.Getenv("ProgramFiles")
		local := os.Getenv("LOCALAPPDATA")
		candidates := []string{
			filepath.Join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(local, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(local, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
			filepath.Join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
		}
		for _, c := range candidates {
			if c != "" {
				if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
					return c
				}
			}
		}
		for _, name := range []string{"msedge.exe", "chrome.exe", "brave.exe"} {
			if p, err := exec.LookPath(name); err == nil {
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
			if p, err := exec.LookPath(name); err == nil {
				return p
			}
		}
	}
	return ""
}

// resolveCLIBinary locates the console `mcp-guard` executable so GUI `mcp-guard-tray.exe`
// can spawn `mcp-guard wrap` / `evil-server` for the 1-click Red-Team Demo.
func resolveCLIBinary() string {
	exe, err := os.Executable()
	if err != nil {
		return "mcp-guard"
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
	}
	return exe
}

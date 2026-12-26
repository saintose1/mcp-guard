package main

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"github.com/saintose1/mcp-guard/internal/tray"
)

var version = "0.4.0"

// mcp-guard-tray is the lightweight GUI-subsystem launcher (`-ldflags="-H=windowsgui"`)
// designed for double-clicking or OS autostart without opening a console window.
func main() {
	listen := flag.String("listen", "127.0.0.1:4040", "Local Hub & Security Console address")
	policyPath := flag.String("policy", "", "Optional path to mcp-guard.yaml policy file")
	pinsPath := flag.String("pins", "", "Optional override path to pins.json")
	openOnStart := flag.Bool("open", false, "Open the Security Console immediately on launch")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := tray.Run(ctx, tray.Options{
		ListenAddr:  *listen,
		PolicyPath:  *policyPath,
		PinsPath:    *pinsPath,
		OpenOnStart: *openOnStart,
		Version:     version,
	}); err != nil {
		os.Exit(1)
	}
}

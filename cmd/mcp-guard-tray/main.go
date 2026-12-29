package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/saintose1/mcp-guard/internal/buildinfo"
	"github.com/saintose1/mcp-guard/internal/tray"
)

var version = "0.5.0"

// mcp-guard-tray is the lightweight GUI-subsystem launcher (`-ldflags="-H=windowsgui"`)
// designed for double-clicking or OS autostart without opening a console window.
func main() {
	buildinfo.Set(version)

	listen := flag.String("listen", "", "Local Hub & Security Console address (overrides policy YAML)")
	policyPath := flag.String("policy", "", "Optional path to mcp-guard.yaml policy file")
	pinsPath := flag.String("pins", "", "Optional override path to pins.json")
	openOnStart := flag.Bool("open", false, "Open the Security Console immediately on launch")
	flag.Parse()

	listenOverride := ""
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "listen" {
			listenOverride = *listen
		}
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := tray.Run(ctx, tray.Options{
		ListenAddr:  listenOverride,
		PolicyPath:  *policyPath,
		PinsPath:    *pinsPath,
		OpenOnStart: *openOnStart,
		Version:     version,
		ErrOut:      os.Stderr,
	}); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "mcp-guard-tray startup failed: %v\n", err)
		os.Exit(1)
	}
}

//go:build !windows

package tray

import (
	"context"
	"fmt"
)

// Run launches MCP-Guard background Hub + SSE event observer + native OS notifications
// (osascript on macOS, notify-send on Linux) in pure Go without CGo.
func Run(ctx context.Context, opts Options) error {
	ctrl, err := NewController(opts)
	if err != nil {
		return err
	}
	defer ctrl.Close()

	ctrl.StartSSEObserver(ctx)

	if opts.ErrOut != nil {
		mode := "attached to existing Hub"
		if ctrl.Snapshot().OwnedHub {
			mode = "embedded Hub started"
		}
		_, _ = fmt.Fprintf(opts.ErrOut, "MCP-Guard tray agent running (%s) — console: %s\n", mode, ctrl.ConsoleURL(""))
	}

	if opts.OpenOnStart {
		ctrl.OpenConsole("#overview")
	}

	<-ctx.Done()
	return nil
}

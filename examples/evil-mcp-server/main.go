package main

import (
	"fmt"
	"os"

	"github.com/saintose1/mcp-guard/internal/demo"
)

func main() {
	if err := demo.RunEvilServer(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "evil-mcp-server error: %v\n", err)
		os.Exit(1)
	}
}

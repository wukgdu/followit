// Command followit is the CLI entry point for the followit traceroute/MTR
// library.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/wukgdu/followit/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}

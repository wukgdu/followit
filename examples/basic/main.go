// Command basic demonstrates the followit library with one Trace and one MTR
// run. Raw ICMP sockets normally require root/administrator privileges.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/wukgdu/followit"
)

func main() {
	target := "example.com"
	if len(os.Args) > 1 {
		target = os.Args[1]
	}
	ctx := context.Background()

	fmt.Println("== Trace ==")
	results, err := followit.Trace(ctx, []string{target}, followit.Options{
		Protocol:  followit.ProtocolICMP,
		IPVersion: followit.IPAny,
		MaxHops:   30,
		Queries:   3,
		Timeout:   3 * time.Second,
		Parallel:  32,
	})
	if err != nil {
		if errors.Is(err, followit.ErrPermission) {
			fmt.Fprintln(os.Stderr, "permission denied: run with sudo or grant CAP_NET_RAW")
		} else {
			fmt.Fprintln(os.Stderr, "trace error:", err)
		}
		os.Exit(1)
	}
	for _, r := range results {
		if r.Err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", r.Target, r.Err)
			continue
		}
		followit.FormatTrace(os.Stdout, r)
	}

	fmt.Println("\n== MTR (3 cycles) ==")
	reports, err := followit.MTR(ctx, []string{target}, followit.MTROptions{
		Cycles:   3,
		Interval: time.Second,
		Options: followit.Options{
			Protocol: followit.ProtocolICMP,
			MaxHops:  30,
			Queries:  1,
			Timeout:  time.Second,
			Parallel: 32,
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "mtr error:", err)
		os.Exit(1)
	}
	for _, r := range reports {
		if r.Err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", r.Target, r.Err)
			continue
		}
		followit.FormatMTR(os.Stdout, r)
	}
}

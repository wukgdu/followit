// Command stream demonstrates lossless traceroute events with
// TraceStreamReliable and FormatTraceHop. Raw ICMP sockets normally require
// root/administrator privileges.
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

	fmt.Println("== TraceStreamReliable ==")
	ch, err := followit.TraceStreamReliable(ctx, []string{target}, followit.Options{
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
			fmt.Fprintln(os.Stderr, "trace stream error:", err)
		}
		os.Exit(1)
	}
	failed := false
	for ev := range ch {
		switch ev.Type {
		case followit.EventHop:
			// EventHop carries all probes for one TTL in query order. Hops are
			// delivered in completion order; `followit trace --stream`
			// additionally buffers them to print TTLs in ascending order.
			if ev.Hop != nil {
				followit.FormatTraceHop(os.Stdout, *ev.Hop)
			}
		case followit.EventTargetDone:
			if ev.Err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", target, ev.Err)
				failed = true
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}

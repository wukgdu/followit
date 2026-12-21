// Command ping demonstrates the followit Ping API with four ICMP echo
// requests. Raw ICMP sockets normally require root/administrator privileges.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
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

	fmt.Printf("== Ping %s (4 requests) ==\n", target)
	res, err := followit.Ping(ctx, target, followit.PingOptions{
		Count:    4,
		Interval: time.Second,
		Timeout:  3 * time.Second,
		OnResolved: func(addr net.IP) {
			fmt.Printf("followit ping  %s (%s)  protocol: icmp  payload: 56 bytes\n", target, addr.String())
		},
		OnReply: func(reply followit.PingReply) {
			switch reply.Status {
			case followit.StatusDestination:
				ms := float64(reply.RTT) / float64(time.Millisecond)
				ttl := ""
				if reply.TTL > 0 {
					ttl = fmt.Sprintf(" ttl=%d", reply.TTL)
				}
				fmt.Printf("64 bytes from %s: icmp_seq=%d%s time=%.3f ms\n",
					reply.Addr.String(), reply.Seq, ttl, ms)
			case followit.StatusTimeout:
				fmt.Printf("Request timeout for icmp_seq %d\n", reply.Seq)
			default:
				if reply.Err != nil {
					fmt.Printf("Request error for icmp_seq %d: %v\n", reply.Seq, reply.Err)
				} else {
					fmt.Printf("Request error for icmp_seq %d (%s)\n", reply.Seq, reply.Status)
				}
			}
		},
	})
	if err != nil {
		if errors.Is(err, followit.ErrPermission) {
			fmt.Fprintln(os.Stderr, "permission denied: run with sudo or grant CAP_NET_RAW")
		} else {
			fmt.Fprintln(os.Stderr, "ping error:", err)
		}
		os.Exit(1)
	}
	if res.Err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", target, res.Err)
		os.Exit(1)
	}
	fmt.Printf("\n--- %s ping statistics ---\n", target)
	fmt.Printf("%d packets transmitted, %d received, %.1f%% packet loss\n",
		res.Sent, res.Received, res.LossPct)
	if res.Received > 0 {
		ms := func(d time.Duration) float64 {
			return float64(d) / float64(time.Millisecond)
		}
		fmt.Printf("rtt min/avg/max = %.3f/%.3f/%.3f ms\n",
			ms(res.Min), ms(res.Avg), ms(res.Max))
	}
	if res.Received == 0 {
		os.Exit(1)
	}
}

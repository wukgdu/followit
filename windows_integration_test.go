//go:build integration && windows

package followit_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/wukgdu/followit"
)

// skipWindowsRawUnavailable skips only when the Windows runner cannot open
// raw sockets (for example a non-elevated process). Real probe defects still
// fail the test.
func skipWindowsRawUnavailable(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if errors.Is(err, followit.ErrPermission) || errors.Is(err, followit.ErrUnsupported) {
		t.Skipf("Windows raw sockets unavailable (requires elevated Administrator): %v", err)
	}
}

func windowsLoopbackOptions(proto followit.Protocol, port int) followit.Options {
	return followit.Options{
		Protocol:  proto,
		IPVersion: followit.IPv4,
		MaxHops:   1,
		Queries:   2,
		Timeout:   time.Second,
		Parallel:  4,
		Port:      port,
	}
}

func windowsCheckTrace(t *testing.T, target string, opt followit.Options) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	results, err := followit.Trace(ctx, []string{target}, opt)
	if err != nil {
		skipWindowsRawUnavailable(t, err)
		t.Fatalf("Trace error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	r := results[0]
	if r.Err != nil {
		skipWindowsRawUnavailable(t, r.Err)
		t.Fatalf("Trace target error: %v", r.Err)
	}
	if len(r.Hops) != 1 || r.Hops[0].TTL != 1 {
		t.Fatalf("hops = %+v, want exactly TTL 1", r.Hops)
	}
	destinations := 0
	for _, p := range r.Hops[0].Probes {
		if p.Status == followit.StatusError {
			t.Fatalf("probe became StatusError: %v", p.Err)
		}
		if p.Status == followit.StatusDestination && p.Addr != nil && p.Addr.Equal(net.ParseIP(target)) {
			destinations++
		}
	}
	if destinations == 0 {
		t.Fatalf("no StatusDestination probe for %s: %+v", target, r.Hops[0].Probes)
	}
	t.Logf("Trace %s %s target=%s ok (destinations=%d)", opt.Protocol, target, r.Addr, destinations)
}

// TestWindowsIntegrationLoopback exercises real raw-socket ICMP/UDP/TCP
// probing against IPv4 loopback on a Windows GitHub Actions runner.
func TestWindowsIntegrationLoopback(t *testing.T) {
	t.Logf("platform=%s/%s", runtime.GOOS, runtime.GOARCH)
	port := closedTCPPort(t, "tcp4", "127.0.0.1:0")
	for _, proto := range []followit.Protocol{followit.ProtocolICMP, followit.ProtocolUDP, followit.ProtocolTCP} {
		proto := proto
		t.Run(proto.String(), func(t *testing.T) {
			opt := windowsLoopbackOptions(proto, port)
			t.Run("trace-concurrent", func(t *testing.T) {
				windowsCheckTrace(t, "127.0.0.1", opt)
			})
			t.Run("trace-sequential", func(t *testing.T) {
				seq := opt
				seq.Sequential = true
				windowsCheckTrace(t, "127.0.0.1", seq)
			})
			t.Run("mtr", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				reports, err := followit.MTR(ctx, []string{"127.0.0.1"}, followit.MTROptions{
					Options:  opt,
					Cycles:   2,
					Interval: 10 * time.Millisecond,
				})
				if err != nil {
					skipWindowsRawUnavailable(t, err)
					t.Fatalf("MTR error: %v", err)
				}
				r := reports[0]
				if r.Err != nil {
					skipWindowsRawUnavailable(t, r.Err)
					t.Fatalf("MTR target error: %v", r.Err)
				}
				if r.Cycles != 2 || len(r.Hops) != 1 {
					t.Fatalf("MTR report = %+v, want 2 cycles and 1 hop", r)
				}
				h := r.Hops[0]
				if h.Sent != 2 || h.Recv != 2 || len(h.Hosts) != 1 || h.Hosts[0] != "127.0.0.1" {
					t.Fatalf("MTR hop stats = %+v, want Sent/Recv=2 host 127.0.0.1", h)
				}
				t.Logf("MTR %s 127.0.0.1 ok: %+v", proto, h)
			})
		})
	}
}

// TestWindowsIntegrationIPv6Loopback covers IPv6 loopback when the runner has
// IPv6 enabled; raw-socket limitations are skipped with an explicit reason.
func TestWindowsIntegrationIPv6Loopback(t *testing.T) {
	if !ipv6Loopback() {
		t.Skip("IPv6 loopback is not available on this runner")
	}
	port := closedTCPPort(t, "tcp6", "[::1]:0")
	for _, proto := range []followit.Protocol{followit.ProtocolICMP, followit.ProtocolUDP, followit.ProtocolTCP} {
		proto := proto
		t.Run(proto.String(), func(t *testing.T) {
			opt := windowsLoopbackOptions(proto, port)
			opt.IPVersion = followit.IPv6
			windowsCheckTrace(t, "::1", opt)
		})
	}
}

// TestWindowsIntegrationConcurrentSameTarget runs two engines at once on
// Windows loopback to verify source-port/tuple isolation in this environment.
func TestWindowsIntegrationConcurrentSameTarget(t *testing.T) {
	port := closedTCPPort(t, "tcp4", "127.0.0.1:0")
	for _, proto := range []followit.Protocol{followit.ProtocolUDP, followit.ProtocolTCP} {
		proto := proto
		t.Run(proto.String(), func(t *testing.T) {
			opt := windowsLoopbackOptions(proto, port)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			type outcome struct {
				results []*followit.TraceResult
				err     error
			}
			ch := make(chan outcome, 2)
			for i := 0; i < 2; i++ {
				go func() {
					results, err := followit.Trace(ctx, []string{"127.0.0.1"}, opt)
					ch <- outcome{results: results, err: err}
				}()
			}
			for i := 0; i < 2; i++ {
				out := <-ch
				if out.err != nil {
					skipWindowsRawUnavailable(t, out.err)
					t.Fatalf("concurrent Trace error: %v", out.err)
				}
				r := out.results[0]
				if r.Err != nil {
					skipWindowsRawUnavailable(t, r.Err)
					t.Fatalf("target error: %v", r.Err)
				}
				ok := false
				for _, p := range r.Hops[0].Probes {
					if p.Status == followit.StatusError {
						t.Fatalf("concurrent %s probe StatusError: %v", proto, p.Err)
					}
					if p.Status == followit.StatusDestination && p.Addr != nil && p.Addr.Equal(net.ParseIP("127.0.0.1")) {
						ok = true
					}
				}
				if !ok {
					t.Fatalf("concurrent %s trace did not reach loopback: %s", proto, fmt.Sprintf("%+v", r.Hops))
				}
			}
		})
	}
}

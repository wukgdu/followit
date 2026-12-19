//go:build integration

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

func integrationOptions(proto followit.Protocol, port int) followit.Options {
	return followit.Options{
		Protocol: proto,
		MaxHops:  4,
		Queries:  2,
		Timeout:  500 * time.Millisecond,
		Parallel: 8,
		Port:     port,
	}
}

func closedTCPPort(t *testing.T, network, addr string) int {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("cannot allocate local %s port: %v", network, err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func ipv6Loopback() bool {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

func TestIntegrationLoopbackAllProtocols(t *testing.T) {
	families := []struct {
		name string
		ip   string
		net  string
		addr string
	}{
		{"ipv4", "127.0.0.1", "tcp4", "127.0.0.1:0"},
	}
	if ipv6Loopback() {
		families = append(families, struct {
			name string
			ip   string
			net  string
			addr string
		}{"ipv6", "::1", "tcp6", "[::1]:0"})
	}
	protos := []followit.Protocol{followit.ProtocolICMP, followit.ProtocolUDP, followit.ProtocolTCP}
	for _, fam := range families {
		for _, proto := range protos {
			for _, sequential := range []bool{false, true} {
				name := fmt.Sprintf("%s/%s/sequential=%v", fam.name, proto, sequential)
				t.Run(name, func(t *testing.T) {
					port := closedTCPPort(t, fam.net, fam.addr)
					opt := integrationOptions(proto, port)
					opt.Sequential = sequential
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					results, err := followit.Trace(ctx, []string{fam.ip}, opt)
					if err != nil {
						if errors.Is(err, followit.ErrPermission) || errors.Is(err, followit.ErrUnsupported) {
							t.Skipf("raw sockets unavailable: %v", err)
						}
						t.Fatalf("Trace error: %v", err)
					}
					r := results[0]
					if r.Err != nil {
						if errors.Is(r.Err, followit.ErrPermission) {
							t.Skipf("raw sockets unavailable: %v", r.Err)
						}
						t.Fatalf("target error: %v", r.Err)
					}
					if r.Addr == nil || r.Addr.String() != fam.ip {
						t.Fatalf("resolved addr = %v, want %s", r.Addr, fam.ip)
					}
					if len(r.Hops) != 1 || r.Hops[0].TTL != 1 {
						t.Fatalf("hops = %+v, want single TTL 1", r.Hops)
					}
					destinations := 0
					for _, p := range r.Hops[0].Probes {
						if p.Status == followit.StatusDestination && p.Addr != nil && p.Addr.String() == fam.ip {
							destinations++
						}
						if p.Status == followit.StatusError {
							t.Fatalf("probe error: %v", p.Err)
						}
					}
					if destinations == 0 {
						t.Fatalf("no destination probe: %+v", r.Hops[0].Probes)
					}
				})
			}
		}
	}
}

func TestIntegrationLoopbackPing(t *testing.T) {
	families := []string{"127.0.0.1"}
	if ipv6Loopback() {
		families = append(families, "::1")
	}
	for _, target := range families {
		t.Run(target, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			replies := 0
			res, err := followit.Ping(ctx, target, followit.PingOptions{
				Count:    2,
				Interval: 10 * time.Millisecond,
				Timeout:  500 * time.Millisecond,
				OnReply: func(reply followit.PingReply) {
					replies++
					if reply.Status != followit.StatusDestination || reply.Addr == nil || reply.Addr.String() != target {
						t.Errorf("unexpected ping reply: %+v", reply)
					}
					if (runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "windows") && reply.TTL <= 0 {
						t.Errorf("missing reply TTL on %s: %+v", runtime.GOOS, reply)
					}
				},
			})
			if err != nil {
				if errors.Is(err, followit.ErrPermission) || errors.Is(err, followit.ErrUnsupported) {
					t.Skipf("raw sockets unavailable: %v", err)
				}
				t.Fatalf("Ping error: %v", err)
			}
			if res.Err != nil {
				if errors.Is(res.Err, followit.ErrPermission) || errors.Is(res.Err, followit.ErrUnsupported) {
					t.Skipf("raw sockets unavailable: %v", res.Err)
				}
				t.Fatalf("Ping target error: %v", res.Err)
			}
			if res.Sent != 2 || res.Received != 2 || replies != 2 || res.LossPct != 0 {
				t.Fatalf("Ping result = %+v, replies=%d", res, replies)
			}
			if res.Addr == nil || res.Addr.String() != target || res.Min <= 0 ||
				res.Min > res.Avg || res.Avg > res.Max {
				t.Fatalf("Ping address/RTT = %+v", res)
			}
		})
	}
}

func TestIntegrationLoopbackMTR(t *testing.T) {
	families := []struct {
		ip   string
		net  string
		addr string
	}{
		{"127.0.0.1", "tcp4", "127.0.0.1:0"},
	}
	if ipv6Loopback() {
		families = append(families, struct {
			ip   string
			net  string
			addr string
		}{"::1", "tcp6", "[::1]:0"})
	}
	for _, fam := range families {
		for _, proto := range []followit.Protocol{followit.ProtocolICMP, followit.ProtocolUDP, followit.ProtocolTCP} {
			t.Run(fmt.Sprintf("%s/%s", fam.ip, proto), func(t *testing.T) {
				port := closedTCPPort(t, fam.net, fam.addr)
				base := integrationOptions(proto, port)
				base.MaxHops = 2
				base.Queries = 1
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				reports, err := followit.MTR(ctx, []string{fam.ip}, followit.MTROptions{
					Options:  base,
					Cycles:   2,
					Interval: 10 * time.Millisecond,
				})
				if err != nil {
					if errors.Is(err, followit.ErrPermission) || errors.Is(err, followit.ErrUnsupported) {
						t.Skipf("raw sockets unavailable: %v", err)
					}
					t.Fatalf("MTR error: %v", err)
				}
				r := reports[0]
				if r.Err != nil {
					t.Fatalf("MTR target error: %v", r.Err)
				}
				if r.Cycles != 2 || len(r.Hops) != 1 || r.Hops[0].TTL != 1 {
					t.Fatalf("MTR report = %+v", r)
				}
				h := r.Hops[0]
				if h.Sent != 2 || h.Recv != 2 || len(h.Hosts) != 1 || h.Hosts[0] != fam.ip {
					t.Fatalf("MTR hop stats = %+v", h)
				}
			})
		}
	}
}

func TestIntegrationLoopbackMTRStream(t *testing.T) {
	port := closedTCPPort(t, "tcp4", "127.0.0.1:0")
	base := integrationOptions(followit.ProtocolICMP, port)
	base.MaxHops = 1
	base.Queries = 1
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ch, err := followit.MTRStream(ctx, "127.0.0.1", followit.MTROptions{
		Options:  base,
		Cycles:   2,
		Interval: 10 * time.Millisecond,
	})
	if err != nil {
		if errors.Is(err, followit.ErrPermission) || errors.Is(err, followit.ErrUnsupported) {
			t.Skipf("raw sockets unavailable: %v", err)
		}
		t.Fatalf("MTRStream error: %v", err)
	}
	var snaps []*followit.MTRSnapshot
	for snap := range ch {
		snaps = append(snaps, snap)
	}
	if len(snaps) < 2 {
		t.Fatalf("snapshots = %d", len(snaps))
	}
	last := snaps[len(snaps)-1]
	if !last.Done || last.Err != nil || last.Report == nil || last.Report.Cycles != 2 || len(last.Report.Hops) != 1 {
		t.Fatalf("final snapshot = %+v", last)
	}
}

func TestIntegrationConcurrentTracesSameTarget(t *testing.T) {
	port := closedTCPPort(t, "tcp4", "127.0.0.1:0")
	for _, proto := range []followit.Protocol{followit.ProtocolICMP, followit.ProtocolUDP, followit.ProtocolTCP} {
		for round := 0; round < 5; round++ {
			t.Run(fmt.Sprintf("%s/round-%d", proto, round+1), func(t *testing.T) {
				opt := integrationOptions(proto, port)
				opt.MaxHops = 1
				opt.Queries = 2
				opt.Parallel = 4
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
						if errors.Is(out.err, followit.ErrPermission) || errors.Is(out.err, followit.ErrUnsupported) {
							t.Skipf("raw sockets unavailable: %v", out.err)
						}
						t.Fatalf("concurrent Trace error: %v", out.err)
					}
					if len(out.results) != 1 {
						t.Fatalf("results = %d", len(out.results))
					}
					r := out.results[0]
					if r.Err != nil {
						t.Fatalf("target error: %v", r.Err)
					}
					if len(r.Hops) != 1 || r.Hops[0].TTL != 1 {
						t.Fatalf("hops = %+v", r.Hops)
					}
					destinations := 0
					for _, p := range r.Hops[0].Probes {
						if p.Status == followit.StatusError {
							t.Fatalf("concurrent %s probe became StatusError: %v", proto, p.Err)
						}
						if p.Status == followit.StatusDestination && p.Addr != nil && p.Addr.String() == "127.0.0.1" {
							destinations++
						}
					}
					if destinations == 0 {
						t.Fatalf("no destination probe in concurrent %s trace: %+v", proto, r.Hops[0].Probes)
					}
				}
			})
		}
	}
}

func TestIntegrationEngineLifecycleNoGoroutineLeak(t *testing.T) {
	port := closedTCPPort(t, "tcp4", "127.0.0.1:0")
	// Establish that raw sockets work; otherwise skip.
	opt := integrationOptions(followit.ProtocolICMP, port)
	opt.MaxHops = 1
	opt.Queries = 1
	results, err := followit.Trace(context.Background(), []string{"127.0.0.1"}, opt)
	if err != nil {
		if errors.Is(err, followit.ErrPermission) || errors.Is(err, followit.ErrUnsupported) {
			t.Skipf("raw sockets unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if results[0].Err != nil {
		t.Skipf("raw sockets unavailable: %v", results[0].Err)
	}
	// Allow one-time runtime/test goroutines to settle, then run several
	// Trace and MTR sessions and verify workers are cleaned up.
	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()
	for i := 0; i < 5; i++ {
		if _, err := followit.Trace(context.Background(), []string{"127.0.0.1"}, opt); err != nil {
			t.Fatal(err)
		}
	}
	base := opt
	base.Protocol = followit.ProtocolUDP
	base.MaxHops = 1
	reports, err := followit.MTR(context.Background(), []string{"127.0.0.1", "127.0.0.1"}, followit.MTROptions{
		Options: base, Cycles: 1, Interval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reports {
		if r.Err != nil {
			t.Fatalf("MTR error: %v", r.Err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		after := runtime.NumGoroutine()
		if after <= before+4 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("possible goroutine leak: before=%d after=%d", before, after)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

//go:build integration && linux

package followit_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/wukgdu/followit"
)

func envOrSkip(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Skipf("%s not set; run scripts/integration.sh or make test-integration to set up the Linux 2-hop netns topology", key)
	}
	return v
}

func checkTwoHop(t *testing.T, router, target string, opt followit.Options, sequential bool) followit.TraceResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	results, err := followit.Trace(ctx, []string{target}, opt)
	if err != nil {
		if errors.Is(err, followit.ErrPermission) || errors.Is(err, followit.ErrUnsupported) {
			t.Skipf("raw sockets unavailable: %v", err)
		}
		t.Fatalf("Trace error: %v", err)
	}
	r := results[0]
	if r.Err != nil {
		t.Fatalf("Trace target error: %v", r.Err)
	}
	if len(r.Hops) != 2 {
		t.Fatalf("expected 2 hops, got %d: %+v", len(r.Hops), r.Hops)
	}
	hop1, hop2 := r.Hops[0], r.Hops[1]
	if hop1.TTL != 1 || hop2.TTL != 2 {
		t.Fatalf("unexpected TTLs: %d, %d", hop1.TTL, hop2.TTL)
	}
	hop1OK := false
	for _, p := range hop1.Probes {
		if p.Status == followit.StatusHop && p.Addr != nil && p.Addr.Equal(net.ParseIP(router)) {
			hop1OK = true
		}
		if p.Status == followit.StatusTimeout && sequential {
			t.Fatalf("sequential hop1 timed out: %+v", hop1.Probes)
		}
	}
	if !hop1OK {
		t.Fatalf("hop1 did not report router %s: %+v", router, hop1.Probes)
	}
	hop2OK := false
	for _, p := range hop2.Probes {
		if p.Status == followit.StatusDestination && p.Addr != nil && p.Addr.Equal(net.ParseIP(target)) {
			hop2OK = true
		}
	}
	if !hop2OK {
		t.Fatalf("hop2 did not reach target %s: %+v", target, hop2.Probes)
	}
	if sequential {
		for _, p := range hop2.Probes {
			if p.Status != followit.StatusDestination {
				t.Fatalf("sequential hop2 probe not destination: %+v", hop2.Probes)
			}
		}
	}
	return *r
}

func TestIntegrationNetnsTwoHop(t *testing.T) {
	router4 := envOrSkip(t, "FOLLOWIT_INTEGRATION_ROUTER_V4")
	target4 := envOrSkip(t, "FOLLOWIT_INTEGRATION_TARGET_V4")

	type family struct {
		name   string
		router string
		target string
	}
	families := []family{{"ipv4", router4, target4}}
	if r6, t6 := os.Getenv("FOLLOWIT_INTEGRATION_ROUTER_V6"), os.Getenv("FOLLOWIT_INTEGRATION_TARGET_V6"); r6 != "" && t6 != "" {
		families = append(families, family{"ipv6", r6, t6})
	}

	for _, fam := range families {
		for _, proto := range []followit.Protocol{followit.ProtocolICMP, followit.ProtocolUDP, followit.ProtocolTCP} {
			proto := proto
			t.Run(fam.name+"/"+proto.String()+"/concurrent", func(t *testing.T) {
				opt := followit.Options{
					Protocol: proto, MaxHops: 5, Queries: 2, Timeout: 700 * time.Millisecond,
					Parallel: 8, Port: 33434,
				}
				checkTwoHop(t, fam.router, fam.target, opt, false)
			})
			t.Run(fam.name+"/"+proto.String()+"/sequential", func(t *testing.T) {
				opt := followit.Options{
					Protocol: proto, MaxHops: 5, Queries: 2, Timeout: 700 * time.Millisecond,
					Parallel: 8, Port: 33434, Sequential: true,
				}
				checkTwoHop(t, fam.router, fam.target, opt, true)
			})
			t.Run(fam.name+"/"+proto.String()+"/mtr", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				const cycles, queries = 4, 2
				reports, err := followit.MTR(ctx, []string{fam.target}, followit.MTROptions{
					Options: followit.Options{
						Protocol: proto, MaxHops: 5, Queries: queries, Timeout: 700 * time.Millisecond,
						Parallel: 8, Port: 33434,
					},
					Cycles:   cycles,
					Interval: 5 * time.Millisecond,
				})
				if err != nil {
					t.Fatalf("MTR error: %v", err)
				}
				r := reports[0]
				if r.Err != nil {
					t.Fatalf("MTR target error: %v", r.Err)
				}
				if r.Cycles != cycles {
					t.Fatalf("cycles = %d, want %d", r.Cycles, cycles)
				}
				if len(r.Hops) != 2 {
					t.Fatalf("expected 2 hops (cycle 1 should discover full path), got %d: %+v", len(r.Hops), r.Hops)
				}
				for i, h := range r.Hops {
					if h.Sent != cycles*queries {
						t.Fatalf("hop %d Sent = %d, want %d (all hops must have equal Sent)", i+1, h.Sent, cycles*queries)
					}
					if len(h.Hosts) == 0 {
						t.Fatalf("hop %d has no responding host: %+v", i+1, h)
					}
				}
				if !containsHost(r.Hops[0].Hosts, fam.router) {
					t.Fatalf("hop1 hosts = %v, want router %s", r.Hops[0].Hosts, fam.router)
				}
				if !containsHost(r.Hops[1].Hosts, fam.target) {
					t.Fatalf("hop2 hosts = %v, want target %s", r.Hops[1].Hosts, fam.target)
				}
			})
		}
		// TCP concurrent regression (ttlbb bug): repeat many times and ensure
		// hop1 is never missing.
		t.Run(fam.name+"/tcp-concurrent-repeat-20", func(t *testing.T) {
			opt := followit.Options{
				Protocol: followit.ProtocolTCP, MaxHops: 4, Queries: 1, Timeout: 700 * time.Millisecond,
				Parallel: 8, Port: 33434,
			}
			for i := 0; i < 20; i++ {
				t.Run(fmt.Sprintf("run-%02d", i+1), func(t *testing.T) {
					r := checkTwoHop(t, fam.router, fam.target, opt, false)
					p := r.Hops[0].Probes[0]
					if p.Status != followit.StatusHop || p.Addr == nil || !p.Addr.Equal(net.ParseIP(fam.router)) {
						t.Fatalf("lost hop1 in run %d: %+v (all hops=%+v)", i+1, p, r.Hops)
					}
				})
			}
		})
	}
}

func containsHost(hosts []string, want string) bool {
	wantIP := net.ParseIP(want)
	for _, h := range hosts {
		if h == want || (wantIP != nil && net.ParseIP(h).Equal(wantIP)) {
			return true
		}
	}
	return false
}

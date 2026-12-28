package pmtu

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

func baseConfig(t *testing.T, fn func(context.Context, int, int) probe.Result) Config {
	t.Helper()
	return Config{
		Target: "example.com", Addr: net.ParseIP("203.0.113.9").To4(),
		Protocol: probe.KindUDP, Family: engine.FamilyV4,
		Port: 33434, Timeout: time.Millisecond, Retries: 0,
		MinSize: 8, MaxSize: 2000, FirstHop: 1, MaxHops: 5,
		Probe: fn,
	}
}

func TestBinarySearchReachedAndFragNeeded(t *testing.T) {
	const pathPayload = 1000
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl != 64 {
			t.Fatalf("stage A/B TTL = %d, want 64", ttl)
		}
		if payload <= pathPayload {
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: net.ParseIP("203.0.113.9").To4(), Sent: true}
		}
		return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: net.ParseIP("10.0.0.1").To4(), NextHopMTU: pathPayload + 28, Sent: true}
	})
	var events []Event
	cfg.OnEvent = func(ev Event) { events = append(events, ev) }
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.PayloadMTU != pathPayload || res.MTU != pathPayload+28 || res.ReportedMTU != pathPayload+28 {
		t.Fatalf("result = %+v", res)
	}
	if res.BlackholeSuspected || res.BottleneckTTL != 0 || len(res.Hops) != 0 {
		t.Fatalf("unexpected metadata: %+v", res)
	}
	if len(events) < 4 || events[0].Type != EventPhase || events[0].Phase != "reachability" ||
		events[1].Type != EventProbe || events[1].Size != 8 {
		t.Fatalf("events = %+v", events)
	}
	if last := events[len(events)-1]; last.Type != EventDone || last.Result == nil || last.Result.MTU != pathPayload+28 {
		t.Fatalf("final event = %+v", last)
	}
}

func TestBinarySearchPlateauLocalEMSGSIZEAndBlackhole(t *testing.T) {
	t.Run("plateau", func(t *testing.T) {
		cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
			if payload <= 1000 {
				return probe.Result{Outcome: probe.OutcomeDestination, Sent: true}
			}
			// Report a plateau value larger than the probe that failed.
			return probe.Result{Outcome: probe.OutcomeUnreachable, NextHopMTU: 1472, Sent: true}
		})
		res := Run(context.Background(), cfg)
		if res.Err != nil || res.PayloadMTU != 1000 || res.MTU != 1028 || res.ReportedMTU != 1472 {
			t.Fatalf("plateau result = %+v", res)
		}
	})
	t.Run("local EMSGSIZE", func(t *testing.T) {
		cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
			if payload <= 600 {
				return probe.Result{Outcome: probe.OutcomeDestination, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeError, LocalEMSGSIZE: true}
		})
		res := Run(context.Background(), cfg)
		if res.Err != nil || res.PayloadMTU != 600 || res.MTU != 628 || res.BlackholeSuspected {
			t.Fatalf("EMSGSIZE result = %+v", res)
		}
	})
	t.Run("timeout blackhole", func(t *testing.T) {
		cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
			if payload <= 500 {
				return probe.Result{Outcome: probe.OutcomeDestination, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		})
		res := Run(context.Background(), cfg)
		if res.Err != nil || res.PayloadMTU != 500 || res.MTU != 528 || !res.BlackholeSuspected {
			t.Fatalf("blackhole result = %+v", res)
		}
	})
}

func TestIPv6MinimumMTUClamp(t *testing.T) {
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if payload <= 1232 { // 1280 - 48
			return probe.Result{Outcome: probe.OutcomeDestination, Sent: true}
		}
		return probe.Result{Outcome: probe.OutcomeUnreachable, NextHopMTU: 1000, Sent: true}
	})
	cfg.Family = engine.FamilyV6
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.PayloadMTU != 1232 || res.MTU != 1280 || res.ReportedMTU != 1280 {
		t.Fatalf("IPv6 clamp result = %+v", res)
	}
}

func TestBinarySearchConfirmsFinalPayload(t *testing.T) {
	target := net.ParseIP("203.0.113.9").To4()
	calls := 0
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl != 64 || payload != 100 {
			t.Fatalf("probe TTL=%d payload=%d, want TTL 64 payload 100", ttl, payload)
		}
		calls++
		if calls == 1 {
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
		}
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	})
	cfg.MinSize = 100
	cfg.MaxSize = 100
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.PayloadMTU != 100 || res.MTU != 128 || !res.BlackholeSuspected {
		t.Fatalf("result = %+v", res)
	}
	if calls != 2 {
		t.Fatalf("probe calls = %d, want reachability + confirmation", calls)
	}
}

func TestBinarySearchUsesLocalMTUUpperBound(t *testing.T) {
	target := net.ParseIP("203.0.113.9").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl != 64 {
			t.Fatalf("unexpected stage C TTL %d", ttl)
		}
		if payload > 1472 {
			t.Fatalf("binary search payload = %d exceeds local MTU payload 1472", payload)
		}
		return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
	})
	cfg.LocalMTU = 1500
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.MTU != 1500 || res.PayloadMTU != 1472 || len(res.Hops) != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestPerHopBottleneckAndBlackholeTTL(t *testing.T) {
	router1 := net.ParseIP("10.0.0.1").To4()
	router2 := net.ParseIP("10.0.0.2").To4()
	target := net.ParseIP("203.0.113.9").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl == 64 {
			if payload <= 1000 {
				return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeUnreachable, NextHopMTU: 1028, Sent: true}
		}
		switch ttl {
		case 1:
			if payload != 1001 {
				t.Fatalf("TTL 1 payload = %d, want 1001", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router1, Sent: true}
		case 2:
			if payload == 1001 {
				return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router2, NextHopMTU: 1028, Sent: true}
			}
			if payload != 1000 {
				t.Fatalf("TTL 2 retry payload = %d, want 1000", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router2, Sent: true}
		case 3:
			if payload != 1000 {
				t.Fatalf("TTL 3 payload = %d, want 1000", payload)
			}
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		default:
			if payload != 1000 {
				t.Fatalf("TTL %d payload = %d, want 1000", ttl, payload)
			}
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
		}
	})
	cfg.PerHop = true
	res := Run(context.Background(), cfg)
	if res.Err != nil || len(res.Hops) != 4 {
		t.Fatalf("per-hop result = %+v", res)
	}
	if res.BottleneckTTL != 2 || !res.BottleneckAddr.Equal(router2) || res.Hops[1].MTU != 1028 {
		t.Fatalf("bottleneck = %+v hops=%+v", res, res.Hops)
	}
	if res.ReportedMTU != 1028 || res.Hops[0].MTU != 1028 || res.Hops[2].Addr != nil || res.BlackholeTTL != 3 {
		t.Fatalf("hop details/blackhole = %+v reported=%d", res.Hops, res.ReportedMTU)
	}
}

func TestPerHopAdjustsProbeWhenMTUDecreases(t *testing.T) {
	router := net.ParseIP("192.0.2.1").To4()
	target := net.ParseIP("203.0.113.9").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl == 64 {
			if payload <= 1472 {
				return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeError, LocalEMSGSIZE: true}
		}
		switch ttl {
		case 1:
			if payload != 1473 {
				t.Fatalf("TTL 1 payload = %d, want 1473", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, Sent: true}
		case 2:
			if payload == 1473 {
				return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router, NextHopMTU: 1492, Sent: true}
			}
			if payload != 1464 {
				t.Fatalf("TTL 2 retry payload = %d, want 1464", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, Sent: true}
		default:
			if payload != 1464 {
				t.Fatalf("TTL %d payload = %d, want 1464", ttl, payload)
			}
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
		}
	})
	cfg.MaxSize = 2000
	cfg.PerHop = true
	cfg.MaxHops = 5
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.MTU != 1492 || res.PayloadMTU != 1464 {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Hops) != 3 {
		t.Fatalf("hops = %d, want 3: %+v", len(res.Hops), res.Hops)
	}
	if res.Hops[0].MTU != 1500 || res.Hops[1].MTU != 1492 || res.Hops[2].MTU != 1492 {
		t.Fatalf("per-hop PMTU values = %+v", res.Hops)
	}
	if res.BottleneckTTL != 2 || !res.BottleneckAddr.Equal(router) || res.ReportedMTU != 1492 {
		t.Fatalf("bottleneck = %+v", res)
	}
}

func TestPerHopStartsFromLocalMTUAndUpdatesSummary(t *testing.T) {
	router1 := net.ParseIP("10.0.0.1").To4()
	router2 := net.ParseIP("10.0.0.2").To4()
	target := net.ParseIP("203.0.113.9").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl == 64 {
			if payload > 1472 {
				t.Fatalf("binary search payload = %d exceeds local MTU payload 1472", payload)
			}
			if payload <= 1464 {
				return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router2, NextHopMTU: 1492, Sent: true}
		}
		switch ttl {
		case 1:
			if payload != 1472 {
				t.Fatalf("TTL 1 payload = %d, want local MTU payload 1472", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router1, Sent: true}
		case 2:
			if payload == 1472 {
				return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router2, NextHopMTU: 1492, Sent: true}
			}
			if payload != 1464 {
				t.Fatalf("TTL 2 retry payload = %d, want 1464", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router2, Sent: true}
		default:
			if payload != 1464 {
				t.Fatalf("TTL %d payload = %d, want 1464", ttl, payload)
			}
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
		}
	})
	cfg.LocalMTU = 1500
	cfg.PerHop = true
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.MTU != 1492 || res.PayloadMTU != 1464 {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Hops) != 3 {
		t.Fatalf("hops = %d, want 3: %+v", len(res.Hops), res.Hops)
	}
	if res.Hops[0].MTU != 1500 || res.Hops[1].MTU != 1492 || res.Hops[2].MTU != 1492 {
		t.Fatalf("per-hop PMTU values = %+v", res.Hops)
	}
	if res.BottleneckTTL != 2 || !res.BottleneckAddr.Equal(router2) || res.ReportedMTU != 1492 {
		t.Fatalf("bottleneck = %+v", res)
	}
}

func TestPerHopMultipleMTUDrops(t *testing.T) {
	router1 := net.ParseIP("10.0.0.1").To4()
	router2 := net.ParseIP("10.0.0.2").To4()
	router3 := net.ParseIP("10.0.0.3").To4()
	target := net.ParseIP("203.0.113.9").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl == 64 {
			if payload <= 1372 {
				return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router3, NextHopMTU: 1400, Sent: true}
		}
		switch ttl {
		case 1:
			if payload != 1472 {
				t.Fatalf("TTL 1 payload = %d, want 1472", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router1, Sent: true}
		case 2:
			if payload == 1472 {
				return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router2, NextHopMTU: 1492, Sent: true}
			}
			if payload != 1464 {
				t.Fatalf("TTL 2 retry payload = %d, want 1464", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router2, Sent: true}
		case 3:
			if payload == 1464 {
				return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router3, NextHopMTU: 1400, Sent: true}
			}
			if payload != 1372 {
				t.Fatalf("TTL 3 retry payload = %d, want 1372", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router3, Sent: true}
		default:
			if payload != 1372 {
				t.Fatalf("TTL %d payload = %d, want 1372", ttl, payload)
			}
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
		}
	})
	cfg.LocalMTU = 1500
	cfg.PerHop = true
	cfg.MaxHops = 6
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.MTU != 1400 || res.PayloadMTU != 1372 {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Hops) != 4 {
		t.Fatalf("hops = %d, want 4: %+v", len(res.Hops), res.Hops)
	}
	wantMTUs := []int{1500, 1492, 1400, 1400}
	for i, want := range wantMTUs {
		if res.Hops[i].MTU != want {
			t.Fatalf("hop %d MTU = %d, want %d: %+v", i+1, res.Hops[i].MTU, want, res.Hops)
		}
	}
	if res.BottleneckTTL != 3 || !res.BottleneckAddr.Equal(router3) || res.ReportedMTU != 1492 {
		t.Fatalf("bottleneck = %+v", res)
	}
}

func TestPerHopLocalEqualsPathMTUHasNoBottleneck(t *testing.T) {
	router := net.ParseIP("192.0.2.1").To4()
	target := net.ParseIP("203.0.113.9").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl == 64 {
			if payload > 1472 {
				t.Fatalf("binary search payload = %d exceeds local MTU payload 1472", payload)
			}
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
		}
		if payload != 1472 {
			t.Fatalf("TTL %d payload = %d, want 1472", ttl, payload)
		}
		if ttl == 1 {
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, Sent: true}
		}
		return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
	})
	cfg.LocalMTU = 1500
	cfg.PerHop = true
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.MTU != 1500 || res.PayloadMTU != 1472 {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Hops) != 2 || res.Hops[0].MTU != 1500 || res.Hops[1].MTU != 1500 {
		t.Fatalf("hops = %+v", res.Hops)
	}
	if res.BottleneckTTL != 0 || res.BottleneckAddr != nil || res.ReportedMTU != 0 {
		t.Fatalf("bottleneck = %+v", res)
	}
}

func TestPerHopDoesNotRaiseVerifiedMTU(t *testing.T) {
	router := net.ParseIP("192.0.2.1").To4()
	target := net.ParseIP("203.0.113.9").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl == 64 {
			if payload <= 1464 {
				return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router, NextHopMTU: 1492, Sent: true}
		}
		switch ttl {
		case 1:
			if payload != 1472 {
				t.Fatalf("TTL 1 payload = %d, want 1472", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, Sent: true}
		case 2:
			if payload == 1472 {
				return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router, NextHopMTU: 1496, Sent: true}
			}
			if payload != 1468 {
				t.Fatalf("TTL 2 retry payload = %d, want 1468", payload)
			}
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, Sent: true}
		default:
			t.Fatalf("unexpected TTL %d after max hops", ttl)
		}
		return probe.Result{}
	})
	cfg.LocalMTU = 1500
	cfg.PerHop = true
	cfg.MaxHops = 2
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.MTU != 1492 || res.PayloadMTU != 1464 {
		t.Fatalf("result = %+v, want verified MTU 1492", res)
	}
	if len(res.Hops) != 2 || res.Hops[0].MTU != 1500 || res.Hops[1].MTU != 1496 {
		t.Fatalf("hops = %+v", res.Hops)
	}
}

func TestBottleneckUsesFixedOversizedProbe(t *testing.T) {
	router1 := net.ParseIP("10.0.0.1").To4()
	router2 := net.ParseIP("10.0.0.2").To4()
	target := net.ParseIP("203.0.113.9").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl == 64 {
			if payload <= 1000 {
				return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeUnreachable, NextHopMTU: 1028, Sent: true}
		}
		if payload != 1001 {
			t.Fatalf("bottleneck TTL %d payload = %d, want fixed 1001", ttl, payload)
		}
		switch ttl {
		case 1:
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router1, Sent: true}
		case 2:
			return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: router2, NextHopMTU: 1028, Sent: true}
		case 3:
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		default:
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
		}
	})
	cfg.Bottleneck = true
	res := Run(context.Background(), cfg)
	if res.Err != nil || len(res.Hops) != 4 {
		t.Fatalf("bottleneck result = %+v", res)
	}
	if res.Hops[0].MTU != 0 || res.Hops[1].MTU != 1028 || res.Hops[2].MTU != 0 || res.Hops[3].MTU != 0 {
		t.Fatalf("bottleneck hop MTUs = %+v", res.Hops)
	}
	if res.BottleneckTTL != 2 || !res.BottleneckAddr.Equal(router2) || res.BlackholeTTL != 3 {
		t.Fatalf("bottleneck metadata = %+v", res)
	}
}

func TestReachabilityFailureAndContextCancel(t *testing.T) {
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	})
	res := Run(context.Background(), cfg)
	if res.Err == nil || res.MTU != 0 {
		t.Fatalf("unreachable result = %+v", res)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg = baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeDestination, Sent: true}
	})
	res = Run(ctx, cfg)
	if res.Err == nil {
		t.Fatalf("canceled result = %+v", res)
	}
}

func TestPerHopFallsBackWhenOversizedProbeIsLocalEMSGSIZE(t *testing.T) {
	const pathPayload = 1472
	router := net.ParseIP("192.168.110.1").To4()
	target := net.ParseIP("192.168.1.1").To4()
	cfg := baseConfig(t, func(ctx context.Context, ttl, payload int) probe.Result {
		if ttl == 64 {
			if payload <= pathPayload {
				return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeError, LocalEMSGSIZE: true}
		}
		if payload > pathPayload {
			return probe.Result{Outcome: probe.OutcomeError, LocalEMSGSIZE: true}
		}
		if payload != pathPayload {
			t.Fatalf("per-hop fallback payload = %d, want %d", payload, pathPayload)
		}
		switch ttl {
		case 1, 2, 3:
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, Sent: true}
		default:
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, Sent: true}
		}
	})
	cfg.PerHop = true
	cfg.MaxHops = 10
	res := Run(context.Background(), cfg)
	if res.Err != nil || res.MTU != 1500 || res.PayloadMTU != pathPayload {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Hops) != 4 {
		t.Fatalf("hops = %d, want 4: %+v", len(res.Hops), res.Hops)
	}
	for i, h := range res.Hops {
		if h.TTL != i+1 || h.Addr == nil || h.MTU != 1500 {
			t.Fatalf("hop %d = %+v, want known addr and current path MTU 1500", i+1, h)
		}
	}
	if res.BottleneckTTL != 0 || res.BottleneckAddr != nil {
		t.Fatalf("bottleneck = %+v", res)
	}
}

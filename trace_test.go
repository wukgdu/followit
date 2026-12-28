package followit

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

type fakeProber struct {
	mu    sync.Mutex
	calls []int
	fn    func(ctx context.Context, ttl int) probe.Result
}

func (f *fakeProber) Probe(ctx context.Context, ttl int, target net.IP, fam engine.Family) probe.Result {
	f.mu.Lock()
	f.calls = append(f.calls, ttl)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ttl)
	}
	return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
}

func (f *fakeProber) callList() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]int(nil), f.calls...)
	return out
}

func (f *fakeProber) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func normalizedOpt(t *testing.T, opt Options) Options {
	t.Helper()
	norm, err := normalizeTraceOptions(opt)
	if err != nil {
		t.Fatal(err)
	}
	return norm
}

func TestTraceConcurrentTruncationAndEvents(t *testing.T) {
	target := normalizeIP(net.ParseIP("203.0.113.9"))
	router := normalizeIP(net.ParseIP("192.0.2.1"))
	opt := normalizedOpt(t, Options{MaxHops: 4, Queries: 2, Parallel: 4})
	var eventsMu sync.Mutex
	var events []Event
	emit := func(ev Event) {
		eventsMu.Lock()
		events = append(events, ev)
		eventsMu.Unlock()
	}
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		switch ttl {
		case 1:
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true}
		case 2:
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: 2 * time.Millisecond, Sent: true}
		default:
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		}
	}}
	started := time.Now()
	res := traceOneTarget(context.Background(), "target.example", target, engine.FamilyV4, opt, fake, make(chan struct{}, opt.Parallel), nil, emit, started)
	if res.Err != nil || res.Target != "target.example" || res.Addr.String() != target.String() || res.Protocol != ProtocolICMP {
		t.Fatalf("result = %+v", res)
	}
	if res.MaxHops != 4 || res.Queries != 2 || res.Started != started || res.Finished.Before(started) {
		t.Fatalf("metadata = %+v", res)
	}
	if len(res.Hops) != 2 {
		t.Fatalf("hops = %d, want truncated to 2: %+v", len(res.Hops), res.Hops)
	}
	for _, h := range res.Hops {
		if len(h.Probes) != 2 {
			t.Fatalf("hop %d probes = %d", h.TTL, len(h.Probes))
		}
		for _, p := range h.Probes {
			if h.TTL == 1 && (p.Status != StatusHop || p.Addr.String() != "192.0.2.1" || p.RTT != time.Millisecond) {
				t.Fatalf("hop1 probe = %+v", p)
			}
			if h.TTL == 2 && (p.Status != StatusDestination || p.Addr.String() != "203.0.113.9" || p.RTT != 2*time.Millisecond) {
				t.Fatalf("hop2 probe = %+v", p)
			}
		}
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	var hop1, probe1 bool
	for _, ev := range events {
		if ev.Target != "target.example" {
			t.Fatalf("event target = %q", ev.Target)
		}
		if ev.Type == EventProbe && ev.TTL == 1 && ev.Probe != nil {
			probe1 = true
		}
		if ev.Type == EventHop && ev.TTL == 1 && ev.Hop != nil && ev.Hop.TTL == 1 && len(ev.Hop.Probes) == 2 {
			hop1 = true
		}
	}
	if !probe1 || !hop1 {
		t.Fatalf("missing progress events: %+v", events)
	}
}

func TestTraceStatusesAndProbeConversion(t *testing.T) {
	target := normalizeIP(net.ParseIP("198.51.100.1"))
	opt := normalizedOpt(t, Options{MaxHops: 5, Queries: 1})
	errBoom := errors.New("boom")
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		switch ttl {
		case 1:
			return probe.Result{Outcome: probe.OutcomeHop, Addr: target, RTT: 3 * time.Millisecond, Sent: true}
		case 2:
			return probe.Result{Outcome: probe.OutcomeUnreachable, Addr: target, RTT: 4 * time.Millisecond, Sent: true}
		case 3:
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		default:
			return probe.Result{Outcome: probe.OutcomeError, Err: errBoom, Sent: true}
		}
	}}
	res := traceOneTarget(context.Background(), "t", target, engine.FamilyV6, opt, fake, make(chan struct{}, 1), nil, nil, time.Now())
	if len(res.Hops) != 5 {
		t.Fatalf("hops = %d", len(res.Hops))
	}
	wantStatus := []ProbeStatus{StatusHop, StatusUnreachable, StatusTimeout, StatusError, StatusError}
	for i, want := range wantStatus {
		h := res.Hops[i]
		if h.TTL != i+1 || len(h.Probes) != 1 || h.Probes[0].Status != want {
			t.Fatalf("hop %d = %+v, want status %v", i+1, h, want)
		}
		if want == StatusHop && (h.Probes[0].RTT != 3*time.Millisecond || h.Probes[0].Addr.String() != target.String()) {
			t.Fatalf("hop1 rtt/addr = %+v", h.Probes[0])
		}
		if want == StatusUnreachable && h.Probes[0].RTT != 4*time.Millisecond {
			t.Fatalf("hop2 rtt = %+v", h.Probes[0])
		}
		if want == StatusError && !errors.Is(h.Probes[0].Err, errBoom) {
			t.Fatalf("hop%d error = %v", i+1, h.Probes[0].Err)
		}
	}
	// resultToProbe with a nil error still creates a non-nil error for Error.
	p := resultToProbe(probe.Result{Outcome: probe.OutcomeError}, "")
	if p.Status != StatusError || p.Err == nil {
		t.Fatalf("resultToProbe nil error = %+v", p)
	}
	if p := resultToProbe(probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: time.Millisecond, TTL: 57}, "h"); p.Hostname != "h" || p.Status != StatusDestination || p.TTL != 57 {
		t.Fatalf("resultToProbe destination = %+v", p)
	}
	if StatusTimeout.String() != "timeout" || StatusHop.String() != "hop" || StatusDestination.String() != "destination" ||
		StatusUnreachable.String() != "unreachable" || StatusError.String() != "error" || ProbeStatus(99).String() != "unknown" {
		t.Fatal("ProbeStatus.String mismatch")
	}
}

func TestTraceSequentialStopsAfterDestinationHop(t *testing.T) {
	target := normalizeIP(net.ParseIP("203.0.113.9"))
	router := normalizeIP(net.ParseIP("192.0.2.1"))
	opt := normalizedOpt(t, Options{MaxHops: 4, Queries: 2, Sequential: true})
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		if ttl == 1 {
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true}
		}
		if ttl == 2 {
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: 2 * time.Millisecond, Sent: true}
		}
		t.Fatalf("unexpected probe beyond destination at TTL %d", ttl)
		return probe.Result{}
	}}
	res := traceOneTarget(context.Background(), "t", target, engine.FamilyV4, opt, fake, make(chan struct{}, 1), nil, nil, time.Now())
	if res.Err != nil || len(res.Hops) != 2 {
		t.Fatalf("result = %+v", res)
	}
	calls := fake.callList()
	wantCalls := []int{1, 1, 2, 2}
	if len(calls) != len(wantCalls) {
		t.Fatalf("calls = %v, want %v", calls, wantCalls)
	}
	for i := range wantCalls {
		if calls[i] != wantCalls[i] {
			t.Fatalf("calls = %v, want %v", calls, wantCalls)
		}
	}
	for _, h := range res.Hops {
		if len(h.Probes) != 2 {
			t.Fatalf("hop %d probes = %d", h.TTL, len(h.Probes))
		}
	}
}

func TestTraceSequentialCancelMidHopFillsErrors(t *testing.T) {
	target := normalizeIP(net.ParseIP("203.0.113.9"))
	opt := normalizedOpt(t, Options{MaxHops: 2, Queries: 2, Sequential: true})
	ctx, cancel := context.WithCancel(context.Background())
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		cancel()
		return probe.Result{Outcome: probe.OutcomeHop, Addr: target, RTT: time.Millisecond, Sent: true}
	}}
	res := traceOneTarget(ctx, "t", target, engine.FamilyV4, opt, fake, make(chan struct{}, 1), nil, nil, time.Now())
	if res.Err != context.Canceled {
		t.Fatalf("err = %v", res.Err)
	}
	if fake.callCount() != 1 {
		t.Fatalf("calls after cancel = %d, want 1", fake.callCount())
	}
	if len(res.Hops) != 2 {
		t.Fatalf("hops = %d", len(res.Hops))
	}
	if res.Hops[0].Probes[0].Status != StatusHop {
		t.Fatalf("first probe should retain real result: %+v", res.Hops[0].Probes[0])
	}
	for _, h := range res.Hops {
		for i, p := range h.Probes {
			if h.TTL == 1 && i == 0 {
				continue
			}
			if p.Status != StatusError || !errors.Is(p.Err, context.Canceled) {
				t.Fatalf("hop%d probe%d = %+v, want canceled StatusError", h.TTL, i, p)
			}
		}
	}
}

func TestTraceConcurrentCanceledBeforeStart(t *testing.T) {
	target := normalizeIP(net.ParseIP("203.0.113.9"))
	opt := normalizedOpt(t, Options{MaxHops: 2, Queries: 2})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fake := &fakeProber{}
	res := traceOneTarget(ctx, "t", target, engine.FamilyV4, opt, fake, make(chan struct{}, 2), nil, nil, time.Now())
	if res.Err != context.Canceled {
		t.Fatalf("err = %v", res.Err)
	}
	if fake.callCount() != 0 {
		t.Fatalf("prober called %d times after cancel", fake.callCount())
	}
	if len(res.Hops) != 2 {
		t.Fatalf("hops = %d", len(res.Hops))
	}
	for _, h := range res.Hops {
		for _, p := range h.Probes {
			if p.Status != StatusError || !errors.Is(p.Err, context.Canceled) {
				t.Fatalf("unfilled probe = %+v", p)
			}
		}
	}
}

func TestTraceParallelSemaphoreLimit(t *testing.T) {
	target := normalizeIP(net.ParseIP("203.0.113.9"))
	opt := normalizedOpt(t, Options{MaxHops: 6, Queries: 1, Parallel: 2})
	sem := make(chan struct{}, 2)
	gate := make(chan struct{})
	var active, maxActive, startedCount atomic.Int32
	twoStarted := make(chan struct{}, 1)
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		if startedCount.Add(1) == 2 {
			select {
			case twoStarted <- struct{}{}:
			default:
			}
		}
		<-gate
		active.Add(-1)
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	}}
	done := make(chan *TraceResult, 1)
	go func() {
		done <- traceOneTarget(context.Background(), "t", target, engine.FamilyV4, opt, fake, sem, nil, nil, time.Now())
	}()
	select {
	case <-twoStarted:
	case <-time.After(time.Second):
		t.Fatal("semaphore did not admit two probes")
	}
	// While both slots are held no third probe may start.
	time.Sleep(20 * time.Millisecond)
	if startedCount.Load() != 2 {
		t.Fatalf("started beyond semaphore: %d", startedCount.Load())
	}
	close(gate)
	var res *TraceResult
	select {
	case res = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("trace did not finish")
	}
	if maxActive.Load() > 2 {
		t.Fatalf("max concurrency = %d, want <=2", maxActive.Load())
	}
	if len(res.Hops) != 6 {
		t.Fatalf("hops = %d", len(res.Hops))
	}
}

func TestTraceRDNSFillWithoutBlockingProbe(t *testing.T) {
	target := normalizeIP(net.ParseIP("8.8.8.8"))
	opt := normalizedOpt(t, Options{MaxHops: 1, Queries: 2, ResolveRDNS: true})
	var calls atomic.Int32
	nr := newTestNames(context.Background(), func(ctx context.Context, addr string) ([]string, error) {
		calls.Add(1)
		time.Sleep(10 * time.Millisecond)
		return []string{"dns.google."}, nil
	}, time.Second)
	defer nr.Close()
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: time.Millisecond, Sent: true}
	}}
	res := traceOneTarget(context.Background(), "dns.google", target, engine.FamilyV4, opt, fake, make(chan struct{}, 2), nr, nil, time.Now())
	if res.Err != nil || len(res.Hops) != 1 {
		t.Fatalf("res = %+v", res)
	}
	for _, p := range res.Hops[0].Probes {
		if p.Hostname != "dns.google" {
			t.Fatalf("hostname = %q", p.Hostname)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("lookup calls = %d, want 1", calls.Load())
	}
}

func TestTraceStateCleansUpCancelEntries(t *testing.T) {
	opt := normalizedOpt(t, Options{MaxHops: 4, Queries: 3, Parallel: 2})
	s := newTraceState("t", normalizeIP(net.ParseIP("192.0.2.1")), time.Now(), opt, nil, nil)
	s.runConcurrent(context.Background(), func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	}, make(chan struct{}, 2))
	s.mu.Lock()
	left := len(s.cancels)
	s.mu.Unlock()
	if left != 0 {
		t.Fatalf("cancels map retained %d TTL entries after probe completion", left)
	}
}

func TestTraceStreamRDNSFillsEventHostnames(t *testing.T) {
	target := normalizeIP(net.ParseIP("8.8.8.8"))
	opt := normalizedOpt(t, Options{MaxHops: 1, Queries: 2, ResolveRDNS: true})
	var calls atomic.Int32
	nr := newTestNames(context.Background(), func(ctx context.Context, addr string) ([]string, error) {
		calls.Add(1)
		time.Sleep(10 * time.Millisecond)
		return []string{"dns.google."}, nil
	}, time.Second)
	defer nr.Close()
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeHop, Addr: target, RTT: time.Millisecond, Sent: true}
	}}
	var mu sync.Mutex
	var probes []Probe
	var hops []Hop
	emit := func(ev Event) {
		mu.Lock()
		defer mu.Unlock()
		switch ev.Type {
		case EventProbe:
			if ev.Probe != nil {
				probes = append(probes, *ev.Probe)
			}
		case EventHop:
			if ev.Hop != nil {
				hops = append(hops, *ev.Hop)
			}
		}
	}
	res := traceOneTarget(context.Background(), "dns.google", target, engine.FamilyV4, opt, fake, make(chan struct{}, 2), nr, emit, time.Now())
	if res.Err != nil || len(res.Hops) != 1 {
		t.Fatalf("res = %+v", res)
	}
	if calls.Load() != 1 {
		t.Fatalf("lookup calls = %d, want 1", calls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(probes) != 2 || len(hops) != 1 {
		t.Fatalf("events: probes=%d hops=%d", len(probes), len(hops))
	}
	for _, p := range probes {
		if p.Hostname != "dns.google" {
			t.Fatalf("stream probe hostname = %q, want dns.google", p.Hostname)
		}
	}
	for _, p := range hops[0].Probes {
		if p.Hostname != "dns.google" {
			t.Fatalf("stream hop hostname = %q, want dns.google", p.Hostname)
		}
	}
}

func TestTracePublicValidationErrors(t *testing.T) {
	if _, err := Trace(context.Background(), []string{"8.8.8.8"}, Options{Protocol: Protocol(9)}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("Trace invalid option = %v", err)
	}
	if _, err := TraceStream(context.Background(), []string{"8.8.8.8"}, Options{PayloadSize: 2}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("TraceStream invalid option = %v", err)
	}
	if _, err := MTR(context.Background(), []string{"8.8.8.8"}, MTROptions{Cycles: -1}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("MTR invalid option = %v", err)
	}
	if _, err := MTRStream(context.Background(), "8.8.8.8", MTROptions{Options: Options{MaxHops: 999}}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("MTRStream invalid option = %v", err)
	}
}

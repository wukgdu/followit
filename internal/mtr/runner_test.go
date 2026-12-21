package mtr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

type fakeMTRProbe struct {
	mu          sync.Mutex
	calls       map[int]map[int]int
	observed    atomic.Int32 // completed cycles observed via OnCycle
	destTTL     int
	router      net.IP
	target      net.IP
	rttPerTTL   bool
	block       chan struct{}
	startedOnce sync.Once
	started     chan struct{}
	cancelOn    func(ttl int)
}

func newFakeMTRProbe(destTTL int) *fakeMTRProbe {
	return &fakeMTRProbe{
		calls:   make(map[int]map[int]int),
		destTTL: destTTL,
		router:  net.ParseIP("192.0.2.1"),
		target:  net.ParseIP("203.0.113.9"),
		started: make(chan struct{}),
	}
}

func (f *fakeMTRProbe) Probe(ctx context.Context, ttl int) probe.Result {
	if f.started != nil {
		f.startedOnce.Do(func() { close(f.started) })
	}
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return probe.Result{Outcome: probe.OutcomeError, Err: ctx.Err()}
		}
	}
	if f.cancelOn != nil {
		f.cancelOn(ttl)
	}
	cycle := int(f.observed.Load()) + 1
	f.mu.Lock()
	if f.calls[cycle] == nil {
		f.calls[cycle] = make(map[int]int)
	}
	f.calls[cycle][ttl]++
	f.mu.Unlock()
	if f.destTTL > 0 && ttl == f.destTTL {
		return probe.Result{Outcome: probe.OutcomeDestination, Addr: f.target, RTT: 2 * time.Millisecond, Sent: true}
	}
	if f.destTTL > 0 && ttl < f.destTTL {
		return probe.Result{Outcome: probe.OutcomeHop, Addr: f.router, RTT: 3 * time.Millisecond, Sent: true}
	}
	if f.destTTL == 0 {
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	}
	return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
}

func (f *fakeMTRProbe) cycleCalls(cycle int) map[int]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[int]int)
	for ttl, n := range f.calls[cycle] {
		out[ttl] = n
	}
	return out
}

func (f *fakeMTRProbe) totalCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, m := range f.calls {
		for _, c := range m {
			n += c
		}
	}
	return n
}

func TestRunnerFirstCycleFullPathAndDirectSampling(t *testing.T) {
	fake := newFakeMTRProbe(3)
	var snapshots []Report
	intervalSeen := []time.Duration{}
	runner := NewRunner(Config{
		FirstHop: 1,
		MaxHops:  5,
		Queries:  2,
		Cycles:   4,
		Interval: 750 * time.Millisecond,
		Probe:    fake.Probe,
		Sleep: func(ctx context.Context, d time.Duration) error {
			intervalSeen = append(intervalSeen, d)
			return nil
		},
		OnCycle: func(cycle int, rep Report) {
			snapshots = append(snapshots, rep)
			if cycle == 1 {
				// Mutating a snapshot must not affect later snapshots/state.
				rep.Hops[0].Hosts[0] = "mutated"
				rep.Hops[0].Hostnames["x"] = "y"
			}
			fake.observed.Store(int32(cycle))
		},
	})
	final := runner.Run(context.Background())
	if final.Err != nil || final.Cycles != 4 || len(final.Hops) != 3 {
		t.Fatalf("final = %+v", final)
	}
	if len(snapshots) != 4 {
		t.Fatalf("snapshots = %d", len(snapshots))
	}
	// Cycle 1 schedules the full TTL range [1..5]. Probes at TTLs at or below
	// the discovered destination (3) must complete all queries, while probes
	// above it may be skipped/canceled after discovery (so at most 2 calls).
	c1 := fake.cycleCalls(1)
	for ttl := 1; ttl <= 3; ttl++ {
		if c1[ttl] != 2 {
			t.Fatalf("cycle1 ttl %d calls = %d, want 2 (all=%v)", ttl, c1[ttl], c1)
		}
	}
	for ttl := 4; ttl <= 5; ttl++ {
		if c1[ttl] < 0 || c1[ttl] > 2 {
			t.Fatalf("cycle1 ttl %d calls = %d, want 0..2 (all=%v)", ttl, c1[ttl], c1)
		}
	}
	// Later cycles probe only the discovered path [1..3].
	for cycle := 2; cycle <= 4; cycle++ {
		c := fake.cycleCalls(cycle)
		for ttl := 1; ttl <= 3; ttl++ {
			if c[ttl] != 2 {
				t.Fatalf("cycle%d ttl %d calls = %d, want 2 (all=%v)", cycle, ttl, c[ttl], c)
			}
		}
		if c[4] != 0 || c[5] != 0 {
			t.Fatalf("cycle%d probed beyond path: %v", cycle, c)
		}
	}
	// Each hop has identical Sent across the path: Cycles * Queries.
	for _, snap := range snapshots {
		if len(snap.Hops) != 3 {
			t.Fatalf("snapshot hops = %d", len(snap.Hops))
		}
		wantSent := snap.Cycles * 2
		for i, h := range snap.Hops {
			if h.TTL != i+1 || h.Sent != wantSent || h.Recv != wantSent {
				t.Fatalf("cycle %d hop %d stats = %+v, want Sent/Recv=%d", snap.Cycles, i+1, h, wantSent)
			}
			if i == 0 && snap.Cycles > 1 && h.Hosts[0] != "192.0.2.1" {
				t.Fatalf("snapshot mutation leaked into later snapshot: %v", h.Hosts)
			}
			if i == 0 && snap.Cycles > 1 && len(h.Hostnames) != 0 {
				t.Fatalf("hostname mutation leaked into later snapshot: %v", h.Hostnames)
			}
			if i == 2 && h.Hosts[0] != "203.0.113.9" {
				t.Fatalf("destination host = %v", h.Hosts)
			}
		}
	}
	if len(intervalSeen) != 3 {
		t.Fatalf("sleep calls = %d, want 3", len(intervalSeen))
	}
	for _, d := range intervalSeen {
		if d != 750*time.Millisecond {
			t.Fatalf("sleep duration = %v", d)
		}
	}
	if final.Hops[0].Hosts[0] != "192.0.2.1" || len(final.Hops[0].Hostnames) != 0 {
		t.Fatalf("final snapshot mutated: %+v", final.Hops[0])
	}
}

func TestRunnerNoDestinationAndFirstHop(t *testing.T) {
	fake := newFakeMTRProbe(0)
	var snapshots []Report
	runner := NewRunner(Config{
		FirstHop: 2,
		MaxHops:  4,
		Queries:  2,
		Cycles:   2,
		Probe:    fake.Probe,
		Sleep:    func(ctx context.Context, d time.Duration) error { return nil },
		OnCycle: func(cycle int, rep Report) {
			snapshots = append(snapshots, rep)
			fake.observed.Store(int32(cycle))
		},
	})
	final := runner.Run(context.Background())
	if final.Err != nil || final.Cycles != 2 || len(final.Hops) != 3 {
		t.Fatalf("final = %+v", final)
	}
	if final.Hops[0].TTL != 2 || final.Hops[2].TTL != 4 {
		t.Fatalf("TTLs = %d..%d", final.Hops[0].TTL, final.Hops[2].TTL)
	}
	for _, h := range final.Hops {
		if h.Sent != 4 || h.Recv != 0 || h.LossPct != 100 || len(h.Hosts) != 0 {
			t.Fatalf("hop stats = %+v", h)
		}
	}
	c1 := fake.cycleCalls(1)
	c2 := fake.cycleCalls(2)
	for ttl := 2; ttl <= 4; ttl++ {
		if c1[ttl] != 2 || c2[ttl] != 2 {
			t.Fatalf("ttl %d calls c1=%d c2=%d", ttl, c1[ttl], c2[ttl])
		}
	}
	if c1[1] != 0 || c1[5] != 0 {
		t.Fatalf("unexpected TTL probe: %v", c1)
	}
}

func TestRunnerPathLengthCapAndReset(t *testing.T) {
	runner := NewRunner(Config{FirstHop: 1, MaxHops: 5, Queries: 1})
	if got, want := runner.probeTTLs(), []int{1, 2, 3, 4, 5}; !slices.Equal(got, want) {
		t.Fatalf("initial probeTTLs = %v, want %v", got, want)
	}
	// Once a destination TTL is discovered, later cycles are capped there.
	// Longer routes trigger a separate rediscovery scan only when a whole
	// cycle misses the destination; resetStatsLocked clears that cap too.
	runner.noteDestination(3)
	if got, want := runner.probeTTLs(), []int{1, 2, 3}; !slices.Equal(got, want) {
		t.Fatalf("capped probeTTLs = %v, want %v", got, want)
	}
	runner.noteDestination(4) // cannot extend past the discovered minimum
	if got, want := runner.probeTTLs(), []int{1, 2, 3}; !slices.Equal(got, want) {
		t.Fatalf("probeTTLs after higher destination = %v, want %v", got, want)
	}
	runner.noteDestination(2) // a shorter path does shrink automatically
	if got, want := runner.probeTTLs(), []int{1, 2}; !slices.Equal(got, want) {
		t.Fatalf("probeTTLs after shorter destination = %v, want %v", got, want)
	}
	runner.resetStatsLocked()
	if got, want := runner.probeTTLs(), []int{1, 2, 3, 4, 5}; !slices.Equal(got, want) {
		t.Fatalf("probeTTLs after reset = %v, want %v", got, want)
	}
}

func TestRunnerAutoRediscoverLongerPath(t *testing.T) {
	var destTTL atomic.Int32
	destTTL.Store(2)
	router := net.ParseIP("192.0.2.1")
	target := net.ParseIP("203.0.113.9")
	probeFn := func(ctx context.Context, ttl int) probe.Result {
		dest := int(destTTL.Load())
		switch {
		case ttl < dest:
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true}
		case ttl == dest:
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: 2 * time.Millisecond, Sent: true}
		default:
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var snapshots []Report
	rediscoveries := 0
	changed := false
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 5, Queries: 2, Cycles: 0, Interval: time.Millisecond,
		RediscoveryThreshold: 1,
		Probe:                probeFn,
		Sleep:                func(ctx context.Context, d time.Duration) error { return ctx.Err() },
		OnCycle: func(cycle int, rep Report) {
			snapshots = append(snapshots, rep)
			if !changed && rep.Cycles == 2 && len(rep.Hops) == 2 {
				destTTL.Store(4) // route lengthens after cycle 2
				changed = true
			}
			if rep.Cycles == 1 && len(rep.Hops) == 4 &&
				len(rep.Hops[3].Hosts) > 0 && rep.Hops[3].Hosts[0] == target.String() {
				cancel()
			}
		},
		OnRediscovery: func() { rediscoveries++ },
	})
	final := runner.Run(ctx)
	if !errors.Is(final.Err, context.Canceled) {
		t.Fatalf("final err = %v, want context.Canceled", final.Err)
	}
	if len(snapshots) != 4 {
		t.Fatalf("snapshots = %d, want 4: %+v", len(snapshots), snapshots)
	}
	if snapshots[0].Cycles != 1 || snapshots[1].Cycles != 2 || snapshots[2].Cycles != 3 {
		t.Fatalf("pre-change cycles = %d,%d,%d, want 1,2,3",
			snapshots[0].Cycles, snapshots[1].Cycles, snapshots[2].Cycles)
	}
	if len(snapshots[2].Hops) != 2 {
		t.Fatalf("loss cycle hops = %d, want old path 2", len(snapshots[2].Hops))
	}
	fresh := snapshots[3]
	if fresh.Cycles != 1 || len(fresh.Hops) != 4 {
		t.Fatalf("post-rediscovery snapshot = %+v, want cycle 1 with 4 hops", fresh)
	}
	for i, h := range fresh.Hops {
		if h.TTL != i+1 || h.Sent != 2 || h.Recv != 2 {
			t.Fatalf("fresh hop %d stats = %+v, want Sent/Recv=2", i+1, h)
		}
	}
	if final.Cycles != 1 || len(final.Hops) != 4 || final.Hops[3].Hosts[0] != target.String() {
		t.Fatalf("final report = %+v, want reset cycle 1 with target at TTL 4", final)
	}
	if rediscoveries != 1 {
		t.Fatalf("rediscoveries = %d, want 1", rediscoveries)
	}
}

func TestRunnerRediscoveryThreshold(t *testing.T) {
	var destTTL atomic.Int32
	destTTL.Store(2)
	router := net.ParseIP("192.0.2.1")
	target := net.ParseIP("203.0.113.9")
	probeFn := func(ctx context.Context, ttl int) probe.Result {
		dest := int(destTTL.Load())
		switch {
		case ttl < dest:
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true}
		case ttl == dest:
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: 2 * time.Millisecond, Sent: true}
		default:
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var snapshots []Report
	rediscoveries := 0
	snapshotsAtRediscovery := 0
	changed := false
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 5, Queries: 1, Cycles: 0, Interval: time.Millisecond,
		Probe: probeFn,
		Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() },
		OnCycle: func(cycle int, rep Report) {
			snapshots = append(snapshots, rep)
			if !changed && rep.Cycles == 1 {
				destTTL.Store(4) // destination disappears from the capped path
				changed = true
			}
			if changed && rep.Cycles == 1 && len(rep.Hops) == 4 {
				cancel()
			}
		},
		OnRediscovery: func() {
			rediscoveries++
			snapshotsAtRediscovery = len(snapshots)
		},
	})
	final := runner.Run(ctx)
	if !errors.Is(final.Err, context.Canceled) {
		t.Fatalf("final err = %v, want context.Canceled", final.Err)
	}
	// Cycle 1 hits the destination, cycles 2..4 are the three misses, then
	// the scan discovers TTL 4 and resets statistics to a fresh cycle 1.
	if len(snapshots) != 5 || snapshots[0].Cycles != 1 ||
		snapshots[1].Cycles != 2 || snapshots[2].Cycles != 3 || snapshots[3].Cycles != 4 ||
		snapshots[4].Cycles != 1 || len(snapshots[4].Hops) != 4 {
		t.Fatalf("snapshots = %d: %+v", len(snapshots), snapshots)
	}
	if rediscoveries != 1 || snapshotsAtRediscovery != 4 {
		t.Fatalf("rediscoveries = %d at snapshots=%d, want 1 at 4", rediscoveries, snapshotsAtRediscovery)
	}
	if len(final.Hops) != 4 || final.Hops[3].Hosts[0] != target.String() || final.Cycles != 1 {
		t.Fatalf("final report = %+v, want fresh cycle 1 with destination at TTL 4", final)
	}
}

func TestRunnerFailedRediscoverySpacingAndReset(t *testing.T) {
	router := net.ParseIP("192.0.2.1")
	target := net.ParseIP("203.0.113.9")
	var firstCycle atomic.Bool
	firstCycle.Store(true)
	probeFn := func(ctx context.Context, ttl int) probe.Result {
		if ttl == 1 {
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true}
		}
		if ttl == 2 && firstCycle.Load() {
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: 2 * time.Millisecond, Sent: true}
		}
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	}
	var snapshots []Report
	rediscoveries := 0
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 4, Queries: 1, Cycles: 6, Interval: time.Millisecond,
		RediscoveryThreshold: 2,
		Probe:                probeFn,
		Sleep:                func(ctx context.Context, d time.Duration) error { return nil },
		OnCycle: func(cycle int, rep Report) {
			snapshots = append(snapshots, rep)
			if rep.Cycles == 1 {
				firstCycle.Store(false)
			}
		},
		OnRediscovery: func() { rediscoveries++ },
	})
	final := runner.Run(context.Background())
	if final.Err != nil || final.Cycles != 6 || len(snapshots) != 6 {
		t.Fatalf("final = %+v, snapshots=%d", final, len(snapshots))
	}
	// Destination disappears after cycle 1. With threshold 2, failed
	// rediscovery scans run after misses (2,3) and (4,5), then reset the
	// counter so cycle 6 does not trigger an immediate third scan.
	if rediscoveries != 2 {
		t.Fatalf("rediscoveries = %d, want 2", rediscoveries)
	}
	if len(final.Hops) != 2 || final.Hops[1].Sent != 6 || final.Hops[1].Recv != 1 {
		t.Fatalf("final hops = %+v, want old cap preserved with Sent=6 Recv=1", final.Hops)
	}
}

func TestRunnerRediscoverySameDestinationKeepsStats(t *testing.T) {
	var ttl2Calls atomic.Int32
	router := net.ParseIP("192.0.2.1")
	target := net.ParseIP("203.0.113.9")
	probeFn := func(ctx context.Context, ttl int) probe.Result {
		switch ttl {
		case 1:
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true}
		case 2:
			if ttl2Calls.Add(1) == 2 {
				return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
			}
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: 2 * time.Millisecond, Sent: true}
		default:
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var snapshots []Report
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 3, Queries: 1, Cycles: 0, Interval: time.Millisecond,
		Probe: probeFn,
		Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() },
		OnCycle: func(cycle int, rep Report) {
			snapshots = append(snapshots, rep)
			if rep.Cycles == 3 {
				cancel()
			}
		},
	})
	final := runner.Run(ctx)
	if !errors.Is(final.Err, context.Canceled) {
		t.Fatalf("final err = %v, want context.Canceled", final.Err)
	}
	if len(snapshots) != 3 || snapshots[0].Cycles != 1 || snapshots[1].Cycles != 2 || snapshots[2].Cycles != 3 {
		t.Fatalf("snapshots cycles = %+v, want 1,2,3 without stats reset", snapshots)
	}
	if len(final.Hops) != 2 || final.Hops[0].Sent != 3 || final.Hops[0].Recv != 3 ||
		final.Hops[1].Sent != 3 || final.Hops[1].Recv != 2 {
		t.Fatalf("final hops = %+v, want preserved Sent=3 and Recv 3/2", final.Hops)
	}
}

func TestRunnerCancellationBetweenCycles(t *testing.T) {
	fake := newFakeMTRProbe(2)
	ctx, cancel := context.WithCancel(context.Background())
	var snapshots []Report
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 3, Queries: 1, Cycles: 0, Interval: time.Millisecond,
		Probe: fake.Probe,
		OnCycle: func(cycle int, rep Report) {
			snapshots = append(snapshots, rep)
			fake.observed.Store(int32(cycle))
			if cycle == 2 {
				cancel()
			}
		},
	})
	final := runner.Run(ctx)
	if final.Err != context.Canceled {
		t.Fatalf("err = %v, want context.Canceled", final.Err)
	}
	if final.Cycles != 2 || len(snapshots) != 2 || final.Started.IsZero() || final.Finished.IsZero() {
		t.Fatalf("partial report = %+v, snapshots=%d", final, len(snapshots))
	}
}

func TestRunnerCancellationDuringCycle(t *testing.T) {
	fake := newFakeMTRProbe(2)
	ctx, cancel := context.WithCancel(context.Background())
	fake.block = make(chan struct{})
	protectedOnce := sync.Once{}
	go func() {
		<-fake.started
		protectedOnce.Do(func() {})
		cancel()
	}()
	cycles := 0
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 2, Queries: 1, Cycles: 0, Interval: time.Millisecond,
		Probe: fake.Probe,
		OnCycle: func(cycle int, rep Report) {
			cycles++
		},
	})
	final := runner.Run(ctx)
	if final.Err != context.Canceled {
		t.Fatalf("err = %v", final.Err)
	}
	if cycles != 0 || final.Cycles != 0 {
		t.Fatalf("canceled cycle should not be counted: cycles=%d final=%+v", cycles, final)
	}
}

func TestRunnerPreCanceledContext(t *testing.T) {
	fake := newFakeMTRProbe(0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runner := NewRunner(Config{FirstHop: 1, MaxHops: 2, Queries: 1, Cycles: 1, Probe: fake.Probe})
	final := runner.Run(ctx)
	if final.Err != context.Canceled || final.Cycles != 0 {
		t.Fatalf("final = %+v", final)
	}
	if fake.totalCalls() != 0 {
		t.Fatal("probe called on canceled context")
	}
}

func TestRunnerPauseResumeControl(t *testing.T) {
	fake := newFakeMTRProbe(2)
	control := make(chan Control, 8)
	control <- ControlPause
	ctx, cancel := context.WithCancel(context.Background())
	sleepGate := make(chan struct{}, 8)
	lean := func(ctx context.Context, d time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sleepGate:
			return nil
		}
	}
	cycleCh := make(chan int, 8)
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 2, Queries: 1, Cycles: 0, Interval: time.Millisecond,
		Probe: fake.Probe, Control: control, Sleep: lean,
		OnCycle: func(cycle int, rep Report) {
			fake.observed.Store(int32(cycle))
			cycleCh <- cycle
		},
	})
	done := make(chan Report, 1)
	go func() { done <- runner.Run(ctx) }()
	// Paused from the start: no probes run.
	time.Sleep(20 * time.Millisecond)
	if fake.totalCalls() != 0 {
		t.Fatalf("probes ran while paused: %d", fake.totalCalls())
	}
	control <- ControlResume
	select {
	case c := <-cycleCh:
		if c != 1 {
			t.Fatalf("first cycle = %d", c)
		}
	case <-time.After(time.Second):
		t.Fatal("did not resume")
	}
	// Runner is now inside Sleep; queue Pause then let it proceed. It should
	// pause before starting cycle 2.
	control <- ControlPause
	sleepGate <- struct{}{}
	time.Sleep(20 * time.Millisecond)
	select {
	case c := <-cycleCh:
		t.Fatalf("cycle %d ran while paused", c)
	default:
	}
	control <- ControlResume
	select {
	case c := <-cycleCh:
		if c != 2 {
			t.Fatalf("second cycle = %d", c)
		}
	case <-time.After(time.Second):
		t.Fatal("did not resume second time")
	}
	cancel()
	select {
	case rep := <-done:
		if rep.Err != context.Canceled || rep.Cycles != 2 {
			t.Fatalf("final = %+v", rep)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop")
	}
}

func TestRunnerResetControl(t *testing.T) {
	fake := newFakeMTRProbe(2)
	control := make(chan Control, 8)
	ctx, cancel := context.WithCancel(context.Background())
	sleepGate := make(chan struct{}, 8)
	snapshots := make(chan Report, 8)
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 2, Queries: 2, Cycles: 0, Interval: time.Millisecond,
		Probe: fake.Probe, Control: control,
		Sleep: func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-sleepGate:
				return nil
			}
		},
		OnCycle: func(cycle int, rep Report) {
			fake.observed.Store(int32(cycle))
			snapshots <- rep
		},
	})
	done := make(chan Report, 1)
	go func() { done <- runner.Run(ctx) }()
	var first Report
	select {
	case first = <-snapshots:
	case <-time.After(time.Second):
		t.Fatal("no first snapshot")
	}
	if first.Cycles != 1 || first.Hops[0].Sent != 2 {
		t.Fatalf("first = %+v", first)
	}
	// Runner is in Sleep. Queue Reset and release sleep: stats restart at
	// cycle 1 with only one cycle's worth of probes.
	control <- ControlReset
	sleepGate <- struct{}{}
	select {
	case second := <-snapshots:
		if second.Cycles != 1 || second.Hops[0].Sent != 2 {
			t.Fatalf("reset snapshot = %+v", second)
		}
	case <-time.After(time.Second):
		t.Fatal("no snapshot after reset")
	}
	cancel()
	select {
	case rep := <-done:
		if rep.Err != context.Canceled {
			t.Fatalf("final err = %v", rep.Err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop")
	}
}

func TestRunnerResetDuringCycleDiscardsCycle(t *testing.T) {
	fake := newFakeMTRProbe(1)
	gate := make(chan struct{})
	fake.block = gate
	control := make(chan Control, 4)
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var snaps []Report
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 1, Queries: 1, Cycles: 0, Interval: time.Millisecond,
		Probe: fake.Probe, Control: control,
		OnCycle: func(cycle int, rep Report) {
			mu.Lock()
			snaps = append(snaps, rep)
			mu.Unlock()
			fake.observed.Store(int32(cycle))
			if cycle == 1 {
				cancel()
			}
		},
	})
	done := make(chan Report, 1)
	go func() { done <- runner.Run(ctx) }()
	select {
	case <-fake.started:
	case <-time.After(time.Second):
		t.Fatal("probe did not start")
	}
	control <- ControlReset
	close(gate)
	select {
	case final := <-done:
		if final.Err != context.Canceled {
			t.Fatalf("final err = %v", final.Err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not finish")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(snaps) != 1 || snaps[0].Cycles != 1 || snaps[0].Hops[0].Sent != 1 {
		t.Fatalf("expected single fresh cycle 1 snapshot, got %+v", snaps)
	}
}

func TestRunnerConfigDefaultsAndWaitInterval(t *testing.T) {
	now := time.Unix(12345, 0)
	runner := NewRunner(Config{
		MaxHops: 2, FirstHop: 9, Cycles: 1,
		Probe: newFakeMTRProbe(0).Probe,
		Now:   func() time.Time { return now },
	})
	if runner.cfg.FirstHop != 2 || runner.cfg.MaxHops != 2 || runner.cfg.Queries != 1 || runner.cfg.Interval != time.Second {
		t.Fatalf("config defaults = %+v", runner.cfg)
	}
	rep := runner.Run(context.Background())
	if rep.Started != now || rep.Finished != now || rep.Cycles != 1 {
		t.Fatalf("report times = %+v", rep)
	}
	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(10*time.Millisecond, cancel)
	defer timer.Stop()
	if err := waitInterval(ctx, 5*time.Second); err != context.Canceled {
		t.Fatalf("waitInterval canceled = %v", err)
	}
	if err := waitInterval(context.Background(), 0); err != nil {
		t.Fatalf("waitInterval zero = %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if err := waitInterval(ctx2, 0); err != context.Canceled {
		t.Fatalf("waitInterval canceled before = %v", err)
	}
}

func TestRunnerCycleCancelsHigherTTLProbesAfterDestination(t *testing.T) {
	target := net.ParseIP("203.0.113.9")
	router := net.ParseIP("192.0.2.1")
	higherReady := make(chan struct{})
	var higherOnce sync.Once
	var higherStarted, higherCanceled atomic.Int32
	probeFn := func(ctx context.Context, ttl int) probe.Result {
		switch {
		case ttl >= 3:
			higherStarted.Add(1)
			higherOnce.Do(func() { close(higherReady) })
			<-ctx.Done()
			higherCanceled.Add(1)
			return probe.Result{Outcome: probe.OutcomeError, Err: ctx.Err()}
		case ttl == 2:
			select {
			case <-higherReady:
			case <-ctx.Done():
				return probe.Result{Outcome: probe.OutcomeError, Err: ctx.Err()}
			}
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: target, RTT: 2 * time.Millisecond, Sent: true}
		default:
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var cycleSeen Report
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 5, Queries: 2, Cycles: 1, Interval: time.Millisecond,
		Probe:   probeFn,
		OnCycle: func(cycle int, rep Report) { cycleSeen = rep },
	})
	start := time.Now()
	final := runner.Run(ctx)
	if final.Err != nil {
		t.Fatalf("Run error (higher TTL probes likely not canceled): %v", final.Err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cycle took %v; expected prompt cancellation of higher TTL probes", elapsed)
	}
	if higherStarted.Load() == 0 {
		t.Fatal("expected at least one higher TTL probe to be in flight")
	}
	if higherCanceled.Load() != higherStarted.Load() {
		t.Fatalf("higher TTL probe cancel mismatch: started=%d canceled=%d", higherStarted.Load(), higherCanceled.Load())
	}
	for _, rep := range []Report{cycleSeen, final} {
		if rep.Cycles != 1 || len(rep.Hops) != 2 {
			t.Fatalf("report = %+v, want cycles=1 hops=2", rep)
		}
		for i, h := range rep.Hops {
			if h.TTL != i+1 || h.Sent != 2 || h.Recv != 2 {
				t.Fatalf("hop %d stats = %+v, want Sent/Recv=2", i+1, h)
			}
		}
	}
	runner.mu.Lock()
	for ttl := 3; ttl <= 5; ttl++ {
		if acc := runner.accumulators[ttl]; acc != nil {
			if st := acc.Snapshot(); st.Sent != 0 {
				t.Fatalf("canceled higher TTL %d accumulated Sent=%d", ttl, st.Sent)
			}
		}
	}
	runner.mu.Unlock()
}

func TestRunnerPauseDuringIntervalIsProcessedImmediately(t *testing.T) {
	fake := newFakeMTRProbe(1)
	control := make(chan Control, 8)
	sleepStarted := make(chan struct{}, 1)
	sleepCanceled := make(chan struct{}, 1)
	sleepGate := make(chan struct{})
	cyclesCh := make(chan int, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 1, Queries: 1, Cycles: 0, Interval: time.Hour,
		Probe:   fake.Probe,
		Control: control,
		Sleep: func(sctx context.Context, d time.Duration) error {
			select {
			case sleepStarted <- struct{}{}:
			default:
			}
			select {
			case <-sctx.Done():
				select {
				case sleepCanceled <- struct{}{}:
				default:
				}
				return sctx.Err()
			case <-sleepGate:
				return nil
			}
		},
		OnCycle: func(cycle int, rep Report) {
			fake.observed.Store(int32(cycle))
			cyclesCh <- cycle
		},
	})
	done := make(chan Report, 1)
	go func() { done <- runner.Run(ctx) }()

	waitCycle := func(want int, timeout time.Duration) {
		t.Helper()
		select {
		case c := <-cyclesCh:
			if c != want {
				t.Fatalf("cycle = %d, want %d", c, want)
			}
		case <-time.After(timeout):
			t.Fatalf("timed out waiting for cycle %d", want)
		}
	}
	waitCycle(1, time.Second)
	select {
	case <-sleepStarted:
	case <-time.After(time.Second):
		t.Fatal("runner did not enter interval sleep")
	}
	// Pause must be received during Sleep and interrupt the remaining interval.
	control <- ControlPause
	select {
	case <-sleepCanceled:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Pause was not processed while sleeping")
	}
	select {
	case c := <-cyclesCh:
		t.Fatalf("cycle %d started while paused", c)
	case <-time.After(30 * time.Millisecond):
	}
	// Resume starts the next cycle immediately because the long interval was
	// interrupted rather than waited out.
	control <- ControlResume
	waitCycle(2, 500*time.Millisecond)
	cancel()
	select {
	case rep := <-done:
		if rep.Err != context.Canceled {
			t.Fatalf("final err = %v, want context.Canceled", rep.Err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop")
	}
}

func TestRunnerFatalReceiverReadError(t *testing.T) {
	cause := errors.New("socket broken")
	fatal := fmt.Errorf("%w on ipv4: %w", engine.ErrReadFailed, cause)
	var calls atomic.Int32
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 2, Queries: 2, Cycles: 0, Interval: time.Millisecond,
		Probe: func(ctx context.Context, ttl int) probe.Result {
			calls.Add(1)
			return probe.Result{Outcome: probe.OutcomeError, Err: fatal, Sent: true}
		},
		Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() },
	})
	rep := runner.Run(context.Background())
	if !errors.Is(rep.Err, engine.ErrReadFailed) || !errors.Is(rep.Err, cause) {
		t.Fatalf("report error = %v, want read failure", rep.Err)
	}
	if rep.Cycles != 0 {
		t.Fatalf("report cycles = %d, want 0 after fatal read error", rep.Cycles)
	}
	if calls.Load() == 0 {
		t.Fatal("probe was not called")
	}
}

func TestRunnerResetDuringIntervalRestartsPromptly(t *testing.T) {
	fake := newFakeMTRProbe(1)
	control := make(chan Control, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	snaps := make(chan Report, 4)
	runner := NewRunner(Config{
		FirstHop: 1, MaxHops: 1, Queries: 1, Cycles: 0, Interval: 5 * time.Second,
		Probe: fake.Probe, Control: control,
		OnCycle: func(cycle int, rep Report) {
			fake.observed.Store(int32(cycle))
			snaps <- rep
		},
	})
	done := make(chan Report, 1)
	go func() { done <- runner.Run(ctx) }()

	first := <-snaps
	if first.Cycles != 1 || first.Hops[0].Sent != 1 {
		t.Fatalf("first snapshot = %+v", first)
	}
	start := time.Now()
	control <- ControlReset
	select {
	case second := <-snaps:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("reset took %v, expected immediate restart without waiting interval", elapsed)
		}
		if second.Cycles != 1 || len(second.Hops) != 1 || second.Hops[0].Sent != 1 || second.Hops[0].Recv != 1 {
			t.Fatalf("fresh snapshot after reset = %+v", second)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("Reset during interval did not restart promptly")
	}
	cancel()
	select {
	case rep := <-done:
		if rep.Err != context.Canceled {
			t.Fatalf("final err = %v", rep.Err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop")
	}
}

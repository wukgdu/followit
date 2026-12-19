package followit

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/mtr"
	"github.com/wukgdu/followit/internal/probe"
)

type runtimeTracker struct {
	opens  atomic.Int32
	closes atomic.Int32
}

func withFakeRuntime(t *testing.T, pr prober, openErr error, famErr func(engine.Family) error) *runtimeTracker {
	t.Helper()
	old := openRuntime
	tr := &runtimeTracker{}
	openRuntime = func(opt Options) (*runtime, error) {
		tr.opens.Add(1)
		if openErr != nil {
			return nil, openErr
		}
		return &runtime{
			pr: pr,
			familyError: func(f engine.Family) error {
				if famErr != nil {
					return famErr(f)
				}
				return nil
			},
			close: func() { tr.closes.Add(1) },
		}, nil
	}
	t.Cleanup(func() { openRuntime = old })
	return tr
}

func hopDestProber(destTTL int) *fakeProber {
	router := net.ParseIP("192.0.2.1")
	return &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		if ttl < destTTL {
			return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true}
		}
		if ttl == destTTL {
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: router, RTT: 2 * time.Millisecond, Sent: true}
		}
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	}}
}

func TestTracePublicFatalReceiverReadError(t *testing.T) {
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeError, Err: engine.ErrReadFailed, Sent: true}
	}}
	withFakeRuntime(t, pr, nil, nil)
	results, err := Trace(context.Background(), []string{"127.0.0.1"}, Options{
		MaxHops: 2, Queries: 2, Timeout: time.Second,
	})
	if err != nil {
		t.Fatalf("Trace top-level error should remain nil for target receiver failure: %v", err)
	}
	if len(results) != 1 || !errors.Is(results[0].Err, ErrReadFailed) ||
		!errors.Is(results[0].Err, engine.ErrReadFailed) {
		t.Fatalf("Trace fatal read result = %+v", results)
	}
	foundProbeErr := false
	for _, h := range results[0].Hops {
		for _, p := range h.Probes {
			if p.Status == StatusError && errors.Is(p.Err, ErrReadFailed) {
				foundProbeErr = true
			}
		}
	}
	if !foundProbeErr {
		t.Fatalf("probe-level errors were not preserved: %+v", results[0].Hops)
	}

	withFakeRuntime(t, pr, nil, nil)
	ch, err := TraceStreamReliable(context.Background(), []string{"127.0.0.1"}, Options{
		MaxHops: 1, Queries: 1, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var targetDone *Event
	for ev := range ch {
		if ev.Type == EventTargetDone {
			cp := ev
			targetDone = &cp
		}
	}
	if targetDone == nil || targetDone.Result == nil ||
		!errors.Is(targetDone.Err, ErrReadFailed) ||
		!errors.Is(targetDone.Result.Err, ErrReadFailed) {
		t.Fatalf("TraceStream target done = %+v, want fatal read error", targetDone)
	}
}

func TestTracePublicWithFakeRuntimeOrderAndErrors(t *testing.T) {
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		if ttl == 1 {
			return probe.Result{Outcome: probe.OutcomeHop, Addr: net.ParseIP("192.0.2.1"), RTT: time.Millisecond, Sent: true}
		}
		return probe.Result{Outcome: probe.OutcomeDestination, Addr: net.IP{127, 0, 0, 1}, RTT: 2 * time.Millisecond, Sent: true}
	}}
	tr := withFakeRuntime(t, pr, nil, nil)
	res, err := Trace(context.Background(), []string{"127.0.0.1", "::1", "127.0.0.2"}, Options{
		IPVersion: IPv4, MaxHops: 3, Queries: 1, Parallel: 4, Timeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tr.opens.Load() != 1 || tr.closes.Load() != 1 {
		t.Fatalf("runtime open/close = %d/%d", tr.opens.Load(), tr.closes.Load())
	}
	if len(res) != 3 {
		t.Fatalf("results = %d", len(res))
	}
	if res[0].Target != "127.0.0.1" || res[0].Err != nil || res[0].Addr.String() != "127.0.0.1" || len(res[0].Hops) != 2 {
		t.Fatalf("result0 = %+v", res[0])
	}
	if res[1].Target != "::1" || !errors.Is(res[1].Err, ErrNoAddress) || len(res[1].Hops) != 0 {
		t.Fatalf("result1 = %+v", res[1])
	}
	if res[2].Target != "127.0.0.2" || res[2].Err != nil || len(res[2].Hops) != 2 {
		t.Fatalf("result2 = %+v", res[2])
	}
}

func TestTracePublicSourceMismatchFamilyAndPermission(t *testing.T) {
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeDestination, Addr: net.IP{127, 0, 0, 1}, Sent: true}
	}}
	withFakeRuntime(t, pr, nil, nil)
	res, err := Trace(context.Background(), []string{"::1", "127.0.0.1"}, Options{
		MaxHops: 1, Queries: 1, Source: "127.0.0.1", Timeout: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(res[0].Err, ErrInvalidArg) || res[1].Err != nil {
		t.Fatalf("source mismatch results: %+v / %+v", res[0], res[1])
	}
	// Family failure from the runtime is reported per target.
	v6down := errors.New("v6 socket down")
	withFakeRuntime(t, pr, nil, func(f engine.Family) error {
		if f == engine.FamilyV6 {
			return v6down
		}
		return nil
	})
	res, err = Trace(context.Background(), []string{"::1", "127.0.0.1"}, Options{MaxHops: 1, Queries: 1, Timeout: 20 * time.Millisecond})
	if err != nil || !errors.Is(res[0].Err, v6down) || res[1].Err != nil {
		t.Fatalf("family error res=%+v err=%v", res, err)
	}
	withFakeRuntime(t, pr, nil, func(f engine.Family) error {
		return syscall.EPERM
	})
	res, err = Trace(context.Background(), []string{"127.0.0.1"}, Options{MaxHops: 1, Queries: 1, Timeout: 20 * time.Millisecond})
	if err != nil || !errors.Is(res[0].Err, ErrPermission) {
		t.Fatalf("permission family error res=%+v err=%v", res, err)
	}
	// Runtime open failure is a top-level error.
	openErr := errors.New("cannot open")
	withFakeRuntime(t, pr, openErr, nil)
	if _, err := Trace(context.Background(), []string{"127.0.0.1"}, Options{}); !errors.Is(err, openErr) {
		t.Fatalf("Trace open error = %v", err)
	}
	if _, err := TraceStream(context.Background(), []string{"127.0.0.1"}, Options{}); !errors.Is(err, openErr) {
		t.Fatalf("TraceStream open error = %v", err)
	}
	if _, err := MTR(context.Background(), []string{"127.0.0.1"}, MTROptions{}); !errors.Is(err, openErr) {
		t.Fatalf("MTR open error = %v", err)
	}
	if _, err := MTRStream(context.Background(), "127.0.0.1", MTROptions{}); !errors.Is(err, openErr) {
		t.Fatalf("MTRStream open error = %v", err)
	}
	if _, err := NewMTRMonitor(context.Background(), "127.0.0.1", MTROptions{}); !errors.Is(err, openErr) {
		t.Fatalf("NewMTRMonitor open error = %v", err)
	}
	// Trace cancellation is recorded per target.
	tr := withFakeRuntime(t, pr, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err = Trace(ctx, []string{"127.0.0.1"}, Options{MaxHops: 1, Queries: 1, Timeout: 20 * time.Millisecond})
	if err != nil || !errors.Is(res[0].Err, context.Canceled) || tr.closes.Load() != 1 {
		t.Fatalf("canceled Trace res=%+v err=%v closes=%d", res, err, tr.closes.Load())
	}
}

func TestTraceStreamWithFakeRuntime(t *testing.T) {
	pr := hopDestProber(2)
	tr := withFakeRuntime(t, pr, nil, nil)
	ch, err := TraceStream(context.Background(), []string{"127.0.0.1", "127.0.0.2"}, Options{
		MaxHops: 3, Queries: 2, Parallel: 4, Timeout: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	for ev := range ch {
		events = append(events, ev)
	}
	if tr.opens.Load() != 1 || tr.closes.Load() != 1 {
		t.Fatalf("runtime lifecycle = %d/%d", tr.opens.Load(), tr.closes.Load())
	}
	if len(events) == 0 || events[len(events)-1].Type != EventDone {
		t.Fatalf("last event = %+v", events)
	}
	var probes, hops int
	targetDone := make(map[string]*TraceResult)
	resolved := make(map[string]string)
	doneCount := 0
	for _, ev := range events {
		switch ev.Type {
		case EventTargetResolved:
			if ev.Target == "" || ev.Addr == nil {
				t.Fatalf("bad EventTargetResolved: %+v", ev)
			}
			resolved[ev.Target] = ev.Addr.String()
		case EventProbe:
			probes++
			if ev.Probe == nil || ev.Target == "" || ev.TTL == 0 {
				t.Fatalf("bad EventProbe: %+v", ev)
			}
		case EventHop:
			hops++
			if ev.Hop == nil || ev.Hop.TTL != ev.TTL {
				t.Fatalf("bad EventHop: %+v", ev)
			}
		case EventTargetDone:
			if ev.Result == nil || ev.Target == "" {
				t.Fatalf("bad EventTargetDone: %+v", ev)
			}
			if ev.Result.Err != ev.Err {
				t.Fatalf("TargetDone Err mismatch: %+v", ev)
			}
			targetDone[ev.Target] = ev.Result
		case EventDone:
			doneCount++
		}
	}
	if probes == 0 || hops == 0 || doneCount != 1 || len(targetDone) != 2 || len(resolved) != 2 {
		t.Fatalf("event summary probes=%d hops=%d done=%d targets=%d resolved=%d", probes, hops, doneCount, len(targetDone), len(resolved))
	}
	for _, target := range []string{"127.0.0.1", "127.0.0.2"} {
		r := targetDone[target]
		if r.Err != nil || r.Target != target || len(r.Hops) != 2 || len(r.Hops[0].Probes) != 2 {
			t.Fatalf("target %s result = %+v", target, r)
		}
		if resolved[target] != target {
			t.Fatalf("target %s resolved addr = %q", target, resolved[target])
		}
	}
}

func TestTraceStreamCancellationStopsWithoutDraining(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ch := make(chan Event, 1)
	if !sendTraceEvent(ctx, ch, Event{Type: EventDone}) {
		t.Fatal("canceled context should still deliver into available buffer space")
	}
	if sendTraceEvent(ctx, ch, Event{Type: EventProbe}) {
		t.Fatal("canceled context should abandon a blocked send into a full channel")
	}

	for _, tc := range []struct {
		name     string
		reliable bool
	}{
		{"TraceStream", false},
		{"TraceStreamReliable", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flood := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
				return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
			}}
			tr := withFakeRuntime(t, flood, nil, nil)
			streamCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			opt := Options{MaxHops: 80, Queries: 3, Parallel: 8, Timeout: time.Second}
			var ch <-chan Event
			var err error
			if tc.reliable {
				ch, err = TraceStreamReliable(streamCtx, []string{"127.0.0.1"}, opt)
			} else {
				ch, err = TraceStream(streamCtx, []string{"127.0.0.1"}, opt)
			}
			if err != nil {
				t.Fatal(err)
			}
			// Let the producer fill the 64-event buffer and block without a
			// consumer, then cancel and stop reading.
			time.Sleep(50 * time.Millisecond)
			cancel()
			deadline := time.Now().Add(2 * time.Second)
			for tr.closes.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if got := tr.closes.Load(); got != 1 {
				t.Fatalf("runtime closes = %d after cancellation; stream producer blocked", got)
			}
			drained := make(chan struct{})
			go func() {
				for range ch {
				}
				close(drained)
			}()
			select {
			case <-drained:
			case <-time.After(2 * time.Second):
				t.Fatal("event channel did not close after cancellation")
			}
		})
	}
}

func TestTraceStreamResolvedEventPrecedesProbes(t *testing.T) {
	withFakeRuntime(t, hopDestProber(1), nil, nil)
	ch, err := TraceStreamReliable(context.Background(), []string{"127.0.0.1"}, Options{
		MaxHops: 2, Queries: 2, Parallel: 2, Timeout: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	first := <-ch
	if first.Type != EventTargetResolved || first.Target != "127.0.0.1" ||
		first.Addr == nil || first.Addr.String() != "127.0.0.1" {
		t.Fatalf("first event = %+v, want resolved 127.0.0.1", first)
	}
	for range ch {
	}
}

func TestTraceStreamTargetErrorAndProgressDrop(t *testing.T) {
	// Target-level resolution error still delivers TargetDone and Done.
	withFakeRuntime(t, &fakeProber{}, nil, nil)
	ch, err := TraceStream(context.Background(), []string{"::1"}, Options{IPVersion: IPv4, MaxHops: 1, Queries: 1, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var gotTargetDone, gotDone, gotResolved bool
	for ev := range ch {
		if ev.Type == EventTargetResolved {
			gotResolved = true
		}
		if ev.Type == EventTargetDone {
			gotTargetDone = true
			if ev.Result == nil || !errors.Is(ev.Result.Err, ErrNoAddress) {
				t.Fatalf("TargetDone = %+v", ev)
			}
		}
		if ev.Type == EventDone {
			gotDone = true
		}
	}
	if !gotTargetDone || !gotDone || gotResolved {
		t.Fatalf("critical events for target error: targetDone=%v done=%v resolved=%v", gotTargetDone, gotDone, gotResolved)
	}

	// Flood of progress events: non-blocking progress sends drop when the
	// buffer fills, but critical events are still delivered once drained.
	flood := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	}}
	withFakeRuntime(t, flood, nil, nil)
	ch, err = TraceStream(context.Background(), []string{"127.0.0.1"}, Options{
		MaxHops: 40, Queries: 3, Parallel: 8, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // let producers fill the 64-slot buffer
	var progress, targetDone, done int
	for ev := range ch {
		switch ev.Type {
		case EventProbe, EventHop:
			progress++
		case EventTargetDone:
			targetDone++
			if ev.Result == nil || len(ev.Result.Hops) != 40 {
				t.Fatalf("flood result invalid: %+v", ev.Result)
			}
		case EventDone:
			done++
		}
	}
	if targetDone != 1 || done != 1 {
		t.Fatalf("critical events = targetDone %d done %d", targetDone, done)
	}
	if progress >= 160 || progress > 64 {
		t.Fatalf("progress events = %d; expected drops when buffer full", progress)
	}
}

func TestTraceStreamReliableDeliversAllProgress(t *testing.T) {
	flood := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
	}}
	withFakeRuntime(t, flood, nil, nil)
	ch, err := TraceStreamReliable(context.Background(), []string{"127.0.0.1"}, Options{
		MaxHops: 40, Queries: 3, Parallel: 8, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Let producers fill the buffer and block on progress sends before the
	// consumer starts draining.
	time.Sleep(50 * time.Millisecond)
	var probes, hops, targetDone, done int
	seenProbe := make(map[[2]int]bool)
	for ev := range ch {
		switch ev.Type {
		case EventProbe:
			probes++
			if ev.Probe == nil {
				t.Fatalf("nil probe in %+v", ev)
			}
			if ev.Query < 0 || ev.Query >= 3 {
				t.Fatalf("EventProbe query = %d, want 0..2", ev.Query)
			}
			key := [2]int{ev.TTL, ev.Query}
			if seenProbe[key] {
				t.Fatalf("duplicate EventProbe for TTL/query %v", key)
			}
			seenProbe[key] = true
		case EventHop:
			hops++
			if ev.Hop == nil || ev.Hop.TTL != ev.TTL {
				t.Fatalf("bad hop event %+v", ev)
			}
		case EventTargetDone:
			targetDone++
			if ev.Result == nil || len(ev.Result.Hops) != 40 {
				t.Fatalf("target result invalid: %+v", ev.Result)
			}
		case EventDone:
			done++
		}
	}
	if probes != 120 || hops != 40 || targetDone != 1 || done != 1 {
		t.Fatalf("events probes=%d hops=%d targetDone=%d done=%d", probes, hops, targetDone, done)
	}
	if len(seenProbe) != 120 {
		t.Fatalf("unique TTL/query probes = %d, want 120", len(seenProbe))
	}
}

func TestMTRPublicWithFakeRuntime(t *testing.T) {
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeHop, Addr: net.ParseIP("192.0.2.1"), RTT: time.Millisecond, Sent: true}
	}}
	// Make destination depend on TTL using a shared probe keyed by max deadline.
	// Instead use a fake that returns destination at TTL 2 for all targets.
	pr.fn = func(ctx context.Context, ttl int) probe.Result {
		if ttl == 2 {
			return probe.Result{Outcome: probe.OutcomeDestination, Addr: net.ParseIP("203.0.113.9"), RTT: 2 * time.Millisecond, Sent: true}
		}
		return probe.Result{Outcome: probe.OutcomeHop, Addr: net.ParseIP("192.0.2.1"), RTT: time.Millisecond, Sent: true}
	}
	tr := withFakeRuntime(t, pr, nil, nil)
	reports, err := MTR(context.Background(), []string{"::1", "127.0.0.1", "127.0.0.2"}, MTROptions{
		Options:  Options{IPVersion: IPv4, MaxHops: 4, Queries: 2, Parallel: 4, Timeout: 20 * time.Millisecond},
		Cycles:   2,
		Interval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tr.opens.Load() != 1 || tr.closes.Load() != 1 {
		t.Fatalf("runtime lifecycle = %d/%d", tr.opens.Load(), tr.closes.Load())
	}
	if len(reports) != 3 {
		t.Fatalf("reports = %d", len(reports))
	}
	if !errors.Is(reports[0].Err, ErrNoAddress) || reports[0].Target != "::1" || len(reports[0].Hops) != 0 {
		t.Fatalf("error report = %+v", reports[0])
	}
	for i, target := range []string{"127.0.0.1", "127.0.0.2"} {
		r := reports[i+1]
		if r.Target != target || r.Err != nil || r.Cycles != 2 || r.Protocol != ProtocolICMP || len(r.Hops) != 2 {
			t.Fatalf("report %d = %+v", i+1, r)
		}
		for _, h := range r.Hops {
			if h.Sent != 4 || h.Recv != 4 {
				t.Fatalf("hop stats = %+v", h)
			}
		}
		if r.Hops[0].Hosts[0] != "192.0.2.1" || r.Hops[1].Hosts[0] != "203.0.113.9" {
			t.Fatalf("hosts = %+v %+v", r.Hops[0].Hosts, r.Hops[1].Hosts)
		}
	}
	// Canceled before any cycle: partial report with cancellation error.
	withFakeRuntime(t, pr, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reports, err = MTR(ctx, []string{"127.0.0.1"}, MTROptions{Options: Options{MaxHops: 2, Queries: 1, Timeout: time.Second}, Cycles: 4})
	if err != nil || len(reports) != 1 || !errors.Is(reports[0].Err, context.Canceled) || reports[0].Cycles != 0 {
		t.Fatalf("canceled MTR reports=%+v err=%v", reports, err)
	}
	// Source mismatch target-level error.
	withFakeRuntime(t, pr, nil, nil)
	reports, err = MTR(context.Background(), []string{"::1"}, MTROptions{Options: Options{Source: "127.0.0.1", MaxHops: 1, Queries: 1, Timeout: time.Millisecond}, Cycles: 1, Interval: time.Millisecond})
	if err != nil || !errors.Is(reports[0].Err, ErrInvalidArg) {
		t.Fatalf("source mismatch MTR reports=%+v err=%v", reports, err)
	}
}

func TestMTRPublicFatalReceiverReadError(t *testing.T) {
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeError, Err: engine.ErrReadFailed, Sent: true}
	}}
	withFakeRuntime(t, pr, nil, nil)
	reports, err := MTR(context.Background(), []string{"127.0.0.1"}, MTROptions{
		Options:  Options{MaxHops: 2, Queries: 1, Timeout: time.Second},
		Cycles:   1,
		Interval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || !errors.Is(reports[0].Err, ErrReadFailed) ||
		!errors.Is(reports[0].Err, engine.ErrReadFailed) || reports[0].Cycles != 0 {
		t.Fatalf("fatal read MTR reports = %+v", reports)
	}
}

func TestMTRStreamPublicFakeRuntime(t *testing.T) {
	pr := hopDestProber(2)
	tr := withFakeRuntime(t, pr, nil, nil)
	ch, err := MTRStream(context.Background(), "127.0.0.1", MTROptions{
		Options:  Options{MaxHops: 3, Queries: 1, Parallel: 2, Timeout: 20 * time.Millisecond},
		Cycles:   2,
		Interval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var snaps []*MTRSnapshot
	for snap := range ch {
		snaps = append(snaps, snap)
	}
	if tr.closes.Load() != 1 {
		t.Fatalf("runtime closes = %d", tr.closes.Load())
	}
	if len(snaps) != 3 {
		t.Fatalf("snapshots = %d, want 2 cycles + final Done", len(snaps))
	}
	if snaps[0].Done || snaps[0].Cycle != 1 || snaps[0].Report == nil || snaps[0].Report.Cycles != 1 {
		t.Fatalf("snapshot0 = %+v", snaps[0])
	}
	if snaps[1].Done || snaps[1].Cycle != 2 || snaps[1].Report == nil || snaps[1].Report.Cycles != 2 {
		t.Fatalf("snapshot1 = %+v", snaps[1])
	}
	last := snaps[2]
	if !last.Done || last.Cycle != 2 || last.Err != nil || last.Report == nil || last.Report.Cycles != 2 {
		t.Fatalf("final snapshot = %+v", last)
	}
	// Snapshots are deep copies: mutating one does not affect another.
	if len(snaps[0].Report.Hops) != 2 || len(snaps[1].Report.Hops) != 2 {
		t.Fatalf("hop counts = %d/%d", len(snaps[0].Report.Hops), len(snaps[1].Report.Hops))
	}
	snaps[0].Report.Hops[0].Hosts[0] = "mutated"
	snaps[0].Report.Hops[0].Hostnames["x"] = "y"
	if snaps[1].Report.Hops[0].Hosts[0] == "mutated" || snaps[1].Report.Hops[0].Hostnames["x"] == "y" {
		t.Fatal("MTRStream snapshots share mutable state")
	}

	// Synchronous target preparation errors close the runtime.
	tr2 := withFakeRuntime(t, pr, nil, nil)
	if _, err := MTRStream(context.Background(), "::1", MTROptions{Options: Options{IPVersion: IPv4, MaxHops: 1, Queries: 1, Timeout: time.Second}}); !errors.Is(err, ErrNoAddress) {
		t.Fatalf("MTRStream target error = %v", err)
	}
	if tr2.opens.Load() != 1 || tr2.closes.Load() != 1 {
		t.Fatalf("MTRStream target error lifecycle = %d/%d", tr2.opens.Load(), tr2.closes.Load())
	}
	withFakeRuntime(t, pr, nil, nil)
	if _, err := NewMTRMonitor(context.Background(), "::1", MTROptions{Options: Options{IPVersion: IPv4, MaxHops: 1, Queries: 1, Timeout: time.Second}}); !errors.Is(err, ErrNoAddress) {
		t.Fatalf("NewMTRMonitor target error = %v", err)
	}

	// Cancellation delivers a final Done snapshot with context.Canceled.
	withFakeRuntime(t, hopDestProber(1), nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	ch, err = MTRStream(ctx, "127.0.0.1", MTROptions{
		Options:  Options{MaxHops: 1, Queries: 1, Timeout: 20 * time.Millisecond},
		Cycles:   0,
		Interval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	first := <-ch
	if first == nil || first.Done {
		t.Fatalf("first snapshot = %+v", first)
	}
	cancel()
	var lastSnap *MTRSnapshot
	for snap := range ch {
		lastSnap = snap
	}
	if lastSnap == nil || !lastSnap.Done || !errors.Is(lastSnap.Err, context.Canceled) {
		t.Fatalf("canceled final snapshot = %+v", lastSnap)
	}
}

func TestMTRMonitorControlsAndClose(t *testing.T) {
	pr := hopDestProber(1)
	tr := withFakeRuntime(t, pr, nil, nil)
	ctx := context.Background()
	mon, err := NewMTRMonitor(ctx, "127.0.0.1", MTROptions{
		Options:  Options{MaxHops: 1, Queries: 1, Timeout: 20 * time.Millisecond},
		Cycles:   0,
		Interval: 2 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if mon.Snapshots() == nil {
		t.Fatal("Snapshots returned nil")
	}
	mon.Pause()
	mon.Resume()
	mon.Reset()
	select {
	case snap, ok := <-mon.Snapshots():
		if !ok || snap == nil {
			t.Fatal("expected a snapshot from monitor")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("monitor produced no snapshots")
	}
	mon.Close()
	mon.Close() // idempotent
	// Drain until closed.
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-mon.Snapshots():
			if !ok {
				goto drained
			}
		case <-deadline:
			t.Fatal("monitor channel did not close")
		}
	}
drained:
	if tr.closes.Load() != 1 {
		t.Fatalf("runtime closes = %d", tr.closes.Load())
	}

	// Close must not hang when the snapshot buffer is full and nobody reads.
	withFakeRuntime(t, hopDestProber(1), nil, nil)
	mon2, err := NewMTRMonitor(ctx, "127.0.0.1", MTROptions{
		Options:  Options{MaxHops: 1, Queries: 1, Timeout: 20 * time.Millisecond},
		Cycles:   0,
		Interval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond) // fill the buffer and block producer
	closed := make(chan struct{})
	go func() {
		mon2.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close hung with full snapshot buffer")
	}
	for range mon2.Snapshots() {
		// drain any buffered snapshots
	}

	// Helpers that do not require a running monitor.
	var nilMon *MTRMonitor
	nilMon.Close()
	empty := &MTRMonitor{}
	empty.Pause()
	empty.Resume()
	empty.Reset()
	empty.sendControl(0)
}

func TestRealOpenRuntimeEitherOpensOrFailsCleanly(t *testing.T) {
	opt, err := normalizeTraceOptions(Options{})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := realOpenRuntime(opt)
	if err != nil {
		// A non-privileged test runner is expected to fail with a permission
		// error; other failures are logged for diagnostic visibility.
		t.Logf("real engine unavailable in this environment: %v", err)
		return
	}
	rt.close()
}

func waitSnapshot(t *testing.T, ch <-chan *MTRSnapshot, timeout time.Duration) *MTRSnapshot {
	t.Helper()
	select {
	case snap, ok := <-ch:
		if !ok {
			t.Fatal("snapshot channel closed unexpectedly")
		}
		return snap
	case <-time.After(timeout):
		t.Fatal("timed out waiting for snapshot")
		return nil
	}
}

func TestMTRMonitorPauseResumeResetEndToEnd(t *testing.T) {
	var probes atomic.Int32
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		probes.Add(1)
		return probe.Result{Outcome: probe.OutcomeDestination, Addr: net.IP{127, 0, 0, 1}, RTT: time.Millisecond, Sent: true}
	}}
	withFakeRuntime(t, pr, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mon, err := NewMTRMonitor(ctx, "127.0.0.1", MTROptions{
		Options:  Options{MaxHops: 1, Queries: 1, Timeout: 20 * time.Millisecond},
		Cycles:   0,
		Interval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mon.Close()
	first := waitSnapshot(t, mon.Snapshots(), time.Second)
	if first.Done || first.Report == nil || first.Report.Cycles < 1 {
		t.Fatalf("first snapshot = %+v", first)
	}

	// Pause: wait for the control to take effect, drain any pre-pause
	// snapshots, then verify sampling is idle.
	mon.Pause()
	time.Sleep(30 * time.Millisecond)
	for {
		select {
		case <-mon.Snapshots():
			continue
		default:
		}
		break
	}
	time.Sleep(20 * time.Millisecond)
	select {
	case snap := <-mon.Snapshots():
		t.Fatalf("snapshot arrived while paused: %+v", snap)
	default:
	}
	pausedProbes := probes.Load()

	// Resume: sampling continues and accumulates (no reset).
	mon.Resume()
	next := waitSnapshot(t, mon.Snapshots(), time.Second)
	if next.Done || next.Report == nil || next.Report.Cycles < 2 {
		t.Fatalf("snapshot after resume = %+v", next)
	}
	if probes.Load() <= pausedProbes {
		t.Fatal("no probes ran after resume")
	}

	// Reset: statistics restart from cycle 1 with fresh Sent counts.
	mon.Reset()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case snap, ok := <-mon.Snapshots():
			if !ok {
				t.Fatal("channel closed before reset snapshot")
			}
			if snap.Report != nil && !snap.Done && snap.Cycle == 1 && len(snap.Report.Hops) == 1 && snap.Report.Hops[0].Sent == 1 && snap.Report.Cycles == 1 {
				goto resetSeen
			}
		case <-deadline:
			t.Fatal("did not observe fresh cycle 1 snapshot after reset")
		}
	}
resetSeen:
	mon.Close()
}

func TestEmptyTargetsDoNotOpenRuntime(t *testing.T) {
	// Any attempt to open the runtime would fail and be counted.
	tr := withFakeRuntime(t, &fakeProber{}, errors.New("runtime must not open"), nil)

	res, err := Trace(context.Background(), nil, Options{})
	if err != nil || res == nil || len(res) != 0 {
		t.Fatalf("Trace(empty) = %#v, %v", res, err)
	}
	if tr.opens.Load() != 0 {
		t.Fatalf("Trace(empty) opened runtime %d times", tr.opens.Load())
	}
	// Empty list still validates options.
	if _, err := Trace(context.Background(), []string{}, Options{Protocol: Protocol(99)}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("Trace(empty, invalid opt) err = %v", err)
	}

	// Canceled context with no targets is still an empty no-op.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res, err := Trace(ctx, []string{}, Options{}); err != nil || res == nil || len(res) != 0 {
		t.Fatalf("Trace(canceled, empty) = %#v, %v", res, err)
	}

	ch, err := TraceStream(context.Background(), nil, Options{})
	if err != nil {
		t.Fatalf("TraceStream(empty) error: %v", err)
	}
	var events []Event
	for ev := range ch {
		events = append(events, ev)
	}
	if len(events) != 1 || events[0].Type != EventDone {
		t.Fatalf("TraceStream(empty) events = %+v, want single EventDone", events)
	}
	if tr.opens.Load() != 0 {
		t.Fatalf("TraceStream(empty) opened runtime %d times", tr.opens.Load())
	}
	if _, err := TraceStream(context.Background(), []string{}, Options{PayloadSize: 1}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("TraceStream(empty, invalid opt) err = %v", err)
	}

	reports, err := MTR(context.Background(), nil, MTROptions{})
	if err != nil || reports == nil || len(reports) != 0 {
		t.Fatalf("MTR(empty) = %#v, %v", reports, err)
	}
	if tr.opens.Load() != 0 {
		t.Fatalf("MTR(empty) opened runtime %d times", tr.opens.Load())
	}
	if _, err := MTR(context.Background(), []string{}, MTROptions{Cycles: -1}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("MTR(empty, invalid opt) err = %v", err)
	}
}

func TestMTRMonitorControlQueueDoesNotDrop(t *testing.T) {
	m := &MTRMonitor{
		control:      make(chan mtr.Control, 1),
		controlReady: make(chan struct{}, 1),
		done:         make(chan struct{}),
	}
	m.controlWG.Add(1)
	go func() {
		defer m.controlWG.Done()
		m.pumpControls()
	}()
	const n = 64
	want := make([]mtr.Control, n)
	for i := 0; i < n; i++ {
		want[i] = mtr.Control(i % 3)
		m.sendControl(want[i])
	}
	deadline := time.After(2 * time.Second)
	for i := 0; i < n; i++ {
		select {
		case got, ok := <-m.control:
			if !ok {
				t.Fatalf("control channel closed after %d/%d messages", i, n)
			}
			if got != want[i] {
				t.Fatalf("control[%d] = %v, want %v", i, got, want[i])
			}
		case <-deadline:
			t.Fatalf("timed out waiting for control %d (messages dropped)", i)
		}
	}
	// After shutdown, queueing is a no-op and the pump exits cleanly.
	close(m.done)
	m.controlWG.Wait()
	if _, ok := <-m.control; ok {
		t.Fatal("control channel should be closed after pump shutdown")
	}
	m.sendControl(mtr.ControlPause)
	if c, ok := <-m.control; ok {
		t.Fatalf("sendControl delivered %v after shutdown", c)
	}
	m.controlMu.Lock()
	pending := len(m.pendingControls)
	m.controlMu.Unlock()
	if pending != 0 {
		t.Fatalf("sendControl queued %d commands after shutdown", pending)
	}
}

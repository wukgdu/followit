package followit

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/probe"
)

func TestNormalizePingOptions(t *testing.T) {
	opt, err := normalizePingOptions(PingOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if opt.Count != 0 || opt.Interval != time.Second || opt.Timeout != 3*time.Second ||
		opt.MaxInFlight != 32 || opt.IPVersion != IPAny || opt.PayloadSize != 56 || opt.Source != "" || opt.Sequential {
		t.Fatalf("defaults = %+v", opt)
	}
	exp, err := normalizePingOptions(PingOptions{
		Count: 3, Interval: 250 * time.Millisecond, Timeout: 500 * time.Millisecond,
		MaxInFlight: 7, IPVersion: IPv6, PayloadSize: 12, Source: "::1", Sequential: true,
	})
	if err != nil || exp.Count != 3 || exp.Interval != 250*time.Millisecond ||
		exp.Timeout != 500*time.Millisecond || exp.MaxInFlight != 7 || exp.IPVersion != IPv6 ||
		exp.PayloadSize != 12 || exp.Source != "::1" || !exp.Sequential {
		t.Fatalf("explicit = %+v, %v", exp, err)
	}
	for _, bad := range []PingOptions{
		{Count: -1},
		{Interval: -time.Second},
		{Interval: time.Microsecond},
		{MaxInFlight: -1},
		{Timeout: -time.Second},
		{PayloadSize: -1},
		{PayloadSize: 7},
		{IPVersion: IPVersion(9)},
		{Source: "not-an-ip"},
		{Source: "127.0.0.1", IPVersion: IPv6},
	} {
		if _, err := normalizePingOptions(bad); !errors.Is(err, ErrInvalidArg) {
			t.Fatalf("normalizePingOptions(%+v) err = %v", bad, err)
		}
	}
}

func TestPingMaxInFlightBackpressure(t *testing.T) {
	const count = 6
	var active, maxActive atomic.Int32
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		active.Add(-1)
		return probe.Result{
			Outcome: probe.OutcomeDestination,
			Addr:    net.ParseIP("127.0.0.1"),
			RTT:     time.Millisecond,
			Sent:    true,
		}
	}}
	withFakeRuntime(t, pr, nil, nil)
	var mu sync.Mutex
	seqs := make(map[int]bool)
	res, err := Ping(context.Background(), "127.0.0.1", PingOptions{
		Count:       count,
		Interval:    time.Millisecond,
		Timeout:     time.Second,
		MaxInFlight: 2,
		OnReply: func(reply PingReply) {
			mu.Lock()
			seqs[reply.Seq] = true
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Err != nil || res.Sent != count || res.Received != count || res.LossPct != 0 {
		t.Fatalf("backpressure result = %+v", res)
	}
	if got := maxActive.Load(); got > 2 || got < 2 {
		t.Fatalf("max active probes = %d, want cap 2 reached without exceeding it", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seqs) != count {
		t.Fatalf("reply sequences = %v, want %d unique", seqs, count)
	}
	for seq := 1; seq <= count; seq++ {
		if !seqs[seq] {
			t.Fatalf("missing reply seq %d in %v", seq, seqs)
		}
	}
}

func TestPingFatalReceiverReadErrorStops(t *testing.T) {
	var calls, replies atomic.Int32
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		calls.Add(1)
		return probe.Result{Outcome: probe.OutcomeError, Err: ErrReadFailed, Sent: true}
	}}
	withFakeRuntime(t, pr, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	res, err := Ping(ctx, "127.0.0.1", PingOptions{
		Count:    0, // continuous mode must still abort on a fatal receiver error
		Interval: time.Hour,
		Timeout:  time.Second,
		OnReply: func(reply PingReply) {
			replies.Add(1)
			if !errors.Is(reply.Err, ErrReadFailed) {
				t.Errorf("reply error = %v, want ErrReadFailed", reply.Err)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(res.Err, ErrReadFailed) {
		t.Fatalf("PingResult.Err = %v, want ErrReadFailed", res.Err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("fatal Ping took %v to stop", elapsed)
	}
	if res.Sent != 1 || res.Received != 0 || calls.Load() != 1 || replies.Load() != 1 {
		t.Fatalf("fatal Ping stats = %+v calls=%d replies=%d", res, calls.Load(), replies.Load())
	}
}

func TestPingFatalAfterReplyPropagatesResultError(t *testing.T) {
	var calls atomic.Int32
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		if calls.Add(1) == 1 {
			return probe.Result{
				Outcome: probe.OutcomeDestination,
				Addr:    net.ParseIP("127.0.0.1"),
				RTT:     time.Millisecond,
				Sent:    true,
			}
		}
		return probe.Result{Outcome: probe.OutcomeError, Err: ErrReadFailed, Sent: true}
	}}
	withFakeRuntime(t, pr, nil, nil)
	res, err := Ping(context.Background(), "127.0.0.1", PingOptions{
		Count:    2,
		Interval: time.Millisecond,
		Timeout:  time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(res.Err, ErrReadFailed) || res.Sent != 2 || res.Received != 1 {
		t.Fatalf("partial fatal Ping result = %+v, want Received=1 with ErrReadFailed", res)
	}
}

func TestPingSequentialWaitsForCompletion(t *testing.T) {
	var active, maxActive, calls atomic.Int32
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		calls.Add(1)
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		active.Add(-1)
		return probe.Result{
			Outcome: probe.OutcomeDestination,
			Addr:    net.ParseIP("127.0.0.1"),
			RTT:     time.Millisecond,
			Sent:    true,
		}
	}}
	withFakeRuntime(t, pr, nil, nil)
	var mu sync.Mutex
	var order []int
	res, err := Ping(context.Background(), "127.0.0.1", PingOptions{
		Count:      3,
		Interval:   time.Millisecond,
		Timeout:    time.Second,
		Sequential: true,
		OnReply: func(reply PingReply) {
			mu.Lock()
			order = append(order, reply.Seq)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 3 || res.Received != 3 || res.LossPct != 0 {
		t.Fatalf("sequential result = %+v", res)
	}
	if calls.Load() != 3 || maxActive.Load() != 1 {
		t.Fatalf("sequential calls=%d max active=%d, want 3/1", calls.Load(), maxActive.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 3 || order[0] != 1 || order[1] != 2 || order[2] != 3 {
		t.Fatalf("sequential reply order = %v", order)
	}
}

func TestPingFakeRuntimeCountStatsAndCallbacks(t *testing.T) {
	var calls atomic.Int32
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		if ttl != pingTTL {
			return probe.Result{Outcome: probe.OutcomeError, Err: errors.New("unexpected TTL")}
		}
		if calls.Add(1) == 2 {
			return probe.Result{Outcome: probe.OutcomeTimeout, Sent: true}
		}
		return probe.Result{
			Outcome: probe.OutcomeDestination,
			Addr:    net.ParseIP("127.0.0.1"),
			RTT:     2 * time.Millisecond,
			TTL:     58,
			Sent:    true,
		}
	}}
	tr := withFakeRuntime(t, pr, nil, nil)
	var mu sync.Mutex
	var replies []PingReply
	resolved := 0
	var resolvedAddr net.IP
	res, err := Ping(context.Background(), "127.0.0.1", PingOptions{
		Count:    3,
		Interval: time.Millisecond,
		Timeout:  time.Second,
		OnResolved: func(addr net.IP) {
			resolved++
			resolvedAddr = addr
		},
		OnReply: func(reply PingReply) {
			if resolved != 1 {
				t.Errorf("OnReply called with resolved=%d", resolved)
			}
			mu.Lock()
			replies = append(replies, reply)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Err != nil || res.Target != "127.0.0.1" || res.Addr == nil || res.Addr.String() != "127.0.0.1" {
		t.Fatalf("result = %+v", res)
	}
	if res.PayloadSize != 56 || res.Sent != 3 || res.Received != 2 || res.LossPct < 33 || res.LossPct > 34 {
		t.Fatalf("stats = %+v", res)
	}
	if res.Min != 2*time.Millisecond || res.Max != 2*time.Millisecond || res.Avg != 2*time.Millisecond {
		t.Fatalf("rtt stats = %+v", res)
	}
	if res.Started.IsZero() || res.Finished.Before(res.Started) {
		t.Fatalf("timestamps = %+v / %+v", res.Started, res.Finished)
	}
	if resolved != 1 || resolvedAddr == nil || resolvedAddr.String() != "127.0.0.1" {
		t.Fatalf("OnResolved calls/addr = %d/%v", resolved, resolvedAddr)
	}
	if tr.opens.Load() != 1 || tr.closes.Load() != 1 {
		t.Fatalf("runtime open/close = %d/%d", tr.opens.Load(), tr.closes.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(replies) != 3 {
		t.Fatalf("replies = %+v", replies)
	}
	seqs := make(map[int]bool)
	timeouts := 0
	for _, reply := range replies {
		seqs[reply.Seq] = true
		if reply.Status == StatusTimeout {
			timeouts++
		} else if reply.Status != StatusDestination || reply.Addr == nil || reply.Addr.String() != "127.0.0.1" || reply.TTL != 58 {
			t.Fatalf("reply = %+v", reply)
		}
	}
	if len(seqs) != 3 || !seqs[1] || !seqs[2] || !seqs[3] || timeouts != 1 {
		t.Fatalf("reply sequences/timeouts = %v/%d", seqs, timeouts)
	}
}

func TestPingFakeRuntimeCancelAndTargetErrors(t *testing.T) {
	pr := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{
			Outcome: probe.OutcomeDestination,
			Addr:    net.ParseIP("127.0.0.1"),
			RTT:     time.Millisecond,
			Sent:    true,
		}
	}}
	// Canceling from OnReply stops the continuous run promptly with partial stats.
	tr := withFakeRuntime(t, pr, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	var replies atomic.Int32
	res, err := Ping(ctx, "127.0.0.1", PingOptions{
		Interval: time.Hour,
		OnReply: func(PingReply) {
			replies.Add(1)
			cancel()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(res.Err, context.Canceled) || res.Sent != 1 || res.Received != 1 || replies.Load() != 1 {
		t.Fatalf("canceled result = %+v, replies=%d", res, replies.Load())
	}
	if tr.closes.Load() != 1 {
		t.Fatalf("runtime closes = %d", tr.closes.Load())
	}

	// Resolution error is reported in the result without opening probes.
	withFakeRuntime(t, pr, nil, nil)
	res, err = Ping(context.Background(), "::1", PingOptions{IPVersion: IPv4, Count: 1})
	if err != nil || res == nil || !errors.Is(res.Err, ErrNoAddress) || res.Sent != 0 {
		t.Fatalf("resolution error result = %+v, err=%v", res, err)
	}
	// Empty target is rejected without opening a runtime.
	res, err = Ping(context.Background(), "", PingOptions{})
	if err != nil || res == nil || !errors.Is(res.Err, ErrNoAddress) {
		t.Fatalf("empty target result = %+v, err=%v", res, err)
	}
	// Runtime initialization errors are returned directly.
	openErr := errors.New("open failed")
	withFakeRuntime(t, pr, openErr, nil)
	if res, err := Ping(context.Background(), "127.0.0.1", PingOptions{Count: 1}); res != nil || !errors.Is(err, openErr) {
		t.Fatalf("open error res=%+v err=%v", res, err)
	}
}

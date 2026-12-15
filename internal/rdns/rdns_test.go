package rdns

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestLookupCacheAndNegativeCache(t *testing.T) {
	clk := &testClock{t: time.Unix(100, 0)}
	var calls atomic.Int32
	r := New(Options{
		TTL:         time.Minute,
		NegativeTTL: 10 * time.Second,
		Now:         clk.now,
		Lookup: func(ctx context.Context, addr string) ([]string, error) {
			calls.Add(1)
			if addr == "1.1.1.1" {
				return []string{"one.one.one.one."}, nil
			}
			return nil, errors.New("no ptr")
		},
	})
	if got := r.Lookup(context.Background(), ""); got != "" {
		t.Fatalf("empty addr = %q", got)
	}
	if got := r.Lookup(context.Background(), "1.1.1.1"); got != "one.one.one.one" {
		t.Fatalf("lookup = %q", got)
	}
	if got := r.Lookup(context.Background(), "1.1.1.1"); got != "one.one.one.one" {
		t.Fatalf("cached lookup = %q", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
	// Failure returns empty and is negatively cached for NegativeTTL.
	if got := r.Lookup(context.Background(), "2.2.2.2"); got != "" {
		t.Fatalf("failed lookup = %q", got)
	}
	if got := r.Lookup(context.Background(), "2.2.2.2"); got != "" {
		t.Fatalf("failed cached lookup = %q", got)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after negative cache = %d, want 2", calls.Load())
	}
	clk.advance(11 * time.Second)
	_ = r.Lookup(context.Background(), "2.2.2.2")
	if calls.Load() != 3 {
		t.Fatalf("calls after expiry = %d, want 3", calls.Load())
	}
	// Positive cache expires after TTL too.
	clk.advance(time.Minute)
	_ = r.Lookup(context.Background(), "1.1.1.1")
	if calls.Load() != 4 {
		t.Fatalf("calls after positive expiry = %d, want 4", calls.Load())
	}
}

func TestLookupSingleflight(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var calls atomic.Int32
	r := New(Options{
		Lookup: func(ctx context.Context, addr string) ([]string, error) {
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return []string{"shared.example."}, nil
		},
	})
	const n = 16
	var wg sync.WaitGroup
	results := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = r.Lookup(context.Background(), "9.9.9.9")
		}(i)
	}
	<-started
	// Give other goroutines time to join the inflight call.
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("lookup calls = %d, want 1", calls.Load())
	}
	for i, got := range results {
		if got != "shared.example" {
			t.Fatalf("result %d = %q", i, got)
		}
	}
}

func TestLookupTimeoutAndCancel(t *testing.T) {
	blocking := func(ctx context.Context, addr string) ([]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r := New(Options{Timeout: 30 * time.Millisecond, Lookup: blocking})
	start := time.Now()
	if got := r.Lookup(context.Background(), "3.3.3.3"); got != "" {
		t.Fatalf("timeout lookup = %q", got)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout lookup took too long: %v", elapsed)
	}
	// A canceled context returns empty promptly and does not block.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	if got := r.Lookup(ctx, "4.4.4.4"); got != "" {
		t.Fatalf("canceled lookup = %q", got)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("canceled lookup took too long: %v", elapsed)
	}
}

func TestLookupWaiterCancellationDoesNotCancelSharedCall(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var calls atomic.Int32
	r := New(Options{
		Lookup: func(ctx context.Context, addr string) ([]string, error) {
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
				return []string{"ok.example."}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	})
	firstDone := make(chan string, 1)
	go func() { firstDone <- r.Lookup(context.Background(), "5.5.5.5") }()
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	secondDone := make(chan string, 1)
	go func() { secondDone <- r.Lookup(ctx, "5.5.5.5") }()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case got := <-secondDone:
		if got != "" {
			t.Fatalf("canceled waiter = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled waiter blocked")
	}
	close(release)
	if got := <-firstDone; got != "ok.example" {
		t.Fatalf("first call = %q", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestLookupCanceledFirstCallerDoesNotCache(t *testing.T) {
	var calls atomic.Int32
	started := make(chan struct{}, 1)
	r := New(Options{
		Timeout: time.Second,
		Lookup: func(ctx context.Context, addr string) ([]string, error) {
			n := calls.Add(1)
			if n > 1 {
				return []string{"recovered.example."}, nil
			}
			select {
			case started <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan string, 1)
	go func() { done <- r.Lookup(ctx, "6.6.6.6") }()
	<-started
	cancel()
	if got := <-done; got != "" {
		t.Fatalf("canceled first call = %q", got)
	}
	// Wait for the background query goroutine to clean up.
	deadline := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		n := len(r.inflight)
		r.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inflight entry leaked")
		}
		time.Sleep(time.Millisecond)
	}
	// Next call is not served from a negative cache entry, so it performs a
	// fresh lookup and succeeds.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	_ = r.Lookup(ctx2, "6.6.6.6")
	if calls.Load() != 1 {
		t.Fatalf("canceled lookup spawned a query: calls = %d", calls.Load())
	}
	if got := r.Lookup(context.Background(), "6.6.6.6"); got != "recovered.example" {
		t.Fatalf("lookup after cancellation = %q", got)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after recovery = %d, want 2", calls.Load())
	}
}

func TestResolverDefaults(t *testing.T) {
	r := New(Options{})
	if r.timeout <= 0 || r.ttl <= 0 || r.negativeTTL <= 0 || r.lookup == nil || r.now == nil {
		t.Fatal("defaults not populated")
	}
}

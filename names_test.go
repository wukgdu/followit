package followit

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/rdns"
)

func newTestNames(ctx context.Context, lookup func(context.Context, string) ([]string, error), timeout time.Duration) *nameResolver {
	rctx, cancel := context.WithCancel(ctx)
	n := &nameResolver{
		res:    rdns.New(rdns.Options{Lookup: lookup, Timeout: timeout}),
		ctx:    rctx,
		cancel: cancel,
		names:  make(map[string]string),
		waits:  make(map[string]chan struct{}),
	}
	return n
}

func TestNameResolverDisabled(t *testing.T) {
	n := newNameResolver(context.Background(), false)
	if n.Enabled() {
		t.Fatal("disabled resolver should not be enabled")
	}
	if got := n.Trigger(net.ParseIP("8.8.8.8")); got != "" {
		t.Fatalf("disabled Trigger = %q", got)
	}
	n.WaitFor(context.Background(), []string{"8.8.8.8"})
	if n.Name(net.ParseIP("8.8.8.8")) != "" || n.NameString("8.8.8.8") != "" {
		t.Fatal("disabled Name should be empty")
	}
	if hostKey(nil) != "" || hostKey(net.IP{1, 2}) != "" {
		t.Fatal("invalid hostKey should be empty")
	}
	n.Close()
	var nilResolver *nameResolver
	nilResolver.Close()
	if nilResolver.Enabled() {
		t.Fatal("nil resolver Enabled")
	}
}

func TestNameResolverAsyncCacheAndWait(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var calls atomic.Int32
	lookup := func(ctx context.Context, addr string) ([]string, error) {
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		if addr == "8.8.8.8" {
			return []string{"dns.google.example."}, nil
		}
		return nil, context.DeadlineExceeded
	}
	n := newTestNames(context.Background(), lookup, time.Second)
	defer n.Close()
	ip := net.ParseIP("8.8.8.8")
	// Trigger itself must return immediately, without waiting for DNS.
	start := time.Now()
	if got := n.Trigger(ip); got != "" {
		t.Fatalf("first Trigger = %q", got)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Fatal("Trigger blocked")
	}
	<-started
	// Duplicate triggers coalesce into a single lookup.
	if got := n.Trigger(ip); got != "" {
		t.Fatalf("second Trigger = %q", got)
	}
	// Waiting for another IP that was never triggered does not block.
	n.WaitFor(context.Background(), []string{"5.5.5.5"})
	// Canceled wait returns promptly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n.WaitFor(ctx, []string{"8.8.8.8"})
	close(release)
	n.WaitFor(context.Background(), []string{"8.8.8.8", "8.8.8.8"})
	if calls.Load() != 1 {
		t.Fatalf("lookup calls = %d, want 1", calls.Load())
	}
	if got := n.Name(ip); got != "dns.google.example" {
		t.Fatalf("Name = %q", got)
	}
	if got := n.NameString("8.8.8.8"); got != "dns.google.example" {
		t.Fatalf("NameString = %q", got)
	}
	if got := n.Trigger(ip); got != "dns.google.example" {
		t.Fatalf("cached Trigger = %q", got)
	}
	if got := n.Name(net.ParseIP("2.2.2.2")); got != "" {
		t.Fatalf("unknown Name = %q", got)
	}
	if got := n.Name(nil); got != "" {
		t.Fatalf("nil Name = %q", got)
	}
	if normalizeHostString("2001:0db8::1") != "2001:db8::1" || normalizeHostString("not-ip") != "not-ip" {
		t.Fatal("normalizeHostString mismatch")
	}
}

func TestNameResolverConcurrentTriggersCoalesce(t *testing.T) {
	var calls atomic.Int32
	n := newTestNames(context.Background(), func(ctx context.Context, addr string) ([]string, error) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return []string{"host.example."}, nil
	}, time.Second)
	defer n.Close()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.Trigger(net.ParseIP("9.9.9.9"))
		}()
	}
	wg.Wait()
	n.WaitFor(context.Background(), []string{"9.9.9.9"})
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
	if n.NameString("9.9.9.9") != "host.example" {
		t.Fatalf("name = %q", n.NameString("9.9.9.9"))
	}
}

func TestNewNameResolverEnabledWithoutTrigger(t *testing.T) {
	n := newNameResolver(context.Background(), true)
	if !n.Enabled() {
		t.Fatal("enabled resolver not enabled")
	}
	n.Close()
}

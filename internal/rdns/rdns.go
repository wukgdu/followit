// Package rdns implements optional, asynchronous reverse DNS lookups with an
// in-process cache and singleflight de-duplication. It is the only package in
// followit that performs name resolution for responders, and it is never used
// unless the caller explicitly enables ResolveRDNS.
package rdns

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

type cacheEntry struct {
	name  string
	until time.Time
}

type call struct {
	done     chan struct{}
	name     string
	cancel   context.CancelFunc
	refs     int // active waiters; guarded by Resolver.mu
	finished bool
}

// Options configures a Resolver. Zero values select sensible defaults.
type Options struct {
	Timeout     time.Duration
	TTL         time.Duration
	NegativeTTL time.Duration
	Lookup      func(ctx context.Context, addr string) ([]string, error) // test hook
	Now         func() time.Time                                         // test hook
}

// Resolver performs PTR lookups using the system resolver, caches results and
// merges concurrent queries for the same address.
type Resolver struct {
	timeout     time.Duration
	ttl         time.Duration
	negativeTTL time.Duration
	lookup      func(ctx context.Context, addr string) ([]string, error)
	now         func() time.Time

	mu       sync.Mutex
	cache    map[string]cacheEntry
	inflight map[string]*call
}

// New creates a Resolver.
func New(opt Options) *Resolver {
	r := &Resolver{
		timeout:     opt.Timeout,
		ttl:         opt.TTL,
		negativeTTL: opt.NegativeTTL,
		lookup:      opt.Lookup,
		now:         opt.Now,
		cache:       make(map[string]cacheEntry),
		inflight:    make(map[string]*call),
	}
	if r.timeout <= 0 {
		r.timeout = 2 * time.Second
	}
	if r.ttl <= 0 {
		r.ttl = 5 * time.Minute
	}
	if r.negativeTTL <= 0 {
		r.negativeTTL = 30 * time.Second
	}
	if r.lookup == nil {
		r.lookup = net.DefaultResolver.LookupAddr
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r
}

// Lookup returns the first PTR name for addr, or "" when resolution fails,
// times out or ctx is canceled. Concurrent lookups for the same address share
// a single underlying query bounded by the resolver Timeout. A waiter's context
// only controls how long that waiter waits: canceling one waiter, including the
// caller that started the query, neither cancels nor shortens the shared query
// while another waiter is still active. If all waiters leave, the underlying
// query is canceled and its result is not cached.
func (r *Resolver) Lookup(ctx context.Context, addr string) string {
	if addr == "" {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ""
	}
	r.mu.Lock()
	now := r.now()
	if e, ok := r.cache[addr]; ok {
		if now.Before(e.until) {
			name := e.name
			r.mu.Unlock()
			return name
		}
		delete(r.cache, addr)
	}
	if c, ok := r.inflight[addr]; ok {
		c.refs++
		r.mu.Unlock()
		return r.wait(ctx, addr, c)
	}
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.timeout)
	c := &call{done: make(chan struct{}), cancel: cancel, refs: 1}
	r.inflight[addr] = c
	r.mu.Unlock()

	go r.runLookup(qctx, addr, c)
	return r.wait(ctx, addr, c)
}

func (r *Resolver) wait(ctx context.Context, addr string, c *call) string {
	select {
	case <-c.done:
		return c.name
	case <-ctx.Done():
		r.releaseWaiter(addr, c)
		return ""
	}
}

func (r *Resolver) releaseWaiter(addr string, c *call) {
	r.mu.Lock()
	if c.finished {
		r.mu.Unlock()
		return
	}
	c.refs--
	var cancel context.CancelFunc
	if c.refs <= 0 {
		if r.inflight[addr] == c {
			delete(r.inflight, addr)
		}
		cancel = c.cancel
	}
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (r *Resolver) runLookup(qctx context.Context, addr string, c *call) {
	names, err := r.lookup(qctx, addr)
	name := ""
	if err == nil && len(names) > 0 {
		name = strings.TrimSuffix(names[0], ".")
	}
	canceled := qctx.Err() != nil
	r.mu.Lock()
	c.name = name
	c.finished = true
	if !canceled {
		ttl := r.ttl
		if name == "" {
			ttl = r.negativeTTL
		}
		r.cache[addr] = cacheEntry{name: name, until: r.now().Add(ttl)}
	}
	if r.inflight[addr] == c {
		delete(r.inflight, addr)
	}
	r.mu.Unlock()
	c.cancel()
	close(c.done)
}

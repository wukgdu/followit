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
	done chan struct{}
	name string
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
// a single underlying query. A canceling waiter does not cancel the shared
// query for other waiters unless the context that started it is canceled.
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
		r.mu.Unlock()
		select {
		case <-c.done:
			return c.name
		case <-ctx.Done():
			return ""
		}
	}
	qctx, cancel := context.WithTimeout(ctx, r.timeout)
	c := &call{done: make(chan struct{})}
	r.inflight[addr] = c
	r.mu.Unlock()

	go func() {
		defer cancel()
		names, err := r.lookup(qctx, addr)
		name := ""
		if err == nil && len(names) > 0 {
			name = strings.TrimSuffix(names[0], ".")
		}
		canceled := qctx.Err() != nil
		r.mu.Lock()
		c.name = name
		if !canceled {
			ttl := r.ttl
			if name == "" {
				ttl = r.negativeTTL
			}
			r.cache[addr] = cacheEntry{name: name, until: r.now().Add(ttl)}
		}
		delete(r.inflight, addr)
		r.mu.Unlock()
		close(c.done)
	}()

	select {
	case <-c.done:
		return c.name
	case <-ctx.Done():
		return ""
	}
}

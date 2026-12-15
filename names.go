package followit

import (
	"context"
	"net"
	"sync"

	"github.com/wukgdu/followit/internal/rdns"
)

// nameResolver wraps the optional rDNS resolver and starts each lookup
// asynchronously so probes are never blocked by DNS.
type nameResolver struct {
	res    *rdns.Resolver
	ctx    context.Context
	cancel context.CancelFunc

	mu    sync.Mutex
	names map[string]string
	waits map[string]chan struct{}
	wg    sync.WaitGroup
}

func newNameResolver(ctx context.Context, enabled bool) *nameResolver {
	n := &nameResolver{names: make(map[string]string), waits: make(map[string]chan struct{})}
	if !enabled {
		return n
	}
	rctx, cancel := context.WithCancel(ctx)
	n.res = rdns.New(rdns.Options{})
	n.ctx = rctx
	n.cancel = cancel
	return n
}

func (n *nameResolver) Enabled() bool { return n != nil && n.res != nil }

func hostKey(ip net.IP) string {
	norm := normalizeIP(ip)
	if norm == nil {
		return ""
	}
	return norm.String()
}

func normalizeHostString(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		if norm := normalizeIP(ip); norm != nil {
			return norm.String()
		}
	}
	return host
}

// Trigger starts a lookup for ip if one has not started yet and returns the
// cached name, if available. It never blocks.
func (n *nameResolver) Trigger(ip net.IP) string {
	if !n.Enabled() || ip == nil {
		return ""
	}
	key := hostKey(ip)
	if key == "" {
		return ""
	}
	n.mu.Lock()
	if name, ok := n.names[key]; ok {
		n.mu.Unlock()
		return name
	}
	if _, started := n.waits[key]; !started {
		ch := make(chan struct{})
		n.waits[key] = ch
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			name := n.res.Lookup(n.ctx, key)
			n.mu.Lock()
			n.names[key] = name
			n.mu.Unlock()
			close(ch)
		}()
	}
	n.mu.Unlock()
	return ""
}

// WaitFor waits until lookups for the given IP strings finish, or ctx is done.
func (n *nameResolver) WaitFor(ctx context.Context, hosts []string) {
	if !n.Enabled() || len(hosts) == 0 {
		return
	}
	var chans []chan struct{}
	seen := make(map[string]struct{})
	n.mu.Lock()
	for _, h := range hosts {
		key := normalizeHostString(h)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if ch, ok := n.waits[key]; ok {
			chans = append(chans, ch)
		}
	}
	n.mu.Unlock()
	for _, ch := range chans {
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

func (n *nameResolver) Name(ip net.IP) string {
	if !n.Enabled() {
		return ""
	}
	key := hostKey(ip)
	if key == "" {
		return ""
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.names[key]
}

func (n *nameResolver) NameString(host string) string {
	if !n.Enabled() {
		return ""
	}
	key := normalizeHostString(host)
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.names[key]
}

// Close cancels outstanding lookups and waits for their goroutines.
func (n *nameResolver) Close() {
	if n == nil || n.cancel == nil {
		return
	}
	n.cancel()
	n.wg.Wait()
}

package mtr

import (
	"math"
	"sort"
	"sync"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

// HopAccumulator collects per-TTL statistics across MTR cycles.
type HopAccumulator struct {
	mu        sync.Mutex
	ttl       int
	hosts     map[string]struct{}
	hostnames map[string]string
	mpls      map[string][]engine.MPLSStackEntry

	sent int
	recv int

	last    time.Duration
	best    time.Duration
	worst   time.Duration
	hasBest bool

	meanMs float64
	m2Ms   float64
}

// NewHopAccumulator creates an accumulator for ttl.
func NewHopAccumulator(ttl int) *HopAccumulator {
	return &HopAccumulator{
		ttl:       ttl,
		hosts:     make(map[string]struct{}),
		hostnames: make(map[string]string),
	}
}

func responded(res probe.Result) bool {
	if res.Addr == nil {
		return false
	}
	switch res.Outcome {
	case probe.OutcomeHop, probe.OutcomeDestination, probe.OutcomeUnreachable:
		return true
	default:
		return false
	}
}

// Add records the result of one probe. Only probes actually put on the wire
// (Sent=true) count toward Sent; only responses with a non-nil address count
// toward Recv and RTT statistics.
func (a *HopAccumulator) Add(res probe.Result) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !res.Sent {
		return
	}
	a.sent++
	if !responded(res) {
		return
	}
	a.recv++
	rtt := res.RTT
	if rtt < 0 {
		rtt = 0
	}
	if ip := res.Addr.String(); ip != "" {
		if _, ok := a.hosts[ip]; !ok {
			a.hosts[ip] = struct{}{}
		}
		if len(res.MPLS) > 0 {
			if a.mpls == nil {
				a.mpls = make(map[string][]engine.MPLSStackEntry)
			}
			stack := make([]engine.MPLSStackEntry, len(res.MPLS))
			copy(stack, res.MPLS)
			a.mpls[ip] = stack
		}
	}
	if !a.hasBest || rtt < a.best {
		a.best = rtt
	}
	if !a.hasBest || rtt > a.worst {
		a.worst = rtt
	}
	a.hasBest = true
	a.last = rtt

	// Welford's online algorithm in milliseconds for numerical stability.
	x := float64(rtt) / float64(time.Millisecond)
	n := float64(a.recv)
	delta := x - a.meanMs
	a.meanMs += delta / n
	delta2 := x - a.meanMs
	a.m2Ms += delta * delta2
}

// Snapshot returns an independent copy of the accumulated statistics.
func (a *HopAccumulator) Snapshot() HopStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	hosts := make([]string, 0, len(a.hosts))
	for h := range a.hosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	hostnames := make(map[string]string, len(a.hostnames))
	for k, v := range a.hostnames {
		hostnames[k] = v
	}
	var mpls map[string][]engine.MPLSStackEntry
	if len(a.mpls) > 0 {
		mpls = make(map[string][]engine.MPLSStackEntry, len(a.mpls))
		for ip, stack := range a.mpls {
			cp := make([]engine.MPLSStackEntry, len(stack))
			copy(cp, stack)
			mpls[ip] = cp
		}
	}
	st := HopStats{
		TTL:       a.ttl,
		Hosts:     hosts,
		Hostnames: hostnames,
		MPLS:      mpls,
		Sent:      a.sent,
		Recv:      a.recv,
		Last:      a.last,
		Best:      a.best,
		Worst:     a.worst,
	}
	if a.sent > 0 {
		st.LossPct = float64(a.sent-a.recv) / float64(a.sent) * 100
		if st.LossPct < 0 {
			st.LossPct = 0
		}
	}
	if a.recv > 0 {
		st.Avg = time.Duration(math.Round(a.meanMs * float64(time.Millisecond)))
		variance := a.m2Ms / float64(a.recv)
		if variance < 0 {
			variance = 0
		}
		st.StDev = time.Duration(math.Round(math.Sqrt(variance) * float64(time.Millisecond)))
	}
	return st
}

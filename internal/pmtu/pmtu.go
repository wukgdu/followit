// Package pmtu implements the path-MTU discovery algorithm used by the public
// PMTU API. It depends only on the internal probe result type and never
// imports the root followit package.
package pmtu

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

// EventType identifies a PMTU progress event.
type EventType int

const (
	EventProbe EventType = iota
	EventPhase
	EventDone
)

// Event is one internal PMTU progress event.
type Event struct {
	Type        EventType
	Target      string
	Size        int
	Kind        string
	ReportedMTU int
	Phase       string
	Result      *Result
	Err         error
}

// Hop is one per-hop PMTU observation.
type Hop struct {
	TTL  int
	Addr net.IP
	MTU  int
}

// Result is the internal PMTU result.
type Result struct {
	Target             string
	Addr               net.IP
	Protocol           probe.Kind
	MTU                int
	PayloadMTU         int
	ReportedMTU        int
	BottleneckTTL      int
	BottleneckAddr     net.IP
	Hops               []Hop
	BlackholeSuspected bool
	BlackholeTTL       int
	Started            time.Time
	Finished           time.Time
	Err                error
}

// Config controls one PMTU run.
type Config struct {
	Target     string
	Addr       net.IP
	Protocol   probe.Kind
	Family     engine.Family
	Port       int
	Timeout    time.Duration
	Retries    int
	MinSize    int
	MaxSize    int
	LocalMTU   int // optional local egress interface MTU (L3); 0 = unknown
	PerHop     bool
	Bottleneck bool
	FirstHop   int
	MaxHops    int
	Started    time.Time
	Probe      func(ctx context.Context, ttl int, payloadSize int) probe.Result
	OnEvent    func(Event)
}

type probeOutcome struct {
	kind        string
	reportedMTU int
	result      probe.Result
}

func notify(cfg *Config, ev Event) {
	if cfg.OnEvent != nil {
		cfg.OnEvent(ev)
	}
}

func resultKind(res probe.Result) probeOutcome {
	switch {
	case res.LocalEMSGSIZE:
		return probeOutcome{kind: "local_emsgsize", result: res}
	case res.Outcome == probe.OutcomeDestination:
		return probeOutcome{kind: "reached", result: res}
	case res.Outcome == probe.OutcomeUnreachable && res.NextHopMTU > 0:
		return probeOutcome{kind: "frag_needed", reportedMTU: res.NextHopMTU, result: res}
	case res.Outcome == probe.OutcomeHop:
		return probeOutcome{kind: "hop", result: res}
	case res.Outcome == probe.OutcomeTimeout:
		return probeOutcome{kind: "timeout", result: res}
	case res.Outcome == probe.OutcomeUnreachable:
		return probeOutcome{kind: "unreachable", result: res}
	default:
		return probeOutcome{kind: "error", result: res}
	}
}

func probeSize(ctx context.Context, cfg *Config, ttl, payloadSize int) (probeOutcome, bool) {
	attempts := cfg.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	var last probeOutcome
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return probeOutcome{kind: "error", result: probe.Result{Outcome: probe.OutcomeError, Err: err}}, false
		}
		res := cfg.Probe(ctx, ttl, payloadSize)
		out := resultKind(res)
		notify(cfg, Event{
			Type:        EventProbe,
			Target:      cfg.Target,
			Size:        payloadSize,
			Kind:        out.kind,
			ReportedMTU: out.reportedMTU,
		})
		last = out
		if out.kind != "timeout" && out.kind != "error" {
			return out, true
		}
	}
	return last, true
}

func effectiveMTU(fam engine.Family, mtu int) int {
	if fam == engine.FamilyV6 && mtu > 0 && mtu < 1280 {
		return 1280
	}
	return mtu
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// Run executes PMTU discovery.
func Run(ctx context.Context, cfg Config) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Started.IsZero() {
		cfg.Started = time.Now()
	}
	res := Result{
		Target:   cfg.Target,
		Addr:     append(net.IP(nil), cfg.Addr...),
		Protocol: cfg.Protocol,
		Started:  cfg.Started,
		Hops:     []Hop{},
	}
	finish := func(err error) Result {
		res.Finished = time.Now()
		res.Err = err
		notify(&cfg, Event{Type: EventDone, Target: cfg.Target, Result: &res, Err: err})
		return res
	}
	if cfg.Probe == nil {
		return finish(errors.New("followit: nil PMTU probe function"))
	}
	headers := probe.HeaderSize(cfg.Family, cfg.Protocol)
	lo := cfg.MinSize
	hi := cfg.MaxSize
	if hi < lo {
		hi = lo
	}
	// Use a known local egress MTU as an upper bound for both the binary
	// search and the per-hop walk: no probe above it can leave the host.
	localMTU := cfg.LocalMTU
	if localMTU > 0 && localMTU <= headers {
		localMTU = 0
	}
	if localMTU > 0 {
		if maxMTU := hi + headers; localMTU > maxMTU {
			localMTU = maxMTU
		}
		localPayload := localMTU - headers
		if localPayload < lo {
			localMTU = 0
		} else if localPayload < hi {
			hi = localPayload
		}
	}

	// Stage A: reachability with the minimum DF probe at fixed TTL 64.
	notify(&cfg, Event{Type: EventPhase, Target: cfg.Target, Phase: "reachability"})
	out, ok := probeSize(ctx, &cfg, 64, lo)
	if err := ctx.Err(); err != nil {
		return finish(err)
	}
	if !ok || out.kind != "reached" {
		msg := out.result.Err
		if msg == nil {
			msg = fmt.Errorf("PMTU reachability probe failed: %s", out.kind)
		}
		return finish(msg)
	}

	// Stage B: binary search for the largest reachable payload.
	notify(&cfg, Event{Type: EventPhase, Target: cfg.Target, Phase: "binary_search"})
	reported := 0
	blackhole := false
	for lo < hi {
		mid := (lo + hi + 1) / 2
		out, ok := probeSize(ctx, &cfg, 64, mid)
		if err := ctx.Err(); err != nil {
			return finish(err)
		}
		if !ok {
			return finish(out.result.Err)
		}
		switch out.kind {
		case "reached":
			lo = mid
		case "frag_needed":
			mtu := effectiveMTU(cfg.Family, out.reportedMTU)
			if mtu > reported {
				reported = mtu
			}
			cand := mtu - headers
			cand = clamp(cand, lo, hi)
			if cand >= mid {
				cand = mid - 1
			}
			if cand < lo {
				cand = lo
			}
			hi = cand
		case "local_emsgsize":
			hi = mid - 1
			if hi < lo {
				hi = lo
			}
		case "timeout":
			hi = mid - 1
			if hi < lo {
				hi = lo
			}
			blackhole = true
		default:
			hi = mid - 1
			if hi < lo {
				hi = lo
			}
		}
	}
	// Confirm the final known-good payload once more. Timeouts during the
	// search can shrink the upper bound in lossy paths; the confirmation probe
	// verifies the chosen lo and flags a newly observed timeout as a suspected
	// blackhole instead of silently trusting an unchecked value.
	confirm, ok := probeSize(ctx, &cfg, 64, lo)
	if err := ctx.Err(); err != nil {
		return finish(err)
	}
	if !ok {
		return finish(confirm.result.Err)
	}
	switch confirm.kind {
	case "reached":
	case "frag_needed":
		mtu := effectiveMTU(cfg.Family, confirm.reportedMTU)
		if mtu > reported {
			reported = mtu
		}
		if mtu > headers {
			cand := mtu - headers
			if cand < cfg.MinSize {
				cand = cfg.MinSize
			}
			if cand < lo {
				lo = cand
			}
		}
	case "timeout":
		blackhole = true
	}

	res.PayloadMTU = lo
	res.MTU = lo + headers
	res.ReportedMTU = reported
	res.BlackholeSuspected = blackhole
	res.Finished = time.Now()
	res.Err = nil

	// Stage C (bottleneck mode): use a fixed oversized probe just above the
	// path MTU to locate the hop that reports the smallest MTU.
	if !cfg.PerHop && cfg.Bottleneck {
		notify(&cfg, Event{Type: EventPhase, Target: cfg.Target, Phase: "bottleneck"})
		big := res.PayloadMTU + 1
		if big > cfg.MaxSize {
			big = cfg.MaxSize
		}
		if big < lo {
			big = lo
		}
		bottleneckMTU := 0
		stopPerHop := false
		for ttl := cfg.FirstHop; ttl <= cfg.MaxHops && !stopPerHop; ttl++ {
			out, ok := probeSize(ctx, &cfg, ttl, big)
			if err := ctx.Err(); err != nil {
				res.Err = err
				break
			}
			if !ok {
				break
			}
			if out.kind == "local_emsgsize" && big > res.PayloadMTU {
				big = res.PayloadMTU
				out, ok = probeSize(ctx, &cfg, ttl, big)
				if err := ctx.Err(); err != nil {
					res.Err = err
					break
				}
				if !ok {
					break
				}
			}
			hop := Hop{TTL: ttl}
			switch out.kind {
			case "frag_needed":
				mtu := effectiveMTU(cfg.Family, out.reportedMTU)
				hop.Addr = append(net.IP(nil), out.result.Addr...)
				hop.MTU = mtu
				if mtu > 0 && (bottleneckMTU == 0 || mtu < bottleneckMTU) {
					bottleneckMTU = mtu
					res.BottleneckTTL = ttl
					res.BottleneckAddr = cloneIP(out.result.Addr)
				}
			case "hop", "reached":
				hop.Addr = append(net.IP(nil), out.result.Addr...)
			case "timeout":
				if res.BlackholeTTL == 0 {
					res.BlackholeTTL = ttl
				}
			case "local_emsgsize":
				res.Hops = append(res.Hops, hop)
				stopPerHop = true
			}
			if stopPerHop {
				continue
			}
			res.Hops = append(res.Hops, hop)
			if out.kind == "reached" {
				break
			}
		}
	}
	// Stage C: walk TTL-by-TTL using the currently known PMTU. Start from the
	// local egress interface MTU when known so the first hops can show the
	// local value before a smaller bottleneck MTU is discovered; otherwise
	// probe one byte above the end-to-end path payload. When a hop reports a
	// smaller MTU, update the result's path MTU/payload, reduce the probe size
	// and retry the current TTL before continuing.
	if cfg.PerHop {
		notify(&cfg, Event{Type: EventPhase, Target: cfg.Target, Phase: "per_hop"})
		currentMTU := res.MTU
		probePayload := res.PayloadMTU + 1
		if probePayload > cfg.MaxSize {
			probePayload = cfg.MaxSize
		}
		if probePayload < res.PayloadMTU {
			probePayload = res.PayloadMTU
		}
		if localMTU > 0 && localMTU >= res.MTU {
			currentMTU = localMTU
			probePayload = localMTU - headers
			if probePayload < res.PayloadMTU {
				probePayload = res.PayloadMTU
			}
		}
		bottleneckMTU := 0
	perHopLoop:
		for ttl := cfg.FirstHop; ttl <= cfg.MaxHops; ttl++ {
			var out probeOutcome
			var ok bool
			for {
				out, ok = probeSize(ctx, &cfg, ttl, probePayload)
				if err := ctx.Err(); err != nil {
					res.Err = err
					break perHopLoop
				}
				if !ok {
					break perHopLoop
				}
				// If the probe exceeds the actual local send limit, it never
				// leaves the host. Fall back to the largest known-good path
				// payload and retry the same TTL.
				if out.kind == "local_emsgsize" && probePayload > res.PayloadMTU {
					currentMTU = res.MTU
					probePayload = res.PayloadMTU
					continue
				}
				if out.kind == "frag_needed" {
					mtu := effectiveMTU(cfg.Family, out.reportedMTU)
					if mtu > res.ReportedMTU {
						res.ReportedMTU = mtu
					}
					lowered := false
					if mtu > headers && mtu < currentMTU {
						currentMTU = mtu
						// Never raise the end-to-end verified result from a
						// per-hop report; only lowercase the verified value.
						if mtu < res.MTU {
							res.MTU = mtu
							res.PayloadMTU = mtu - headers
						}
						lowered = true
					}
					retried := false
					if mtu > headers && mtu <= currentMTU {
						nextPayload := mtu - headers
						if nextPayload < probePayload {
							probePayload = nextPayload
							retried = true
						}
					}
					if lowered || retried {
						if bottleneckMTU == 0 || mtu < bottleneckMTU {
							bottleneckMTU = mtu
							res.BottleneckTTL = ttl
							res.BottleneckAddr = cloneIP(out.result.Addr)
						}
					}
					if retried {
						continue
					}
				}
				break
			}
			hop := Hop{TTL: ttl, MTU: currentMTU}
			switch out.kind {
			case "frag_needed", "hop", "reached":
				hop.Addr = append(net.IP(nil), out.result.Addr...)
			case "timeout":
				if res.BlackholeTTL == 0 {
					res.BlackholeTTL = ttl
				}
			case "local_emsgsize":
				// The largest known-good payload also failed locally; stop
				// instead of repeating the same failed probe for every TTL.
				res.Hops = append(res.Hops, hop)
				break perHopLoop
			}
			res.Hops = append(res.Hops, hop)
			if out.kind == "reached" {
				break perHopLoop
			}
		}
	}
	res.Finished = time.Now()
	notify(&cfg, Event{Type: EventDone, Target: cfg.Target, Result: &res, Err: res.Err})
	return res
}

func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

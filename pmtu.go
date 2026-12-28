package followit

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	intpmtu "github.com/wukgdu/followit/internal/pmtu"
	"github.com/wukgdu/followit/internal/probe"
)

// PMTUOptions controls path-MTU discovery. The zero value uses ICMP; the CLI
// default is UDP.
type PMTUOptions struct {
	Protocol    Protocol      // zero value ICMP; CLI default UDP; only ICMP/UDP supported
	IPVersion   IPVersion     // default IPAny
	Port        int           // UDP destination port, default 33434; ignored for ICMP
	Timeout     time.Duration // per-probe timeout, default 2s
	Retries     int           // retries per size, 0..10; 0 defaults to 2 unless RetriesSet is true
	RetriesSet  bool          // use Retries verbatim, allowing an explicit 0 retries
	MinSize     int           // minimum payload, default 8 (>= 8)
	MaxSize     int           // maximum payload, 0 = protocol ceiling for the address family
	PerHop      bool          // walk TTLs from local/current PMTU, adjusting on MTU changes
	Bottleneck  bool          // legacy fixed oversized-probe bottleneck scan (mutually exclusive with PerHop)
	FirstHop    int           // per-hop/bottleneck starting TTL, default 1
	MaxHops     int           // per-hop/bottleneck maximum TTL, default 30
	Source      string        // optional local source IP literal
	ResolveRDNS bool          // reverse-resolve responder addresses
}

// PMTUHop is one per-hop PMTU observation.
type PMTUHop struct {
	TTL      int
	Addr     net.IP
	Hostname string
	MTU      int // per-hop: current path MTU (L3) at this hop (display only; may reflect local MTU); bottleneck: reported link MTU or 0
}

// PMTUResult is the result of path-MTU discovery.
type PMTUResult struct {
	Target             string
	Addr               net.IP
	Protocol           Protocol
	MTU                int // end-to-end verified path MTU (L3); per-hop can only lower it, never raise above the binary-search result
	PayloadMTU         int // largest payload that reaches the destination
	ReportedMTU        int // largest MTU reported by a router; 0 if none
	BottleneckTTL      int // 0 = not located/path beyond destination
	BottleneckAddr     net.IP
	BottleneckHostname string
	Hops               []PMTUHop // populated when PerHop is true
	BlackholeSuspected bool
	BlackholeTTL       int
	Started            time.Time
	Finished           time.Time
	Err                error
}

// PMTUEventType identifies a PMTU stream event.
type PMTUEventType int

const (
	// PMTUEventProbe reports completion of one size probe.
	PMTUEventProbe PMTUEventType = iota
	// PMTUEventPhase reports a phase transition.
	PMTUEventPhase
	// PMTUEventDone carries the final result and closes the stream.
	PMTUEventDone
)

// PMTUEvent is one item from a PMTUStream.
type PMTUEvent struct {
	Type        PMTUEventType
	Target      string
	Size        int
	Kind        string // reached|frag_needed|local_emsgsize|timeout|hop
	ReportedMTU int
	Phase       string
	Result      *PMTUResult
	Err         error
}

func normalizePMTUOptions(opt PMTUOptions) (PMTUOptions, error) {
	if opt.Protocol != ProtocolICMP && opt.Protocol != ProtocolUDP {
		return opt, fmt.Errorf("%w: pmtu supports only icmp and udp", ErrInvalidArg)
	}
	if opt.IPVersion < IPAny || opt.IPVersion > IPv6 {
		return opt, fmt.Errorf("%w: unknown IP version %d", ErrInvalidArg, opt.IPVersion)
	}
	if opt.Port < 0 || opt.Port > 65535 {
		return opt, fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalidArg)
	}
	if opt.Port == 0 {
		opt.Port = 33434
	}
	if opt.Timeout < 0 {
		return opt, fmt.Errorf("%w: timeout must not be negative", ErrInvalidArg)
	}
	if opt.Timeout == 0 {
		opt.Timeout = 2 * time.Second
	}
	if opt.Retries < 0 || opt.Retries > 10 {
		return opt, fmt.Errorf("%w: retries must be between 0 and 10", ErrInvalidArg)
	}
	if opt.Retries == 0 && !opt.RetriesSet {
		opt.Retries = 2
	}
	if opt.MinSize < 0 || (opt.MinSize > 0 && opt.MinSize < 8) {
		return opt, fmt.Errorf("%w: min size must be at least 8 bytes", ErrInvalidArg)
	}
	if opt.MinSize == 0 {
		opt.MinSize = 8
	}
	maxLimit := maxPayloadSizeForIPVersion(opt.IPVersion)
	if opt.MaxSize < 0 || opt.MaxSize > maxLimit {
		return opt, fmt.Errorf("%w: max size must not exceed %d bytes", ErrInvalidArg, maxLimit)
	}
	if opt.MaxSize == 0 {
		opt.MaxSize = maxLimit
	}
	if opt.MinSize > opt.MaxSize {
		return opt, fmt.Errorf("%w: min size must not exceed max size", ErrInvalidArg)
	}
	if opt.FirstHop < 0 {
		return opt, fmt.Errorf("%w: first hop must be at least 1", ErrInvalidArg)
	}
	if opt.FirstHop == 0 {
		opt.FirstHop = 1
	}
	if opt.MaxHops < 0 || opt.MaxHops > 255 {
		return opt, fmt.Errorf("%w: max hops must be between 1 and 255", ErrInvalidArg)
	}
	if opt.MaxHops == 0 {
		opt.MaxHops = 30
	}
	if opt.FirstHop > opt.MaxHops {
		return opt, fmt.Errorf("%w: first hop must not exceed max hops", ErrInvalidArg)
	}
	if opt.PerHop && opt.Bottleneck {
		return opt, fmt.Errorf("%w: --per-hop and --bottleneck are mutually exclusive", ErrInvalidArg)
	}
	if opt.Source != "" {
		ip := net.ParseIP(opt.Source)
		if ip == nil {
			return opt, fmt.Errorf("%w: invalid source IP %q", ErrInvalidArg, opt.Source)
		}
		norm := normalizeIP(ip)
		if norm == nil {
			return opt, fmt.Errorf("%w: invalid source IP %q", ErrInvalidArg, opt.Source)
		}
		opt.Source = norm.String()
		srcV4 := norm.To4() != nil
		if opt.IPVersion == IPv4 && !srcV4 {
			return opt, fmt.Errorf("%w: IPv6 source address cannot be used with IPv4-only mode", ErrInvalidArg)
		}
		if opt.IPVersion == IPv6 && srcV4 {
			return opt, fmt.Errorf("%w: IPv4 source address cannot be used with IPv6-only mode", ErrInvalidArg)
		}
	}
	return opt, nil
}

type pmtuRuntime struct {
	eng      *engine.Engine
	pr       *probe.Prober
	nr       *nameResolver
	opt      Options
	localMTU int // local egress interface MTU (L3); 0 = unknown
}

func openPMTURuntime(ctx context.Context, target string, opt PMTUOptions) (*pmtuRuntime, net.IP, engine.Family, error) {
	engCfg := engine.Config{
		WantV4:       opt.IPVersion != IPv6,
		WantV6:       opt.IPVersion != IPv4,
		Source:       sourceIP(Options{Source: opt.Source}),
		UDPPort:      opt.Port,
		Quarantine:   2 * opt.Timeout,
		DontFragment: true,
	}
	eng, err := engine.New(engCfg)
	if err != nil {
		return nil, nil, 0, wrapEngineError(err)
	}
	resolveOpt := Options{IPVersion: opt.IPVersion, Source: opt.Source, Timeout: opt.Timeout}
	addr, fam, err := prepareTarget(ctx, target, resolveOpt, eng.FamilyError)
	if err != nil {
		eng.Close()
		return nil, nil, 0, err
	}
	kind := probe.KindICMP
	if opt.Protocol == ProtocolUDP {
		kind = probe.KindUDP
	}
	pr := probe.New(probe.Config{
		Engine:       eng,
		Kind:         kind,
		Timeout:      opt.Timeout,
		PayloadSize:  opt.MaxSize,
		Port:         opt.Port,
		Source:       sourceIP(resolveOpt),
		DontFragment: true,
	})
	nr := newNameResolver(ctx, opt.ResolveRDNS)
	localMTU := localEgressMTU(addr, sourceIP(resolveOpt))
	return &pmtuRuntime{eng: eng, pr: pr, nr: nr, opt: resolveOpt, localMTU: localMTU}, addr, fam, nil
}

func (r *pmtuRuntime) close() {
	if r == nil {
		return
	}
	if r.nr != nil {
		r.nr.Close()
	}
	if r.eng != nil {
		r.eng.Close()
	}
}

func (r *pmtuRuntime) fillHostnames(ctx context.Context, res *PMTUResult) {
	if r == nil || r.nr == nil || !r.nr.Enabled() || res == nil {
		return
	}
	var hosts []string
	add := func(ip net.IP) {
		if ip == nil {
			return
		}
		key := hostKey(ip)
		if key == "" {
			return
		}
		r.nr.Trigger(ip)
		hosts = append(hosts, key)
	}
	add(res.Addr)
	add(res.BottleneckAddr)
	for i := range res.Hops {
		add(res.Hops[i].Addr)
	}
	r.nr.WaitFor(ctx, hosts)
	if name := r.nr.Name(res.BottleneckAddr); name != "" {
		res.BottleneckHostname = name
	}
	for i := range res.Hops {
		if name := r.nr.Name(res.Hops[i].Addr); name != "" {
			res.Hops[i].Hostname = name
		}
	}
}

func convertPMTUResult(res intpmtu.Result, opt PMTUOptions) *PMTUResult {
	out := &PMTUResult{
		Target:             res.Target,
		Addr:               cloneIP(res.Addr),
		Protocol:           opt.Protocol,
		MTU:                res.MTU,
		PayloadMTU:         res.PayloadMTU,
		ReportedMTU:        res.ReportedMTU,
		BottleneckTTL:      res.BottleneckTTL,
		BottleneckAddr:     cloneIP(res.BottleneckAddr),
		Hops:               make([]PMTUHop, 0, len(res.Hops)),
		BlackholeSuspected: res.BlackholeSuspected,
		BlackholeTTL:       res.BlackholeTTL,
		Started:            res.Started,
		Finished:           res.Finished,
		Err:                res.Err,
	}
	for _, h := range res.Hops {
		out.Hops = append(out.Hops, PMTUHop{
			TTL:  h.TTL,
			Addr: cloneIP(h.Addr),
			MTU:  h.MTU,
		})
	}
	return out
}

func convertPMTUEvent(ev intpmtu.Event, opt PMTUOptions) PMTUEvent {
	out := PMTUEvent{
		Target:      ev.Target,
		Size:        ev.Size,
		Kind:        ev.Kind,
		ReportedMTU: ev.ReportedMTU,
		Phase:       ev.Phase,
		Err:         ev.Err,
	}
	switch ev.Type {
	case intpmtu.EventProbe:
		out.Type = PMTUEventProbe
	case intpmtu.EventPhase:
		out.Type = PMTUEventPhase
	case intpmtu.EventDone:
		out.Type = PMTUEventDone
		if ev.Result != nil {
			out.Result = convertPMTUResult(*ev.Result, opt)
		}
	}
	return out
}

func runPMTU(ctx context.Context, target string, opt PMTUOptions, onEvent func(PMTUEvent)) (*PMTUResult, error) {
	norm, err := normalizePMTUOptions(opt)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rt, addr, fam, err := openPMTURuntime(ctx, target, norm)
	if err != nil {
		return nil, err
	}
	defer rt.close()
	kind := probe.KindICMP
	if norm.Protocol == ProtocolUDP {
		kind = probe.KindUDP
	}
	cfg := intpmtu.Config{
		Target:     target,
		Addr:       addr,
		Protocol:   kind,
		Family:     fam,
		Port:       norm.Port,
		Timeout:    norm.Timeout,
		Retries:    norm.Retries,
		MinSize:    norm.MinSize,
		MaxSize:    norm.MaxSize,
		LocalMTU:   rt.localMTU,
		PerHop:     norm.PerHop,
		Bottleneck: norm.Bottleneck,
		FirstHop:   norm.FirstHop,
		MaxHops:    norm.MaxHops,
		Started:    time.Now(),
		Probe: func(ctx context.Context, ttl int, payload int) probe.Result {
			res := rt.pr.ProbePayload(ctx, ttl, addr, fam, payload)
			if rt.nr.Enabled() && res.Addr != nil {
				rt.nr.Trigger(res.Addr)
			}
			return res
		},
	}
	var final *PMTUResult
	cfg.OnEvent = func(ev intpmtu.Event) {
		if ev.Type == intpmtu.EventDone {
			if ev.Result != nil {
				pub := convertPMTUResult(*ev.Result, norm)
				rt.fillHostnames(ctx, pub)
				final = pub
			}
			if onEvent != nil && final != nil {
				onEvent(PMTUEvent{Type: PMTUEventDone, Target: target, Result: final, Err: final.Err})
			}
			return
		}
		if onEvent != nil {
			onEvent(convertPMTUEvent(ev, norm))
		}
	}
	internal := intpmtu.Run(ctx, cfg)
	if final == nil {
		final = convertPMTUResult(internal, norm)
		rt.fillHostnames(ctx, final)
		if onEvent != nil {
			onEvent(PMTUEvent{Type: PMTUEventDone, Target: target, Result: final, Err: final.Err})
		}
	}
	return final, nil
}

// PMTU discovers the path MTU to target.
func PMTU(ctx context.Context, target string, opt PMTUOptions) (*PMTUResult, error) {
	return runPMTU(ctx, target, opt, nil)
}

// PMTUStream runs PMTU discovery and streams progress events followed by a
// final PMTUEventDone carrying the result.
func PMTUStream(ctx context.Context, target string, opt PMTUOptions) (<-chan PMTUEvent, error) {
	norm, err := normalizePMTUOptions(opt)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rt, addr, fam, err := openPMTURuntime(ctx, target, norm)
	if err != nil {
		return nil, err
	}
	ch := make(chan PMTUEvent, 64)
	send := func(ev PMTUEvent) bool {
		select {
		case ch <- ev:
			return true
		case <-ctx.Done():
			select {
			case ch <- ev:
				return true
			default:
				return false
			}
		}
	}
	go func() {
		defer close(ch)
		defer rt.close()
		kind := probe.KindICMP
		if norm.Protocol == ProtocolUDP {
			kind = probe.KindUDP
		}
		cfg := intpmtu.Config{
			Target:     target,
			Addr:       addr,
			Protocol:   kind,
			Family:     fam,
			Port:       norm.Port,
			Timeout:    norm.Timeout,
			Retries:    norm.Retries,
			MinSize:    norm.MinSize,
			MaxSize:    norm.MaxSize,
			LocalMTU:   rt.localMTU,
			PerHop:     norm.PerHop,
			Bottleneck: norm.Bottleneck,
			FirstHop:   norm.FirstHop,
			MaxHops:    norm.MaxHops,
			Started:    time.Now(),
			Probe: func(ctx context.Context, ttl int, payload int) probe.Result {
				res := rt.pr.ProbePayload(ctx, ttl, addr, fam, payload)
				if rt.nr.Enabled() && res.Addr != nil {
					rt.nr.Trigger(res.Addr)
				}
				return res
			},
		}
		var final *PMTUResult
		cfg.OnEvent = func(ev intpmtu.Event) {
			if ev.Type == intpmtu.EventDone {
				if ev.Result != nil {
					pub := convertPMTUResult(*ev.Result, norm)
					rt.fillHostnames(ctx, pub)
					final = pub
				}
				if final != nil {
					send(PMTUEvent{Type: PMTUEventDone, Target: target, Result: final, Err: final.Err})
				}
				return
			}
			send(convertPMTUEvent(ev, norm))
		}
		internal := intpmtu.Run(ctx, cfg)
		if final == nil {
			final = convertPMTUResult(internal, norm)
			rt.fillHostnames(ctx, final)
			send(PMTUEvent{Type: PMTUEventDone, Target: target, Result: final, Err: final.Err})
		}
	}()
	return ch, nil
}

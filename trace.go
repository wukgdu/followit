package followit

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

// ProbeStatus classifies the outcome of a single probe.
type ProbeStatus int

const (
	// StatusTimeout means no matching reply arrived before the timeout.
	StatusTimeout ProbeStatus = iota
	// StatusHop means an intermediate router replied (ICMP Time Exceeded).
	StatusHop
	// StatusDestination means the probe reached the target.
	StatusDestination
	// StatusUnreachable means an ICMP unreachable error arrived but did not
	// indicate arrival at the target.
	StatusUnreachable
	// StatusError means a local send/receive error or cancellation occurred.
	StatusError
)

// String implements fmt.Stringer.
func (s ProbeStatus) String() string {
	switch s {
	case StatusTimeout:
		return "timeout"
	case StatusHop:
		return "hop"
	case StatusDestination:
		return "destination"
	case StatusUnreachable:
		return "unreachable"
	case StatusError:
		return "error"
	default:
		return "unknown"
	}
}

// Probe is the result of one probe attempt.
type Probe struct {
	Addr     net.IP        // responder address; nil on timeout/error
	Hostname string        // reverse DNS name when ResolveRDNS succeeded
	RTT      time.Duration // round-trip time; 0 on timeout/error
	TTL      int           // received IP TTL / IPv6 Hop Limit when available; 0 if unknown
	Status   ProbeStatus
	MPLS     []MPLSStackEntry // MPLS label stack from ICMP extensions; nil when none arrived
	Err      error            // non-nil only for StatusError
}

// Hop groups all probes sent with one TTL.
type Hop struct {
	TTL    int
	Probes []Probe
}

// TraceResult is the traceroute result for one target.
type TraceResult struct {
	Target   string
	Addr     net.IP
	Protocol Protocol
	Hops     []Hop
	Started  time.Time
	Finished time.Time
	Err      error // target-level error (resolution, permission, cancellation, fatal receiver read failure)

	// MaxHops and Queries record the configured limits for formatting.
	MaxHops int
	Queries int
}

// EventType identifies the kind of trace streaming event.
type EventType int

const (
	// EventProbe reports completion of one probe.
	EventProbe EventType = iota
	// EventHop reports completion of all queries for one hop.
	EventHop
	// EventTargetDone reports completion of one target and carries Result.
	EventTargetDone
	// EventDone reports that all targets finished; the stream closes next.
	EventDone
	// EventTargetResolved reports that a target resolved to Addr before probing.
	EventTargetResolved
)

// Event is one item from a TraceStream or TraceStreamReliable.
type Event struct {
	Type   EventType
	Target string
	TTL    int
	Query  int // zero-based query index for EventProbe
	Probe  *Probe
	Hop    *Hop
	Result *TraceResult
	Addr   net.IP // resolved target address for EventTargetResolved
	Err    error
}

func openEngine(opt Options) (*engine.Engine, error) {
	udpPort := 33434
	if opt.Protocol == ProtocolUDP {
		udpPort = opt.Port
	}
	cfg := engine.Config{
		WantV4:     opt.IPVersion != IPv6,
		WantV6:     opt.IPVersion != IPv4,
		Source:     sourceIP(opt),
		UDPPort:    udpPort,
		Quarantine: 2 * opt.Timeout,
	}
	eng, err := engine.New(cfg)
	if err != nil {
		return nil, wrapEngineError(err)
	}
	return eng, nil
}

type prober interface {
	Probe(ctx context.Context, ttl int, target net.IP, fam engine.Family) probe.Result
}

func newProber(eng *engine.Engine, opt Options) prober {
	kind := probe.KindICMP
	switch opt.Protocol {
	case ProtocolUDP:
		kind = probe.KindUDP
	case ProtocolTCP:
		kind = probe.KindTCP
	}
	return probe.New(probe.Config{
		Engine:      eng,
		Kind:        kind,
		Timeout:     opt.Timeout,
		PayloadSize: opt.PayloadSize,
		Port:        opt.Port,
		Source:      sourceIP(opt),
	})
}

type runtime struct {
	pr          prober
	familyError func(engine.Family) error
	close       func()
}

func realOpenRuntime(opt Options) (*runtime, error) {
	eng, err := openEngine(opt)
	if err != nil {
		return nil, err
	}
	return &runtime{
		pr:          newProber(eng, opt),
		familyError: eng.FamilyError,
		close:       func() { eng.Close() },
	}, nil
}

var openRuntime = realOpenRuntime

func prepareTarget(ctx context.Context, target string, opt Options, familyError func(engine.Family) error) (net.IP, engine.Family, error) {
	addr, err := resolveTarget(ctx, target, opt.IPVersion)
	if err != nil {
		return nil, 0, err
	}
	if err := validateSourceForTarget(opt.Source, addr); err != nil {
		return nil, 0, err
	}
	fam := engine.FamilyV4
	if addr.To4() == nil {
		fam = engine.FamilyV6
	}
	if err := familyError(fam); err != nil {
		return nil, 0, wrapEngineError(err)
	}
	return addr, fam, nil
}

func traceErrorResult(target string, opt Options, started time.Time, err error) *TraceResult {
	return &TraceResult{
		Target:   target,
		Protocol: opt.Protocol,
		Started:  started,
		Finished: time.Now(),
		Err:      err,
		MaxHops:  opt.MaxHops,
		Queries:  opt.Queries,
	}
}

// Trace probes every target and returns results in the same order as targets.
// Individual target failures are stored in TraceResult.Err and do not cancel
// other targets. The top-level error is reserved for engine initialization or
// option validation failures. Fatal raw receiver read failures are recorded in
// the affected targets' TraceResult.Err. Probes for all targets share one raw
// ICMP receiver and a global Parallel in-flight limit. An empty targets slice
// returns an empty result without opening raw sockets.
func Trace(ctx context.Context, targets []string, opt Options) ([]*TraceResult, error) {
	norm, err := normalizeTraceOptions(opt)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return []*TraceResult{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rt, err := openRuntime(norm)
	if err != nil {
		return nil, err
	}
	defer rt.close()
	nr := newNameResolver(ctx, norm.ResolveRDNS)
	defer nr.Close()
	sem := make(chan struct{}, norm.Parallel)

	results := make([]*TraceResult, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(i int, target string) {
			defer wg.Done()
			started := time.Now()
			addr, fam, err := prepareTarget(ctx, target, norm, rt.familyError)
			if err != nil {
				results[i] = traceErrorResult(target, norm, started, err)
				return
			}
			results[i] = traceOneTarget(ctx, target, addr, fam, norm, rt.pr, sem, nr, nil, started)
		}(i, target)
	}
	wg.Wait()
	return results, nil
}

// TraceStream runs Trace and emits events on the returned channel, which is
// closed after EventDone. Progress events (EventProbe, EventHop) are sent
// non-blockingly and may be dropped if the channel buffer is full; critical
// events (EventTargetResolved, EventTargetDone, EventDone) are delivered while
// ctx is active. If ctx is canceled and the consumer stops draining, blocked
// sends are abandoned so the producer can close the channel and release raw
// sockets; callers should still drain until close on normal runs.
// EventTargetResolved carries the resolved target address and is emitted before
// a target's probes. Initialization and option errors are returned
// synchronously before the channel is created; target-level errors are
// delivered in EventTargetDone.Result.Err. With an empty targets slice no
// sockets are opened and the returned channel yields only EventDone.
func TraceStream(ctx context.Context, targets []string, opt Options) (<-chan Event, error) {
	return traceStream(ctx, targets, opt, false)
}

// TraceStreamReliable is like TraceStream, but it delivers every EventProbe
// and EventHop instead of dropping progress events when the channel buffer is
// full. Progress sends block until consumed or ctx is canceled; callers must
// drain the channel until EventDone on normal runs, but cancellation unblocks
// sends so a consumer that stops reading cannot prevent the channel from
// closing or leak raw sockets. EventTargetResolved carries the resolved target
// address and is emitted before a target's probes. Initialization and option
// errors are returned synchronously before the channel is created; target-level
// errors are delivered in EventTargetDone.Result.Err. With an empty targets
// slice no sockets are opened and the returned channel yields only EventDone.
func TraceStreamReliable(ctx context.Context, targets []string, opt Options) (<-chan Event, error) {
	return traceStream(ctx, targets, opt, true)
}

// sendTraceEvent prefers immediate delivery into the channel buffer, then waits
// for a receiver or cancellation. Once ctx is canceled it makes one final
// non-blocking attempt so a draining consumer still receives the event, but a
// stalled consumer cannot block cleanup indefinitely. It mirrors the final
// snapshot send in MTRStream.
func sendTraceEvent(ctx context.Context, ch chan<- Event, ev Event) bool {
	select {
	case ch <- ev:
		return true
	default:
	}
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

func traceStream(ctx context.Context, targets []string, opt Options, reliableProgress bool) (<-chan Event, error) {
	norm, err := normalizeTraceOptions(opt)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		ch := make(chan Event, 1)
		ch <- Event{Type: EventDone}
		close(ch)
		return ch, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rt, err := openRuntime(norm)
	if err != nil {
		return nil, err
	}
	ch := make(chan Event, 64)
	go func() {
		defer close(ch)
		defer rt.close()
		nr := newNameResolver(ctx, norm.ResolveRDNS)
		defer nr.Close()
		sem := make(chan struct{}, norm.Parallel)
		emitProgress := func(ev Event) {
			if reliableProgress {
				sendTraceEvent(ctx, ch, ev)
				return
			}
			select {
			case ch <- ev:
			default:
			}
		}
		var wg sync.WaitGroup
		for _, target := range targets {
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				started := time.Now()
				addr, fam, perr := prepareTarget(ctx, target, norm, rt.familyError)
				var res *TraceResult
				if perr != nil {
					res = traceErrorResult(target, norm, started, perr)
				} else {
					if !sendTraceEvent(ctx, ch, Event{Type: EventTargetResolved, Target: target, Addr: cloneIP(addr)}) {
						return
					}
					res = traceOneTarget(ctx, target, addr, fam, norm, rt.pr, sem, nr, emitProgress, started)
				}
				sendTraceEvent(ctx, ch, Event{
					Type:   EventTargetDone,
					Target: target,
					Result: res,
					Err:    res.Err,
				})
			}(target)
		}
		wg.Wait()
		sendTraceEvent(ctx, ch, Event{Type: EventDone})
	}()
	return ch, nil
}

type probeFunc func(ctx context.Context, ttl int) probe.Result

type cancelEntry struct {
	cancel context.CancelFunc
}

type probeSlot struct {
	probe Probe
	set   bool
}

type traceState struct {
	first, max, queries int
	protocol            Protocol
	target              string
	addr                net.IP
	started             time.Time
	emit                func(Event)
	nr                  *nameResolver
	ctx                 context.Context

	mu           sync.Mutex
	slots        map[int][]probeSlot
	hopRemaining map[int]int
	cancels      map[int][]*cancelEntry
	reachedTTL   int
	ips          map[string]struct{}
	fatalErr     error
}

func newTraceState(target string, addr net.IP, started time.Time, opt Options, nr *nameResolver, emit func(Event)) *traceState {
	s := &traceState{
		first:        opt.FirstHop,
		max:          opt.MaxHops,
		queries:      opt.Queries,
		protocol:     opt.Protocol,
		target:       target,
		addr:         cloneIP(addr),
		started:      started,
		emit:         emit,
		nr:           nr,
		slots:        make(map[int][]probeSlot),
		hopRemaining: make(map[int]int),
		cancels:      make(map[int][]*cancelEntry),
		ips:          make(map[string]struct{}),
	}
	for ttl := s.first; ttl <= s.max; ttl++ {
		s.slots[ttl] = make([]probeSlot, s.queries)
		s.hopRemaining[ttl] = s.queries
	}
	return s
}

func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

func resultToProbe(res probe.Result, hostname string) Probe {
	p := Probe{Hostname: hostname, TTL: res.TTL, MPLS: convertMPLS(res.MPLS)}
	switch res.Outcome {
	case probe.OutcomeTimeout:
		p.Status = StatusTimeout
	case probe.OutcomeHop:
		p.Status = StatusHop
		p.Addr = cloneIP(res.Addr)
		p.RTT = res.RTT
	case probe.OutcomeDestination:
		p.Status = StatusDestination
		p.Addr = cloneIP(res.Addr)
		p.RTT = res.RTT
	case probe.OutcomeUnreachable:
		p.Status = StatusUnreachable
		p.Addr = cloneIP(res.Addr)
		p.RTT = res.RTT
	default:
		p.Status = StatusError
		p.Err = res.Err
		if p.Err == nil {
			p.Err = errors.New("followit: probe error")
		}
	}
	return p
}

func acquireSem(ctx context.Context, sem chan struct{}) bool {
	if ctx.Err() != nil {
		return false
	}
	if sem == nil {
		return true
	}
	select {
	case <-ctx.Done():
		return false
	default:
	}
	select {
	case sem <- struct{}{}:
		if ctx.Err() != nil {
			<-sem
			return false
		}
		return true
	case <-ctx.Done():
		return false
	}
}

func releaseSem(sem chan struct{}) {
	if sem != nil {
		<-sem
	}
}

func (s *traceState) noteDestination(ttl int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reachedTTL != 0 && s.reachedTTL <= ttl {
		return
	}
	s.reachedTTL = ttl
	for t, cancels := range s.cancels {
		if t > ttl {
			for _, entry := range cancels {
				entry.cancel()
			}
		}
	}
}

func (s *traceState) removeCancel(ttl int, entry *cancelEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.cancels[ttl]
	for i, e := range list {
		if e == entry {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(s.cancels, ttl)
	} else {
		s.cancels[ttl] = list
	}
}

func (s *traceState) buildHopLocked(ttl int) Hop {
	hop := Hop{TTL: ttl, Probes: make([]Probe, s.queries)}
	slots := s.slots[ttl]
	for i := 0; i < s.queries && i < len(slots); i++ {
		hop.Probes[i] = slots[i].probe
	}
	return hop
}

func (s *traceState) record(ttl, q int, res probe.Result) {
	hostname := ""
	if s.nr != nil && s.nr.Enabled() && res.Addr != nil {
		hostname = s.nr.Trigger(res.Addr)
		if hostname == "" && s.emit != nil {
			// Stream consumers cannot be updated after EventHop, so wait for
			// this responder's bounded rDNS lookup before emitting the event.
			s.nr.WaitFor(s.ctx, []string{res.Addr.String()})
			hostname = s.nr.Name(res.Addr)
		}
	}
	p := resultToProbe(res, hostname)
	s.mu.Lock()
	if res.Outcome == probe.OutcomeError && errors.Is(res.Err, ErrReadFailed) && s.fatalErr == nil {
		s.fatalErr = res.Err
	}
	if q >= 0 && q < len(s.slots[ttl]) {
		s.slots[ttl][q] = probeSlot{probe: p, set: true}
	}
	if res.Addr != nil {
		s.ips[hostKey(res.Addr)] = struct{}{}
	}
	if s.hopRemaining[ttl] > 0 {
		s.hopRemaining[ttl]--
	}
	emitHop := s.hopRemaining[ttl] == 0
	var hop Hop
	if emitHop {
		hop = s.buildHopLocked(ttl)
	}
	target := s.target
	s.mu.Unlock()
	if s.emit != nil {
		pCopy := p
		s.emit(Event{Type: EventProbe, Target: target, TTL: ttl, Query: q, Probe: &pCopy})
		if emitHop {
			hopCopy := hop
			s.emit(Event{Type: EventHop, Target: target, TTL: ttl, Hop: &hopCopy})
		}
	}
}

func (s *traceState) runConcurrent(ctx context.Context, run probeFunc, sem chan struct{}) {
	var wg sync.WaitGroup
	for ttl := s.first; ttl <= s.max; ttl++ {
		for q := 0; q < s.queries; q++ {
			wg.Add(1)
			go func(ttl, q int) {
				defer wg.Done()
				pctx, pcancel := context.WithCancel(ctx)
				defer pcancel()

				s.mu.Lock()
				if s.reachedTTL > 0 && ttl > s.reachedTTL {
					s.mu.Unlock()
					return
				}
				entry := &cancelEntry{cancel: pcancel}
				s.cancels[ttl] = append(s.cancels[ttl], entry)
				s.mu.Unlock()
				defer s.removeCancel(ttl, entry)

				if !acquireSem(pctx, sem) {
					if err := ctx.Err(); err != nil {
						s.record(ttl, q, probe.Result{Outcome: probe.OutcomeError, Err: err})
					}
					return
				}
				s.mu.Lock()
				reached := s.reachedTTL
				s.mu.Unlock()
				if reached > 0 && ttl > reached {
					releaseSem(sem)
					return
				}
				if err := pctx.Err(); err != nil {
					releaseSem(sem)
					if ctx.Err() != nil {
						s.record(ttl, q, probe.Result{Outcome: probe.OutcomeError, Err: err})
					}
					return
				}
				res := run(pctx, ttl)
				releaseSem(sem)
				if res.Outcome == probe.OutcomeDestination {
					s.noteDestination(ttl)
				}
				if ctx.Err() == nil {
					s.mu.Lock()
					reached = s.reachedTTL
					s.mu.Unlock()
					if reached > 0 && ttl > reached {
						return
					}
				}
				s.record(ttl, q, res)
			}(ttl, q)
		}
	}
	wg.Wait()
}

func (s *traceState) runSequential(ctx context.Context, run probeFunc, sem chan struct{}) {
	destTTL := 0
	fillFrom := func(startTTL, startQ int) {
		err := ctx.Err()
		if err == nil {
			err = context.Canceled
		}
		for ttl := startTTL; ttl <= s.max; ttl++ {
			q0 := 0
			if ttl == startTTL {
				q0 = startQ
			}
			for q := q0; q < s.queries; q++ {
				if s.slots[ttl][q].set {
					continue
				}
				s.record(ttl, q, probe.Result{Outcome: probe.OutcomeError, Err: err})
			}
		}
	}
	stopped := false
	for ttl := s.first; ttl <= s.max && !stopped; ttl++ {
		for q := 0; q < s.queries; q++ {
			if ctx.Err() != nil {
				fillFrom(ttl, q)
				stopped = true
				break
			}
			pctx, pcancel := context.WithCancel(ctx)
			if !acquireSem(pctx, sem) {
				pcancel()
				fillFrom(ttl, q)
				stopped = true
				break
			}
			if pctx.Err() != nil {
				pcancel()
				releaseSem(sem)
				fillFrom(ttl, q)
				stopped = true
				break
			}
			res := run(pctx, ttl)
			releaseSem(sem)
			pcancel()
			if res.Outcome == probe.OutcomeDestination {
				s.noteDestination(ttl)
				destTTL = ttl
			}
			s.record(ttl, q, res)
			if ctx.Err() != nil {
				fillFrom(ttl, q+1)
				stopped = true
				break
			}
		}
		if stopped {
			break
		}
		if destTTL > 0 && destTTL == ttl {
			stopped = true
		}
	}
}

func (s *traceState) waitAndFillNames(ctx context.Context, nr *nameResolver) {
	if nr == nil || !nr.Enabled() {
		return
	}
	s.mu.Lock()
	ips := make([]string, 0, len(s.ips))
	for ip := range s.ips {
		ips = append(ips, ip)
	}
	s.mu.Unlock()
	nr.WaitFor(ctx, ips)
	s.mu.Lock()
	for ttl := range s.slots {
		for q := range s.slots[ttl] {
			slot := &s.slots[ttl][q]
			if slot.set && slot.probe.Addr != nil {
				if name := nr.Name(slot.probe.Addr); name != "" {
					slot.probe.Hostname = name
				}
			}
		}
	}
	s.mu.Unlock()
}

func (s *traceState) buildResult(ctx context.Context) *TraceResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	limit := s.max
	if s.reachedTTL > 0 && s.reachedTTL < limit {
		limit = s.reachedTTL
	}
	var ctxErr error
	if ctx != nil {
		ctxErr = ctx.Err()
	}
	resultErr := ctxErr
	if resultErr == nil {
		resultErr = s.fatalErr
	}
	hops := make([]Hop, 0, limit-s.first+1)
	for ttl := s.first; ttl <= limit; ttl++ {
		hop := s.buildHopLocked(ttl)
		for i := range hop.Probes {
			if !s.slots[ttl][i].set {
				if ctxErr != nil {
					hop.Probes[i] = Probe{Status: StatusError, Err: ctxErr}
				} else {
					hop.Probes[i] = Probe{Status: StatusTimeout}
				}
			}
		}
		hops = append(hops, hop)
	}
	return &TraceResult{
		Target:   s.target,
		Addr:     cloneIP(s.addr),
		Protocol: s.protocol,
		Hops:     hops,
		Started:  s.started,
		Finished: time.Now(),
		Err:      resultErr,
		MaxHops:  s.max,
		Queries:  s.queries,
	}
}

func traceOneTarget(ctx context.Context, target string, addr net.IP, fam engine.Family, opt Options, pr prober, sem chan struct{}, nr *nameResolver, emit func(Event), started time.Time) *TraceResult {
	s := newTraceState(target, addr, started, opt, nr, emit)
	s.ctx = ctx
	run := func(pctx context.Context, ttl int) probe.Result {
		return pr.Probe(pctx, ttl, addr, fam)
	}
	if opt.Sequential {
		s.runSequential(ctx, run, sem)
	} else {
		s.runConcurrent(ctx, run, sem)
	}
	s.waitAndFillNames(ctx, nr)
	return s.buildResult(ctx)
}

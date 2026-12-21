package followit

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/mtr"
	"github.com/wukgdu/followit/internal/probe"
)

// HopStats holds cumulative MTR statistics for one TTL.
type HopStats struct {
	TTL       int
	Hosts     []string                    // distinct responder IPs, sorted as strings
	Hostnames map[string]string           // IP -> hostname when reverse DNS succeeded
	MPLS      map[string][]MPLSStackEntry // responder IP -> MPLS stack from ICMP extensions (always collected when present)
	Sent      int
	Recv      int
	LossPct   float64
	Last      time.Duration
	Avg       time.Duration
	Best      time.Duration
	Worst     time.Duration
	StDev     time.Duration
}

// MTRReport is the cumulative MTR report for one target. Err carries
// target-level errors, cancellation, or a fatal receiver read failure.
type MTRReport struct {
	Target   string
	Addr     net.IP
	Protocol Protocol
	Cycles   int
	Hops     []HopStats
	Started  time.Time
	Finished time.Time
	Err      error
}

// MTRSnapshot is one item from an MTRStream. Reports are independent deep
// copies. A transient status snapshot with Rediscovering=true (and nil Report)
// is emitted when a full-range path rediscovery scan starts; it is not a
// completed cycle. The final snapshot has Done=true and Err set to the
// termination error (nil on normal completion, ctx.Err() on cancellation, or a
// fatal receiver read failure).
type MTRSnapshot struct {
	Target        string
	Cycle         int
	Report        *MTRReport
	Rediscovering bool // true for a transient path-rediscovery status snapshot
	Done          bool
	Err           error
}

func makeMTRProbe(pr prober, sem chan struct{}, addr net.IP, fam engine.Family, nr *nameResolver) mtr.ProbeFunc {
	return func(pctx context.Context, ttl int) probe.Result {
		if !acquireSem(pctx, sem) {
			return probe.Result{Outcome: probe.OutcomeError, Err: pctx.Err()}
		}
		res := pr.Probe(pctx, ttl, addr, fam)
		releaseSem(sem)
		if nr != nil && nr.Enabled() && res.Addr != nil {
			nr.Trigger(res.Addr)
		}
		return res
	}
}

func collectHosts(rep mtr.Report) []string {
	seen := make(map[string]struct{})
	var hosts []string
	for _, h := range rep.Hops {
		for _, host := range h.Hosts {
			if _, ok := seen[host]; ok {
				continue
			}
			seen[host] = struct{}{}
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func convertMTRReport(rep mtr.Report, target string, addr net.IP, protocol Protocol, nr *nameResolver) *MTRReport {
	out := &MTRReport{
		Target:   target,
		Addr:     cloneIP(addr),
		Protocol: protocol,
		Cycles:   rep.Cycles,
		Hops:     make([]HopStats, 0, len(rep.Hops)),
		Started:  rep.Started,
		Finished: rep.Finished,
		Err:      rep.Err,
	}
	for _, h := range rep.Hops {
		hosts := append([]string(nil), h.Hosts...)
		if hosts == nil {
			hosts = []string{}
		}
		hs := HopStats{
			TTL:       h.TTL,
			Hosts:     hosts,
			Hostnames: make(map[string]string),
			MPLS:      convertMPLSMap(h.MPLS),
			Sent:      h.Sent,
			Recv:      h.Recv,
			LossPct:   h.LossPct,
			Last:      h.Last,
			Avg:       h.Avg,
			Best:      h.Best,
			Worst:     h.Worst,
			StDev:     h.StDev,
		}
		for ip, name := range h.Hostnames {
			if name != "" {
				hs.Hostnames[ip] = name
			}
		}
		if nr != nil && nr.Enabled() {
			for _, host := range hosts {
				if name := nr.NameString(host); name != "" {
					hs.Hostnames[host] = name
				}
			}
		}
		out.Hops = append(out.Hops, hs)
	}
	return out
}

func mtrErrorReport(target string, started time.Time, err error, protocol Protocol) *MTRReport {
	return &MTRReport{
		Target:   target,
		Protocol: protocol,
		Hops:     []HopStats{},
		Started:  started,
		Finished: time.Now(),
		Err:      err,
	}
}

// MTR probes every target and returns cumulative reports in the same order as
// targets. Individual target failures are stored in MTRReport.Err and do not
// cancel other targets. The top-level error is reserved for option validation
// or engine initialization failures. An empty targets slice returns an empty
// result without opening raw sockets. Later cycles normally probe only the
// discovered path; a route that becomes longer is rediscovered automatically
// after the configured number of consecutive cycles miss the destination
// (statistics reset on confirmed growth).
func MTR(ctx context.Context, targets []string, opt MTROptions) ([]*MTRReport, error) {
	norm, err := normalizeMTROptions(opt)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return []*MTRReport{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rt, err := openRuntime(norm.Options)
	if err != nil {
		return nil, err
	}
	defer rt.close()
	nr := newNameResolver(ctx, norm.ResolveRDNS)
	defer nr.Close()
	sem := make(chan struct{}, norm.Parallel)

	results := make([]*MTRReport, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(i int, target string) {
			defer wg.Done()
			started := time.Now()
			addr, fam, perr := prepareTarget(ctx, target, norm.Options, rt.familyError)
			if perr != nil {
				results[i] = mtrErrorReport(target, started, perr, norm.Protocol)
				return
			}
			probeFn := makeMTRProbe(rt.pr, sem, addr, fam, nr)
			runner := mtr.NewRunner(mtr.Config{
				FirstHop:             norm.FirstHop,
				MaxHops:              norm.MaxHops,
				Queries:              norm.Queries,
				Cycles:               norm.Cycles,
				Interval:             norm.Interval,
				RediscoveryThreshold: norm.RediscoveryThreshold,
				Probe:                probeFn,
			})
			rep := runner.Run(ctx)
			if nr.Enabled() {
				nr.WaitFor(ctx, collectHosts(rep))
			}
			results[i] = convertMTRReport(rep, target, addr, norm.Protocol, nr)
		}(i, target)
	}
	wg.Wait()
	return results, nil
}

// MTRMonitor is a controllable single-target MTR session. Snapshots are
// delivered on the channel returned by Snapshots using the same semantics as
// MTRStream: one snapshot per completed cycle, then a final Done=true snapshot
// before the channel closes. Pause stops the runner from starting new cycles
// (an in-flight cycle may finish); Resume continues accumulating the same
// statistics; Reset discards accumulated statistics, clears the discovered
// path-length cap and restarts from cycle 1 (longer routes are normally
// rediscovered automatically after the configured number of consecutive
// cycles miss the destination).
type MTRMonitor struct {
	target    string
	snapshots chan *MTRSnapshot
	control   chan mtr.Control
	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once

	controlMu       sync.Mutex
	pendingControls []mtr.Control
	controlReady    chan struct{}
	controlWG       sync.WaitGroup
}

func newMTRMonitor(ctx context.Context, target string, opt MTROptions, withControl bool) (*MTRMonitor, error) {
	norm, err := normalizeMTROptions(opt)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rt, err := openRuntime(norm.Options)
	if err != nil {
		return nil, err
	}
	addr, fam, perr := prepareTarget(ctx, target, norm.Options, rt.familyError)
	if perr != nil {
		rt.close()
		return nil, perr
	}
	monCtx, cancel := context.WithCancel(ctx)
	nr := newNameResolver(monCtx, norm.ResolveRDNS)
	m := &MTRMonitor{
		target:    target,
		snapshots: make(chan *MTRSnapshot, 4),
		cancel:    cancel,
		done:      make(chan struct{}),
	}
	if withControl {
		m.control = make(chan mtr.Control, 8)
		m.controlReady = make(chan struct{}, 1)
		m.controlWG.Add(1)
		go func() {
			defer m.controlWG.Done()
			m.pumpControls()
		}()
	}
	go m.loop(monCtx, rt, nr, addr, fam, norm, target)
	return m, nil
}

func (m *MTRMonitor) loop(ctx context.Context, rt *runtime, nr *nameResolver, addr net.IP, fam engine.Family, norm MTROptions, target string) {
	defer close(m.done)
	defer close(m.snapshots)
	defer nr.Close()
	defer rt.close()
	sem := make(chan struct{}, norm.Parallel)
	probeFn := makeMTRProbe(rt.pr, sem, addr, fam, nr)
	lastCycle := 0
	sendSnapshot := func(snap *MTRSnapshot) {
		select {
		case m.snapshots <- snap:
		case <-ctx.Done():
		}
	}
	runner := mtr.NewRunner(mtr.Config{
		FirstHop:             norm.FirstHop,
		MaxHops:              norm.MaxHops,
		Queries:              norm.Queries,
		Cycles:               norm.Cycles,
		Interval:             norm.Interval,
		RediscoveryThreshold: norm.RediscoveryThreshold,
		Probe:                probeFn,
		Control:              m.control,
		OnCycle: func(cycle int, rep mtr.Report) {
			if ctx.Err() != nil {
				return
			}
			lastCycle = cycle
			snap := &MTRSnapshot{
				Target: target,
				Cycle:  cycle,
				Report: convertMTRReport(rep, target, addr, norm.Protocol, nr),
			}
			sendSnapshot(snap)
		},
		OnRediscovery: func() {
			if ctx.Err() != nil {
				return
			}
			sendSnapshot(&MTRSnapshot{
				Target:        target,
				Cycle:         lastCycle,
				Rediscovering: true,
			})
		},
	})
	finalRep := runner.Run(ctx)
	if nr.Enabled() && ctx.Err() == nil {
		nr.WaitFor(ctx, collectHosts(finalRep))
	}
	pub := convertMTRReport(finalRep, target, addr, norm.Protocol, nr)
	finalSnap := &MTRSnapshot{
		Target: target,
		Cycle:  finalRep.Cycles,
		Report: pub,
		Done:   true,
		Err:    finalRep.Err,
	}
	sent := false
	select {
	case m.snapshots <- finalSnap:
		sent = true
	default:
	}
	if !sent {
		select {
		case m.snapshots <- finalSnap:
		case <-ctx.Done():
			select {
			case m.snapshots <- finalSnap:
			default:
			}
		}
	}
}

// NewMTRMonitor opens the engine, resolves target and starts a controllable
// MTR session. Errors are reported synchronously.
func NewMTRMonitor(ctx context.Context, target string, opt MTROptions) (*MTRMonitor, error) {
	return newMTRMonitor(ctx, target, opt, true)
}

// Snapshots returns the snapshot channel for the session.
func (m *MTRMonitor) Snapshots() <-chan *MTRSnapshot { return m.snapshots }

func (m *MTRMonitor) pumpControls() {
	defer close(m.control)
	for {
		m.controlMu.Lock()
		if len(m.pendingControls) == 0 {
			m.controlMu.Unlock()
			select {
			case <-m.controlReady:
				continue
			case <-m.done:
				return
			}
		}
		c := m.pendingControls[0]
		m.pendingControls = m.pendingControls[1:]
		m.controlMu.Unlock()
		select {
		case m.control <- c:
		case <-m.done:
			return
		}
	}
}

// sendControl queues a control command without blocking the UI. Commands are
// delivered in order by pumpControls, so rapid key presses are never dropped.
func (m *MTRMonitor) sendControl(c mtr.Control) {
	if m == nil || m.control == nil {
		return
	}
	select {
	case <-m.done:
		return
	default:
	}
	m.controlMu.Lock()
	m.pendingControls = append(m.pendingControls, c)
	m.controlMu.Unlock()
	select {
	case m.controlReady <- struct{}{}:
	default:
	}
}

// Pause stops new cycles from starting. An in-flight cycle finishes normally.
func (m *MTRMonitor) Pause() { m.sendControl(mtr.ControlPause) }

// Resume continues sampling after Pause using the accumulated statistics.
func (m *MTRMonitor) Resume() { m.sendControl(mtr.ControlResume) }

// Reset discards accumulated statistics so the next cycle starts from cycle 1.
func (m *MTRMonitor) Reset() { m.sendControl(mtr.ControlReset) }

// Close cancels the session and waits for its background goroutine to exit.
// It is safe to call Close multiple times.
func (m *MTRMonitor) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		if m.cancel != nil {
			m.cancel()
		}
		if m.done != nil {
			<-m.done
		}
		m.controlWG.Wait()
	})
}

// MTRStream runs a single-target MTR session and sends one deep-copied
// snapshot after each completed cycle. A transient status snapshot with
// Rediscovering=true (and Report=nil) is sent when a full-range path
// rediscovery scan starts; it is not counted as a cycle. When the session ends
// (Cycles reached, cancellation or error) a final snapshot with Done=true is
// sent and the channel is closed. Snapshot sends respect ctx cancellation so a
// consumer that stops reading cannot block the producer forever once ctx is
// canceled.
//
// The session opens the engine and resolves the target before returning, so
// permission and address errors are reported synchronously. With Cycles <= 0
// the stream runs until ctx is canceled. If ResolveRDNS is enabled, hostnames
// may appear in later snapshots as asynchronous lookups complete. A longer
// route is rediscovered automatically after the configured consecutive misses; if
// confirmed at a higher TTL, statistics reset and the next snapshot restarts at
// cycle 1.
func MTRStream(ctx context.Context, target string, opt MTROptions) (<-chan *MTRSnapshot, error) {
	m, err := newMTRMonitor(ctx, target, opt, false)
	if err != nil {
		return nil, err
	}
	return m.snapshots, nil
}

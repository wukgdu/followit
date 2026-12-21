package mtr

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

// HopStats mirrors the public per-hop statistics shape inside the MTR engine.
type HopStats struct {
	TTL       int
	Hosts     []string
	Hostnames map[string]string
	MPLS      map[string][]engine.MPLSStackEntry
	Sent      int
	Recv      int
	LossPct   float64
	Last      time.Duration
	Avg       time.Duration
	Best      time.Duration
	Worst     time.Duration
	StDev     time.Duration
}

// Report is the internal cumulative MTR report produced by a Runner.
type Report struct {
	Cycles   int
	Hops     []HopStats
	Started  time.Time
	Finished time.Time
	Err      error
}

// ProbeFunc executes one probe for the configured target at ttl.
type ProbeFunc func(ctx context.Context, ttl int) probe.Result

// Control commands accepted by Runner when Config.Control is set.
type Control int

const (
	// ControlPause pauses sampling before the next cycle.
	ControlPause Control = iota
	// ControlResume resumes paused sampling.
	ControlResume
	// ControlReset discards accumulated statistics and restarts from cycle 1.
	ControlReset
)

// Config configures a single-target MTR Runner.
type Config struct {
	FirstHop int
	MaxHops  int
	Queries  int
	Cycles   int
	Interval time.Duration
	Probe    ProbeFunc
	OnCycle  func(cycle int, rep Report)
	// OnRediscovery is called when a full-range rediscovery scan starts
	// after a completed cycle lost the destination; it is not a counted cycle.
	OnRediscovery func()
	// RediscoveryThreshold is the number of consecutive destination-missed
	// cycles before a full-range rediscovery scan starts; default 3.
	RediscoveryThreshold int
	Sleep                func(ctx context.Context, d time.Duration) error // test hook
	Now                  func() time.Time                                 // test hook
	Control              <-chan Control                                   // optional pause/resume/reset channel
}

// Runner drives sequential MTR cycles for one target, keeping per-TTL
// accumulators and emitting a deep-copied snapshot after every completed
// cycle. The first cycle schedules the full TTL range; once a destination TTL
// is observed, queued/in-flight probes at higher TTLs are skipped or canceled
// within the same cycle, and later cycles probe only up to the discovered
// destination TTL. Remaining queries at or below the destination TTL finish so
// per-hop Sent stays equal across the reported path.
//
// Path-length changes: once a destination TTL is observed, later cycles probe
// only FirstHop..minDestTTL to keep Sent equal across hops. A shorter route is
// picked up automatically when a lower destination TTL wins. If
// RediscoveryThreshold consecutive cycles have no destination response at all
// for the current minDestTTL, the next cycle temporarily probes the full
// FirstHop..MaxHops range; if the destination is confirmed at a higher TTL,
// accumulated statistics are reset
// automatically (cycles restart at 1) before normal capped sampling resumes,
// preserving equal Sent across the new path. ControlReset clears the path cap
// and statistics as before.
type Runner struct {
	cfg Config
	now func() time.Time

	mu           sync.Mutex
	accumulators map[int]*HopAccumulator
	started      time.Time
	cyclesDone   int
	minDestTTL   int
	destMisses   int                          // consecutive completed cycles without any destination response
	cancels      map[int][]context.CancelFunc // per-TTL in-flight cancel funcs for current cycle
	paused       bool
	control      <-chan Control
	fatalErr     error
	rediscover   bool
}

// DefaultRediscoveryThreshold is the default number of consecutive
// destination-missed cycles before a full-range rediscovery scan starts.
const DefaultRediscoveryThreshold = 3

// NewRunner creates a Runner.
func NewRunner(cfg Config) *Runner {
	if cfg.FirstHop <= 0 {
		cfg.FirstHop = 1
	}
	if cfg.MaxHops <= 0 {
		cfg.MaxHops = 30
	}
	if cfg.FirstHop > cfg.MaxHops {
		cfg.FirstHop = cfg.MaxHops
	}
	if cfg.Queries <= 0 {
		cfg.Queries = 1
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Second
	}
	if cfg.RediscoveryThreshold <= 0 {
		cfg.RediscoveryThreshold = DefaultRediscoveryThreshold
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = waitInterval
	}
	return &Runner{
		cfg:          cfg,
		now:          now,
		accumulators: make(map[int]*HopAccumulator),
		control:      cfg.Control,
	}
}

func (r *Runner) applyControl(c Control) {
	switch c {
	case ControlPause:
		r.paused = true
	case ControlResume:
		r.paused = false
	case ControlReset:
		r.resetStatsLocked()
	}
}

func (r *Runner) resetStatsStateLocked(destTTL int) {
	r.accumulators = make(map[int]*HopAccumulator)
	r.cyclesDone = 0
	r.minDestTTL = destTTL
	r.cancels = nil
	r.started = r.now()
	r.destMisses = 0
	r.rediscover = false
}

func (r *Runner) resetStatsLocked() {
	r.mu.Lock()
	r.resetStatsStateLocked(0)
	r.mu.Unlock()
}

// waitForRun processes control messages until the runner may start a cycle.
// It returns false when ctx is canceled.
func (r *Runner) waitForRun(ctx context.Context) bool {
	for {
		if r.paused {
			if r.control == nil {
				r.paused = false
				continue
			}
			select {
			case c, ok := <-r.control:
				if !ok {
					r.control = nil
					continue
				}
				r.applyControl(c)
			case <-ctx.Done():
				return false
			}
			continue
		}
		if r.control == nil {
			return ctx.Err() == nil
		}
		select {
		case c, ok := <-r.control:
			if !ok {
				r.control = nil
				continue
			}
			r.applyControl(c)
		case <-ctx.Done():
			return false
		default:
			return true
		}
	}
}

// processDuringCycle handles control messages queued while a cycle ran. A
// reset discards the just-completed cycle and reports true.
func (r *Runner) processDuringCycle() (reset bool) {
	for r.control != nil {
		select {
		case c, ok := <-r.control:
			if !ok {
				r.control = nil
				return reset
			}
			if c == ControlReset {
				r.resetStatsLocked()
				reset = true
			} else {
				r.applyControl(c)
			}
		default:
			return reset
		}
	}
	return reset
}

func waitInterval(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r *Runner) accumulator(ttl int) *HopAccumulator {
	r.mu.Lock()
	defer r.mu.Unlock()
	acc := r.accumulators[ttl]
	if acc == nil {
		acc = NewHopAccumulator(ttl)
		r.accumulators[ttl] = acc
	}
	return acc
}

func (r *Runner) noteFatal(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	if r.fatalErr == nil {
		r.fatalErr = err
	}
	r.mu.Unlock()
}

func (r *Runner) fatalError() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fatalErr
}

func (r *Runner) noteDestination(ttl int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.destMisses = 0
	if r.minDestTTL != 0 && r.minDestTTL <= ttl {
		return
	}
	r.minDestTTL = ttl
	for t, cancels := range r.cancels {
		if t > ttl {
			for _, cancel := range cancels {
				cancel()
			}
		}
	}
}

func (r *Runner) probeTTLs() []int {
	r.mu.Lock()
	limit := r.cfg.MaxHops
	if r.minDestTTL > 0 && r.minDestTTL < limit {
		limit = r.minDestTTL
	}
	r.mu.Unlock()
	if limit < r.cfg.FirstHop {
		return nil
	}
	ttls := make([]int, 0, limit-r.cfg.FirstHop+1)
	for ttl := r.cfg.FirstHop; ttl <= limit; ttl++ {
		ttls = append(ttls, ttl)
	}
	return ttls
}

func (r *Runner) destinationTTL() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.minDestTTL
}

func (r *Runner) noteDestinationMiss() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.minDestTTL <= 0 {
		r.destMisses = 0
		return
	}
	r.destMisses++
	if r.destMisses >= r.cfg.RediscoveryThreshold {
		r.rediscover = true
		r.destMisses = 0
	}
}

// beginRediscovery enters the temporary full-range path-discovery mode and
// returns the destination TTL that was previously in effect.
func (r *Runner) beginRediscovery() (oldDest int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.rediscover || r.minDestTTL <= 0 {
		r.rediscover = false
		return 0, false
	}
	oldDest = r.minDestTTL
	r.rediscover = false
	r.destMisses = 0
	r.minDestTTL = 0
	return oldDest, true
}

// finishRediscovery applies the outcome of a full-range discovery cycle.
// Growth confirmed at a higher destination TTL resets statistics so the new
// path starts at cycle 1 with equal Sent; same/lower destination TTLs retain
// statistics, and cancellation/failure restores the previous cap.
func (r *Runner) finishRediscovery(ctx context.Context, oldDest int, sawDestination bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	newDest := r.minDestTTL
	switch {
	case ctx.Err() != nil || r.fatalErr != nil || !sawDestination || newDest == 0:
		r.minDestTTL = oldDest
	case newDest > oldDest:
		r.resetStatsStateLocked(newDest)
	default:
		// Same TTL (transient loss) or shorter path: keep history and use
		// the newly observed destination cap.
	}
}

// runCycle probes the current path once and optionally records statistics.
// Path discovery calls it with record=false while minDestTTL is temporarily
// cleared so the full FirstHop..MaxHops range is probed.
func (r *Runner) runCycle(ctx context.Context, record bool) (sawDestination bool) {
	ttls := r.probeTTLs()
	r.mu.Lock()
	r.cancels = make(map[int][]context.CancelFunc)
	r.mu.Unlock()
	var sawDest atomic.Bool

	var wg sync.WaitGroup
	for _, ttl := range ttls {
		for q := 0; q < r.cfg.Queries; q++ {
			wg.Add(1)
			go func(ttl int) {
				defer wg.Done()
				pctx, cancel := context.WithCancel(ctx)
				defer cancel()

				r.mu.Lock()
				if r.minDestTTL > 0 && ttl > r.minDestTTL {
					r.mu.Unlock()
					return
				}
				r.cancels[ttl] = append(r.cancels[ttl], cancel)
				r.mu.Unlock()

				if pctx.Err() != nil {
					return
				}
				res := r.cfg.Probe(pctx, ttl)
				if res.Outcome == probe.OutcomeError && errors.Is(res.Err, engine.ErrReadFailed) {
					r.noteFatal(res.Err)
				}
				if res.Outcome == probe.OutcomeDestination {
					sawDest.Store(true)
					r.noteDestination(ttl)
				}
				if !record {
					return
				}
				// Probes at TTLs above an already discovered destination are
				// truncated from the report; do not spend time/statistics on
				// their late or canceled results.
				r.mu.Lock()
				minDest := r.minDestTTL
				r.mu.Unlock()
				if minDest > 0 && ttl > minDest {
					return
				}
				r.accumulator(ttl).Add(res)
			}(ttl)
		}
	}
	wg.Wait()

	r.mu.Lock()
	r.cancels = nil
	r.mu.Unlock()
	return sawDest.Load()
}

func (r *Runner) snapshot() Report {
	r.mu.Lock()
	limit := r.cfg.MaxHops
	if r.minDestTTL > 0 && r.minDestTTL < limit {
		limit = r.minDestTTL
	}
	cycles := r.cyclesDone
	started := r.started
	accs := make(map[int]*HopAccumulator, len(r.accumulators))
	for ttl, acc := range r.accumulators {
		accs[ttl] = acc
	}
	r.mu.Unlock()
	rep := Report{
		Cycles:   cycles,
		Started:  started,
		Finished: r.now(),
	}
	for ttl := r.cfg.FirstHop; ttl <= limit; ttl++ {
		if acc := accs[ttl]; acc != nil {
			rep.Hops = append(rep.Hops, acc.Snapshot())
		} else {
			rep.Hops = append(rep.Hops, HopStats{TTL: ttl, Hosts: []string{}, Hostnames: map[string]string{}})
		}
	}
	return rep
}

// Run executes MTR cycles until Cycles are completed (when Cycles > 0), ctx
// is canceled (when Cycles == 0 or before completion), or a fatal raw receiver
// read error aborts the session. The returned report is an independent deep
// copy with partial statistics and Err=ctx.Err() on cancellation or the fatal
// read error.
func (r *Runner) Run(ctx context.Context) Report {
	r.mu.Lock()
	r.started = r.now()
	r.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return r.report(err)
		}
		if !r.waitForRun(ctx) {
			return r.report(ctx.Err())
		}
		if oldDest, ok := r.beginRediscovery(); ok {
			if r.cfg.OnRediscovery != nil {
				r.cfg.OnRediscovery()
			}
			saw := r.runCycle(ctx, false)
			r.finishRediscovery(ctx, oldDest, saw)
			if err := ctx.Err(); err != nil {
				return r.report(err)
			}
			if fatal := r.fatalError(); fatal != nil {
				return r.report(fatal)
			}
			if r.processDuringCycle() {
				continue
			}
			reset, err := r.sleepBetweenCycles(ctx)
			if err != nil {
				return r.report(err)
			}
			if reset {
				continue
			}
			continue
		}
		oldDest := r.destinationTTL()
		sawDestination := r.runCycle(ctx, true)
		if err := ctx.Err(); err != nil {
			return r.report(err)
		}
		if fatal := r.fatalError(); fatal != nil {
			return r.report(fatal)
		}
		if r.processDuringCycle() {
			// Reset discards the cycle that was in progress so statistics
			// restart cleanly from cycle 1.
			continue
		}
		if oldDest > 0 && !sawDestination {
			r.noteDestinationMiss()
		}
		r.mu.Lock()
		r.cyclesDone++
		cycle := r.cyclesDone
		r.mu.Unlock()
		snap := r.snapshot()
		if r.cfg.OnCycle != nil {
			r.cfg.OnCycle(cycle, snap)
		}
		if r.cfg.Cycles > 0 && cycle >= r.cfg.Cycles {
			return r.report(nil)
		}
		reset, err := r.sleepBetweenCycles(ctx)
		if err != nil {
			return r.report(err)
		}
		if reset {
			continue
		}
	}
}

// sleepBetweenCycles waits one Interval while also serving control messages so
// a Pause takes effect without waiting out the interval and a Reset can cancel
// the remaining wait and start a fresh cycle 1 promptly.
func (r *Runner) sleepBetweenCycles(ctx context.Context) (reset bool, err error) {
	if r.control == nil {
		if err := r.cfg.Sleep(ctx, r.cfg.Interval); err != nil {
			return false, err
		}
		return false, nil
	}
	sleepCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- r.cfg.Sleep(sleepCtx, r.cfg.Interval)
	}()
	for {
		select {
		case err := <-done:
			if err != nil {
				if sleepCtx.Err() != nil && ctx.Err() == nil {
					// The interval was interrupted by an already-applied
					// control action.
					return reset, nil
				}
				return false, err
			}
			return reset, nil
		case c, ok := <-r.control:
			if !ok {
				r.control = nil
				continue
			}
			if c == ControlReset {
				r.resetStatsLocked()
				cancel()
				<-done
				return true, nil
			}
			r.applyControl(c)
			if r.paused {
				cancel()
				<-done
				return false, nil
			}
		}
	}
}

func (r *Runner) report(err error) Report {
	rep := r.snapshot()
	rep.Err = err
	return rep
}

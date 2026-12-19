package followit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/wukgdu/followit/internal/probe"
)

// PingOptions controls ICMP echo probing.
type PingOptions struct {
	Count       int             // number of echo requests; 0 = run until ctx is canceled
	Interval    time.Duration   // wait between request sends; default 1s, minimum 1ms
	Timeout     time.Duration   // per-reply timeout; default 3s
	MaxInFlight int             // maximum concurrent probes; default 32
	IPVersion   IPVersion       // default IPAny
	PayloadSize int             // ICMP Echo data bytes, default 56 (minimum 8)
	Source      string          // optional local source IP literal
	Sequential  bool            // wait for each reply/timeout before scheduling the next request
	OnResolved  func(net.IP)    // optional; called once after target resolution
	OnReply     func(PingReply) // optional; called once per completed probe
}

const (
	defaultPingMaxInFlight = 32
	minPingInterval        = time.Millisecond
)

// PingReply is the result of one ICMP echo request.
type PingReply struct {
	Seq    int
	Addr   net.IP
	RTT    time.Duration
	TTL    int // received IP TTL / IPv6 Hop Limit; 0 when unavailable
	Status ProbeStatus
	Err    error
}

// PingResult holds cumulative statistics for a Ping run. Err carries
// target-level errors, cancellation, or a fatal receiver read failure.
type PingResult struct {
	Target      string
	Addr        net.IP
	PayloadSize int
	Sent        int
	Received    int
	LossPct     float64
	Min         time.Duration
	Avg         time.Duration
	Max         time.Duration
	Started     time.Time
	Finished    time.Time
	Err         error
}

func normalizePingOptions(opt PingOptions) (PingOptions, error) {
	if opt.Count < 0 {
		return opt, fmt.Errorf("%w: count must not be negative", ErrInvalidArg)
	}
	if opt.Interval < 0 {
		return opt, fmt.Errorf("%w: interval must not be negative", ErrInvalidArg)
	}
	if opt.Interval == 0 {
		opt.Interval = time.Second
	}
	if opt.Interval < minPingInterval {
		return opt, fmt.Errorf("%w: interval must be at least %s", ErrInvalidArg, minPingInterval)
	}
	if opt.MaxInFlight < 0 {
		return opt, fmt.Errorf("%w: max in-flight must not be negative", ErrInvalidArg)
	}
	if opt.MaxInFlight == 0 {
		opt.MaxInFlight = defaultPingMaxInFlight
	}
	if opt.Timeout < 0 {
		return opt, fmt.Errorf("%w: timeout must not be negative", ErrInvalidArg)
	}
	base, err := normalizeOptions(Options{
		Protocol:    ProtocolICMP,
		IPVersion:   opt.IPVersion,
		Timeout:     opt.Timeout,
		PayloadSize: opt.PayloadSize,
		Source:      opt.Source,
	}, false)
	if err != nil {
		return opt, err
	}
	opt.IPVersion = base.IPVersion
	opt.Timeout = base.Timeout
	opt.PayloadSize = base.PayloadSize
	opt.Source = base.Source
	return opt, nil
}

func pingReplyFromProbe(seq int, res probe.Result) PingReply {
	reply := PingReply{Seq: seq, TTL: res.TTL}
	switch res.Outcome {
	case probe.OutcomeDestination:
		reply.Status = StatusDestination
		reply.Addr = cloneIP(res.Addr)
		reply.RTT = res.RTT
	case probe.OutcomeTimeout:
		reply.Status = StatusTimeout
	case probe.OutcomeHop:
		reply.Status = StatusHop
		reply.Addr = cloneIP(res.Addr)
		reply.RTT = res.RTT
	case probe.OutcomeUnreachable:
		reply.Status = StatusUnreachable
		reply.Addr = cloneIP(res.Addr)
		reply.RTT = res.RTT
	default:
		reply.Status = StatusError
		reply.Err = res.Err
		if reply.Err == nil {
			reply.Err = errors.New("followit: probe error")
		}
	}
	return reply
}

const pingTTL = 64

// Ping sends ICMP Echo requests to one target and returns cumulative
// statistics. Count 0 runs until ctx is canceled. Interval defaults to 1s and
// must be at least 1ms. MaxInFlight defaults to 32; when all slots are busy,
// due sends wait for a completion (backpressure) instead of launching
// unbounded probes or dropping requests. Individual echo failures (timeouts,
// unreachable responses, and local probe errors) are delivered via
// PingOptions.OnReply and counted as losses; a fatal raw receiver read failure
// stops scheduling new probes and is returned in PingResult.Err (as well as
// the triggering reply's Err). Target resolution or other engine failures are
// returned in PingResult.Err, while initialization and option validation errors
// are returned directly. Callers must drain replies promptly or cancel ctx if
// OnReply blocks.
func Ping(ctx context.Context, target string, opt PingOptions) (*PingResult, error) {
	norm, err := normalizePingOptions(opt)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	baseOpt, err := normalizeOptions(Options{
		Protocol:    ProtocolICMP,
		IPVersion:   norm.IPVersion,
		Timeout:     norm.Timeout,
		PayloadSize: norm.PayloadSize,
		Source:      norm.Source,
	}, false)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	result := &PingResult{
		Target:      target,
		PayloadSize: norm.PayloadSize,
		Started:     started,
	}
	if target == "" {
		result.Finished = time.Now()
		result.Err = fmt.Errorf("%w: empty target", ErrNoAddress)
		return result, nil
	}
	rt, err := openRuntime(baseOpt)
	if err != nil {
		return nil, err
	}
	defer rt.close()
	addr, fam, perr := prepareTarget(ctx, target, baseOpt, rt.familyError)
	if perr != nil {
		result.Finished = time.Now()
		result.Err = perr
		return result, nil
	}
	result.Addr = cloneIP(addr)
	if norm.OnResolved != nil {
		norm.OnResolved(cloneIP(addr))
	}

	type pingOutcome struct {
		seq int
		res probe.Result
	}
	results := make(chan pingOutcome)
	timer := time.NewTimer(0)
	defer timer.Stop()
	timerC := timer.C
	ctxDone := ctx.Done()

	sent := 0
	inFlight := 0
	received := 0
	var minRTT, maxRTT, totalRTT time.Duration
	doneSending := false
	canceled := false
	sawCanceled := false
	sendDue := false
	var fatalErr error

	stopTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}

	handle := func(out pingOutcome) {
		reply := pingReplyFromProbe(out.seq, out.res)
		if reply.Status == StatusDestination {
			received++
			if received == 1 || reply.RTT < minRTT {
				minRTT = reply.RTT
			}
			if received == 1 || reply.RTT > maxRTT {
				maxRTT = reply.RTT
			}
			totalRTT += reply.RTT
		}
		if reply.Status == StatusError && errors.Is(reply.Err, ErrReadFailed) && fatalErr == nil {
			fatalErr = reply.Err
		}
		if out.res.Outcome == probe.OutcomeError && ctx.Err() != nil {
			sawCanceled = true
		}
		if norm.OnReply != nil {
			if !(ctx.Err() != nil && reply.Status != StatusDestination) {
				norm.OnReply(reply)
			}
		}
	}

	sendOne := func() {
		if !sendDue || doneSending || canceled {
			return
		}
		if ctx.Err() != nil {
			canceled = true
			doneSending = true
			sendDue = false
			timerC = nil
			stopTimer()
			return
		}
		if norm.Sequential && inFlight > 0 {
			return
		}
		if inFlight >= norm.MaxInFlight {
			return
		}
		sendDue = false
		sent++
		seq := sent
		inFlight++
		go func(seq int) {
			res := rt.pr.Probe(ctx, pingTTL, addr, fam)
			results <- pingOutcome{seq: seq, res: res}
		}(seq)
		if norm.Count > 0 && sent >= norm.Count {
			doneSending = true
			timerC = nil
			stopTimer()
		} else if norm.Sequential {
			timerC = nil
		} else {
			timer.Reset(norm.Interval)
			timerC = timer.C
		}
	}

	for {
		if doneSending && inFlight == 0 {
			break
		}
		sendOne()
		if doneSending && inFlight == 0 {
			break
		}
		var sendC <-chan time.Time
		if !doneSending && !sendDue && timerC != nil {
			sendC = timerC
		}
		select {
		case <-sendC:
			timerC = nil
			sendDue = true
		case out := <-results:
			inFlight--
			handle(out)
			if fatalErr != nil && !doneSending {
				doneSending = true
				sendDue = false
				timerC = nil
				stopTimer()
			}
			if norm.Sequential && inFlight == 0 && !doneSending && !canceled && ctx.Err() == nil && !sendDue {
				timer.Reset(norm.Interval)
				timerC = timer.C
			}
		case <-ctxDone:
			ctxDone = nil
			canceled = true
			doneSending = true
			sendDue = false
			timerC = nil
			stopTimer()
		}
	}

	result.Sent = sent
	result.Received = received
	if sent > 0 {
		result.LossPct = float64(sent-received) / float64(sent) * 100
	}
	if received > 0 {
		result.Min = minRTT
		result.Max = maxRTT
		result.Avg = totalRTT / time.Duration(received)
	}
	result.Finished = time.Now()
	if canceled || sawCanceled {
		result.Err = ctx.Err()
		if result.Err == nil {
			result.Err = context.Canceled
		}
	} else if fatalErr != nil {
		result.Err = fatalErr
	}
	return result, nil
}

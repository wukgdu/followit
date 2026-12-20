// Package probe implements ICMP, UDP and TCP probes on top of the shared
// engine receiver. Platform-specific socket options live in build-tagged files.
package probe

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/wukgdu/followit/internal/engine"
)

// Kind selects the probe protocol.
type Kind int

const (
	KindICMP Kind = iota
	KindUDP
	KindTCP
)

// Outcome is the high-level result of a probe.
type Outcome int

const (
	OutcomeTimeout Outcome = iota
	OutcomeHop
	OutcomeDestination
	OutcomeUnreachable
	OutcomeError
)

// Result is the outcome of one probe attempt.
type Result struct {
	Outcome Outcome
	Addr    net.IP
	RTT     time.Duration
	TTL     int // received IP TTL / IPv6 Hop Limit when available
	MPLS    []engine.MPLSStackEntry
	Err     error
	Sent    bool // true when the probe was actually put on the wire
}

// Engine is the subset of the shared engine used by probes. It is satisfied
// by *engine.Engine and is an interface so probe flows can be unit tested
// without raw sockets.
type Engine interface {
	RegisterICMP(target net.IP, fam engine.Family) (*engine.Pending, error)
	RegisterUDP(target net.IP, fam engine.Family) (*engine.Pending, error)
	BindUDPSourcePort(p *engine.Pending, srcPort int) error
	RegisterTCPBound(target net.IP, fam engine.Family, dstPort, localPort int) (*engine.Pending, error)
	SendICMP(p *engine.Pending, ttl, payloadSize int) error
	Complete(p *engine.Pending, outcome engine.Outcome, peer net.IP) (engine.Notification, bool)
	Unregister(p *engine.Pending)
	Now() time.Time
}

// bindEphemeralFunc is a test seam for injecting local TCP bind failures.
var bindEphemeralFunc = bindEphemeral

// Config configures a Prober.
type Config struct {
	Engine      Engine
	Kind        Kind
	Timeout     time.Duration
	PayloadSize int
	Port        int // destination port for UDP/TCP
	Source      net.IP
}

// Prober sends and waits for individual probes using a shared Engine.
type Prober struct {
	cfg Config
}

// New creates a Prober.
func New(cfg Config) *Prober {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.PayloadSize <= 0 {
		cfg.PayloadSize = 56
	}
	return &Prober{cfg: cfg}
}

// Probe performs one probe for target at TTL.
func (p *Prober) Probe(ctx context.Context, ttl int, target net.IP, fam engine.Family) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Result{Outcome: OutcomeError, Err: err}
	}
	target = engine.NormalizeIP(target)
	if target == nil {
		return Result{Outcome: OutcomeError, Err: errors.New("followit: invalid target IP")}
	}
	switch p.cfg.Kind {
	case KindICMP:
		return p.probeICMP(ctx, ttl, target, fam)
	case KindUDP:
		return p.probeUDP(ctx, ttl, target, fam)
	case KindTCP:
		return p.probeTCP(ctx, ttl, target, fam)
	default:
		return Result{Outcome: OutcomeError, Err: errors.New("followit: unsupported probe protocol")}
	}
}

func (p *Prober) probeICMP(ctx context.Context, ttl int, target net.IP, fam engine.Family) Result {
	pend, err := p.cfg.Engine.RegisterICMP(target, fam)
	if err != nil {
		return Result{Outcome: OutcomeError, Err: err}
	}
	if err := ctx.Err(); err != nil {
		p.cfg.Engine.Unregister(pend)
		return Result{Outcome: OutcomeError, Err: err}
	}
	if err := p.cfg.Engine.SendICMP(pend, ttl, p.cfg.PayloadSize); err != nil {
		p.cfg.Engine.Unregister(pend)
		return Result{Outcome: OutcomeError, Err: err}
	}
	return p.waitPending(ctx, pend, true)
}

func (p *Prober) probeUDP(ctx context.Context, ttl int, target net.IP, fam engine.Family) Result {
	pend, err := p.cfg.Engine.RegisterUDP(target, fam)
	if err != nil {
		return Result{Outcome: OutcomeError, Err: err}
	}
	if err := ctx.Err(); err != nil {
		p.cfg.Engine.Unregister(pend)
		return Result{Outcome: OutcomeError, Err: err}
	}
	network := "udp4"
	if fam == engine.FamilyV6 {
		network = "udp6"
	}
	dialer := &net.Dialer{
		Timeout: p.cfg.Timeout,
		Control: controlTTL(fam, ttl),
	}
	if src := p.sourceFor(fam); src != nil {
		dialer.LocalAddr = &net.UDPAddr{IP: src}
	}
	dst := net.JoinHostPort(target.String(), strconv.Itoa(pend.DestinationPort()))
	conn, err := dialer.DialContext(ctx, network, dst)
	if err != nil {
		p.cfg.Engine.Unregister(pend)
		return Result{Outcome: OutcomeError, Err: err}
	}
	// Keep the connected UDP socket open until the probe completes so the OS
	// does not immediately reuse the bound local source port while this probe
	// is still pending. The source port is part of the reply-matching tuple.
	defer conn.Close()
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || localAddr.Port <= 0 {
		p.cfg.Engine.Unregister(pend)
		return Result{Outcome: OutcomeError, Err: errors.New("followit: UDP socket has no local port")}
	}
	if err := p.cfg.Engine.BindUDPSourcePort(pend, localAddr.Port); err != nil {
		p.cfg.Engine.Unregister(pend)
		return Result{Outcome: OutcomeError, Err: err}
	}
	payload := make([]byte, p.cfg.PayloadSize)
	if p.cfg.PayloadSize < 8 {
		payload = make([]byte, 8)
	}
	pend.MarkSent(p.cfg.Engine.Now())
	if _, werr := conn.Write(payload); werr != nil {
		p.cfg.Engine.Unregister(pend)
		return Result{Outcome: OutcomeError, Err: werr}
	}
	return p.waitPending(ctx, pend, true)
}

const tcpBindRetries = 32

func (p *Prober) probeTCP(ctx context.Context, ttl int, target net.IP, fam engine.Family) Result {
	var lastErr error
	for attempt := 0; attempt < tcpBindRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return Result{Outcome: OutcomeError, Err: err}
		}
		res, retry := p.probeTCPAttempt(ctx, ttl, target, fam)
		if !retry {
			return res
		}
		lastErr = res.Err
	}
	if lastErr == nil {
		lastErr = errors.New("followit: unable to bind a local TCP source port")
	}
	return Result{Outcome: OutcomeError, Err: lastErr}
}

// tcpAttempt represents one in-progress TCP connection attempt. setupCh
// receives the pending probe once its kernel-assigned local source port has
// been bound, read and registered; resultCh receives the final connect result
// (nil for SYN-ACK, a refused error for RST, or another error). cancel aborts
// the attempt and unblocks any in-flight connect.
type tcpAttempt struct {
	setupCh  <-chan *engine.Pending
	resultCh <-chan error
	cancel   func()
}

// probeTCPAttempt runs one TCP connect attempt. The platform helper binds the
// socket to source IP with port 0, reads the OS-assigned local port via
// getsockname, and registers the pending TCP probe before connect begins. The
// retry return is true for retryable local bind failures (EADDRINUSE, Windows
// WSAEACCES/excluded ranges, or an engine port/tuple collision), so the caller
// opens a fresh socket for the next attempt.
func (p *Prober) probeTCPAttempt(ctx context.Context, ttl int, target net.IP, fam engine.Family) (Result, bool) {
	if err := ctx.Err(); err != nil {
		return Result{Outcome: OutcomeError, Err: err}, false
	}
	var attempted atomic.Bool
	register := func(localPort int) (*engine.Pending, error) {
		return p.cfg.Engine.RegisterTCPBound(target, fam, p.cfg.Port, localPort)
	}
	onSent := func(pend *engine.Pending) {
		attempted.Store(true)
		pend.MarkSent(p.cfg.Engine.Now())
	}
	attempt := startTCPAttempt(ctx, fam, p.sourceFor(fam), target, p.cfg.Port, ttl, p.cfg.Timeout, register, onSent)
	setupIn := attempt.setupCh
	dialResultCh := attempt.resultCh
	cancel := attempt.cancel

	timer := time.NewTimer(p.cfg.Timeout)
	defer timer.Stop()

	var (
		pend        *engine.Pending
		pendC       <-chan engine.Notification
		dialDone    bool
		dialCh      <-chan error = dialResultCh
		dialErr     error
		dialSuccess bool
	)
	defer func() {
		cancel()
		if !dialDone {
			<-dialResultCh
			dialDone = true
		}
	}()

	setDialResult := func(derr error) {
		dialErr = derr
		dialSuccess = derr == nil || isConnRefused(derr)
	}
	ensureSetup := func() {
		if pend != nil || setupIn == nil {
			return
		}
		select {
		case pend = <-setupIn:
			pendC = pend.C
		default:
		}
		setupIn = nil
	}
	waitDial := func() {
		if !dialDone {
			derr := <-dialResultCh
			dialDone = true
			dialCh = nil
			setDialResult(derr)
		}
		ensureSetup()
	}
	finishDest := func() (Result, bool) {
		if pend == nil {
			return Result{}, false
		}
		if n, ok := p.cfg.Engine.Complete(pend, engine.OutcomeDestination, target); ok {
			pend = nil
			pendC = nil
			return notificationToResult(n, true), true
		}
		select {
		case n := <-pend.C:
			pend = nil
			pendC = nil
			return notificationToResult(n, true), true
		default:
			return Result{}, false
		}
	}
	finishNotification := func(n engine.Notification) Result {
		return notificationToResult(n, attempted.Load() || n.Outcome != engine.OutcomeError)
	}
	drainAfterUnregister := func() (Result, bool) {
		if pend == nil {
			return Result{}, false
		}
		pending := pend
		p.cfg.Engine.Unregister(pending)
		pend = nil
		pendC = nil
		select {
		case n := <-pending.C:
			return finishNotification(n), true
		default:
			return Result{}, false
		}
	}

	for {
		select {
		case got := <-setupIn:
			setupIn = nil
			pend = got
			pendC = pend.C
		case n := <-pendC:
			res := finishNotification(n)
			pend = nil
			pendC = nil
			return res, false
		case derr := <-dialCh:
			dialDone = true
			dialCh = nil
			setDialResult(derr)
			ensureSetup()

			if dialSuccess {
				if pend == nil {
					return Result{Outcome: OutcomeError, Err: errors.New("followit: TCP setup produced no pending probe")}, false
				}
				if res, ok := finishDest(); ok {
					return res, false
				}
				// Pending completed by the shared receiver just before the
				// connect result arrived; read that notification.
				n := <-pend.C
				pend = nil
				pendC = nil
				return finishNotification(n), false
			}

			if pend == nil {
				retry := isRetryableBindError(derr) || errors.Is(derr, engine.ErrTCPPortInUse)
				if ctxErr := ctx.Err(); ctxErr != nil {
					return Result{Outcome: OutcomeError, Err: ctxErr}, false
				}
				return Result{Outcome: OutcomeError, Err: derr}, retry
			}
			if !attempted.Load() || isDialSetupError(derr) {
				retry := isRetryableBindError(derr)
				if res, ok := drainAfterUnregister(); ok {
					return res, false
				}
				if ctxErr := ctx.Err(); ctxErr != nil {
					return Result{Outcome: OutcomeError, Err: ctxErr}, false
				}
				return Result{Outcome: OutcomeError, Err: derr}, retry
			}
			// A SYN was attempted but connect reported an error (for example an
			// intermediate ICMP error). Keep the pending entry alive: the shared
			// receiver may still deliver Time Exceeded, otherwise wait for timeout.
		case <-timer.C:
			cancel()
			waitDial()
			if dialSuccess {
				if res, ok := finishDest(); ok {
					return res, false
				}
			}
			if res, ok := drainAfterUnregister(); ok {
				return res, false
			}
			if dialDone && dialErr != nil && !attempted.Load() && isDialSetupError(dialErr) {
				return Result{Outcome: OutcomeError, Err: dialErr}, false
			}
			return Result{Outcome: OutcomeTimeout, Sent: attempted.Load()}, false
		case <-ctx.Done():
			cancel()
			waitDial()
			if dialSuccess {
				if res, ok := finishDest(); ok {
					return res, false
				}
			}
			if res, ok := drainAfterUnregister(); ok {
				return res, false
			}
			return Result{Outcome: OutcomeError, Err: ctx.Err(), Sent: attempted.Load()}, false
		}
	}
}

func (p *Prober) waitPending(ctx context.Context, pend *engine.Pending, sent bool) Result {
	timer := time.NewTimer(p.cfg.Timeout)
	defer timer.Stop()
	select {
	case n := <-pend.C:
		return notificationToResult(n, sent)
	case <-timer.C:
		p.cfg.Engine.Unregister(pend)
		select {
		case n := <-pend.C:
			return notificationToResult(n, sent)
		default:
		}
		return Result{Outcome: OutcomeTimeout, Sent: sent}
	case <-ctx.Done():
		p.cfg.Engine.Unregister(pend)
		select {
		case n := <-pend.C:
			return notificationToResult(n, sent)
		default:
		}
		return Result{Outcome: OutcomeError, Err: ctx.Err(), Sent: sent}
	}
}

func notificationToResult(n engine.Notification, sent bool) Result {
	if n.Outcome == engine.OutcomeError {
		return Result{Outcome: OutcomeError, Err: n.Err, Sent: sent}
	}
	res := Result{Sent: sent, Addr: n.Peer, RTT: n.RTT, TTL: n.TTL}
	if len(n.MPLS) > 0 {
		res.MPLS = append([]engine.MPLSStackEntry(nil), n.MPLS...)
	}
	switch n.Outcome {
	case engine.OutcomeHop:
		res.Outcome = OutcomeHop
	case engine.OutcomeDestination:
		res.Outcome = OutcomeDestination
	case engine.OutcomeUnreachable:
		res.Outcome = OutcomeUnreachable
	default:
		res.Outcome = OutcomeError
		res.Err = n.Err
	}
	return res
}

func (p *Prober) sourceFor(fam engine.Family) net.IP {
	src := engine.NormalizeIP(p.cfg.Source)
	if src == nil {
		return nil
	}
	if fam == engine.FamilyV4 && src.To4() != nil {
		return src
	}
	if fam == engine.FamilyV6 && src.To4() == nil {
		return src
	}
	return nil
}

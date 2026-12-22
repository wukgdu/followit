package engine

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Family identifies an IP address family.
type Family int

const (
	FamilyV4 Family = 4
	FamilyV6 Family = 6
)

// String implements fmt.Stringer.
func (f Family) String() string {
	switch f {
	case FamilyV4:
		return "ipv4"
	case FamilyV6:
		return "ipv6"
	default:
		return "unknown"
	}
}

// Outcome is the result of matching a reply to a pending probe.
type Outcome int

const (
	OutcomeHop Outcome = iota
	OutcomeDestination
	OutcomeUnreachable
	OutcomeError
)

// Notification is delivered to a pending probe when it completes.
type Notification struct {
	Outcome    Outcome
	Peer       net.IP
	RTT        time.Duration
	TTL        int // received IP TTL / IPv6 Hop Limit when available; 0 if unknown
	MPLS       []MPLSStackEntry
	NextHopMTU int // Frag Needed (v4 code 4) / Packet Too Big (v6 type 2) reported MTU; 0 if none
	Err        error
}

// Config controls engine initialization.
type Config struct {
	WantV4       bool
	WantV6       bool
	Source       net.IP
	UDPPort      int
	Quarantine   time.Duration
	DontFragment bool
	Now          func() time.Time // test hook; nil means time.Now
}

type pendingKind int

const (
	kindICMP pendingKind = iota
	kindUDP
	kindTCP
)

// Pending represents a single in-flight probe registered with an Engine.
type Pending struct {
	C chan Notification

	kind          pendingKind
	family        Family
	target        net.IP
	targetKey     string
	key           uint32
	seq           uint16
	usesPortAlloc bool
	Port          uint16 // UDP destination port or TCP local source port
	srcPort       uint16 // UDP local source port (bound before sending)
	dstPort       uint16 // TCP destination port

	sentAt    atomic.Int64
	sentValid atomic.Bool

	// Guarded by Engine.mu.
	active bool
}

// MarkSent records the instant just before a probe is put on the wire.
func (p *Pending) MarkSent(t time.Time) {
	p.sentAt.Store(t.UnixNano())
	p.sentValid.Store(true)
}

// Target returns the normalized target address of the probe.
func (p *Pending) Target() net.IP {
	return cloneIP(p.target)
}

// LocalPort returns the local TCP source port assigned to the probe.
func (p *Pending) LocalPort() int {
	return int(p.Port)
}

// DestinationPort returns the UDP destination port allocated for the probe.
func (p *Pending) DestinationPort() int {
	return int(p.Port)
}

func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

type icmpSeqKey struct {
	seq    uint16
	target string
}

type udpTupleKey struct {
	srcPort uint16
	dstPort uint16
	target  string
}

type tcpTupleKey struct {
	srcPort uint16
	dstPort uint16
	target  string
}

const (
	echoHeaderSize = 8 // 4-byte key + 4-byte per-engine random token
)

var (
	errEngineClosed = errors.New("followit: engine closed")
	errNoICMPSeq    = errors.New("followit: no free ICMP sequence number")
	errNoSocket     = errors.New("followit: raw ICMP socket is not available")
	errBadPayload   = errors.New("followit: payload size must be at least 8 bytes")

	// ErrTCPPortInUse reports that the kernel-assigned local TCP port collides
	// with another active pending tuple or is still quarantined from a recent
	// probe. The probe may retry with a fresh socket/port.
	ErrTCPPortInUse = errors.New("followit: TCP source port unavailable")

	// ErrReadFailed marks a raw ICMP socket whose receive loop failed after
	// retries. Pending and future probes for that address family return this
	// error (wrapping the underlying read error) instead of timing out.
	ErrReadFailed = errors.New("followit: raw ICMP receiver read failed")
)

const (
	maxReadRetries    = 5
	readRetryBase     = 5 * time.Millisecond
	readRetryMaxDelay = 100 * time.Millisecond
)

type rawSocket struct {
	family Family
	conn   packetConn
	// sendMu serializes SetTTL + WriteTo on this socket so concurrent probes
	// on the same address family cannot interfere with the socket-wide TTL.
	sendMu sync.Mutex
}

// Engine owns shared raw ICMP sockets, protocol-specific pending tables and
// identifier allocators for one Trace or MTR run.
type Engine struct {
	id            uint16
	echoToken     [4]byte
	now           func() time.Time
	quarantine    time.Duration
	udpAlloc      *portAllocator
	tcpQuarantine map[uint16]time.Time
	sockets       map[Family]*rawSocket
	familyErr     map[Family]error
	closed        bool
	closeOnce     sync.Once

	mu         sync.Mutex
	nextKey    uint32
	seqInUse   map[uint16]int
	icmpByKey  map[uint32]*Pending
	icmpBySeq  map[icmpSeqKey]*Pending
	udpByTuple map[udpTupleKey]*Pending
	tcpByTuple map[tcpTupleKey]*Pending
	active     map[*Pending]struct{}
	wg         sync.WaitGroup
}

// New creates an Engine and starts read loops for every requested address
// family that could be opened. If no requested raw socket can be opened, New
// returns the underlying OS error(s). If one family fails but another opens,
// New succeeds and the failed family's error is reported by FamilyError.
func New(cfg Config) (*Engine, error) {
	e, err := newBase(cfg)
	if err != nil {
		return nil, err
	}
	wantV4, wantV6 := cfg.WantV4, cfg.WantV6
	if !wantV4 && !wantV6 {
		wantV4, wantV6 = true, true
	}
	type req struct {
		fam Family
	}
	var reqs []req
	if wantV4 {
		reqs = append(reqs, req{FamilyV4})
	}
	if wantV6 {
		reqs = append(reqs, req{FamilyV6})
	}
	var errs []error
	for _, r := range reqs {
		src := net.IP(nil)
		if cfg.Source != nil {
			if norm := NormalizeIP(cfg.Source); norm != nil && familyOf(norm) == r.fam {
				src = norm
			}
		}
		pc, err := openRawSocketFunc(r.fam, src)
		if err != nil {
			e.familyErr[r.fam] = err
			errs = append(errs, err)
			continue
		}
		if cfg.DontFragment {
			if dfc, ok := pc.(interface{ SetDF(bool) error }); ok {
				_ = dfc.SetDF(true)
			}
		}
		e.sockets[r.fam] = &rawSocket{family: r.fam, conn: pc}
	}
	if len(e.sockets) == 0 {
		if len(errs) == 0 {
			return nil, errors.New("followit: no address family requested")
		}
		return nil, errors.Join(errs...)
	}
	for _, s := range e.sockets {
		e.wg.Add(1)
		go func(s *rawSocket) {
			defer e.wg.Done()
			e.readLoop(s)
		}(s)
	}
	return e, nil
}

func newBase(cfg Config) (*Engine, error) {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("followit: generate ICMP id: %w", err)
	}
	var token [4]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, fmt.Errorf("followit: generate ICMP payload token: %w", err)
	}
	var keyBytes [4]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return nil, fmt.Errorf("followit: generate initial ICMP key: %w", err)
	}
	quarantine := cfg.Quarantine
	if quarantine <= 0 {
		quarantine = 2 * time.Second
	}
	udpStart := cfg.UDPPort
	if udpStart <= 0 {
		udpStart = 33434
	}
	if udpStart > 65535 {
		return nil, errBadPortRange
	}
	udpLow := 1024
	if udpStart < udpLow {
		// Explicit ports below 1024 use the [Port, 65535] circular pool so the
		// first allocated destination port is the requested Port.
		udpLow = udpStart
	}
	udpAlloc, err := newPortAllocator(udpStart, udpLow, 65535, quarantine, now)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		id:            binary.BigEndian.Uint16(idBytes[:]),
		echoToken:     token,
		now:           now,
		quarantine:    quarantine,
		udpAlloc:      udpAlloc,
		tcpQuarantine: make(map[uint16]time.Time),
		nextKey:       binary.BigEndian.Uint32(keyBytes[:]),
		sockets:       make(map[Family]*rawSocket),
		familyErr:     make(map[Family]error),
		seqInUse:      make(map[uint16]int),
		icmpByKey:     make(map[uint32]*Pending),
		icmpBySeq:     make(map[icmpSeqKey]*Pending),
		udpByTuple:    make(map[udpTupleKey]*Pending),
		tcpByTuple:    make(map[tcpTupleKey]*Pending),
		active:        make(map[*Pending]struct{}),
	}
	return e, nil
}

// FamilyError reports why the raw ICMP socket for fam could not be opened or
// stopped receiving due to a read error, or nil if it is available.
func (e *Engine) FamilyError(fam Family) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.familyErr[fam]; err != nil {
		return err
	}
	if _, ok := e.sockets[fam]; ok {
		return nil
	}
	return errNoSocket
}

// Now returns the engine's notion of current time.
func (e *Engine) Now() time.Time { return e.now() }

func (e *Engine) isClosed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}

// Close closes all raw sockets, stops read loops and wakes any still pending
// probes with OutcomeError. It is safe to call Close multiple times.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		sockets := make([]*rawSocket, 0, len(e.sockets))
		for _, s := range e.sockets {
			sockets = append(sockets, s)
		}
		e.mu.Unlock()
		for _, s := range sockets {
			if s.conn != nil {
				_ = s.conn.Close()
			}
		}
		e.wg.Wait()
		e.mu.Lock()
		for p := range e.active {
			_, _ = e.completeLocked(p, OutcomeError, nil, 0, nil, 0, errEngineClosed)
		}
		e.mu.Unlock()
	})
}

func isReadTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isRetryableReadError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.EMSGSIZE) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func readRetryDelay(attempt int) time.Duration {
	delay := readRetryBase
	for i := 1; i < attempt && delay < readRetryMaxDelay; i++ {
		delay *= 2
	}
	if delay > readRetryMaxDelay {
		delay = readRetryMaxDelay
	}
	return delay
}

func (e *Engine) failSocketRead(fam Family, err error) {
	if err == nil {
		err = errors.New("unknown read error")
	}
	wrapped := fmt.Errorf("%w on %s: %w", ErrReadFailed, fam, err)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	if e.familyErr[fam] == nil {
		e.familyErr[fam] = wrapped
	}
	famErr := e.familyErr[fam]
	for p := range e.active {
		if p.family == fam {
			_, _ = e.completeLocked(p, OutcomeError, nil, 0, nil, 0, famErr)
		}
	}
}

func (e *Engine) readLoop(s *rawSocket) {
	buf := make([]byte, 65535)
	retries := 0
	for {
		var (
			n    int
			addr net.Addr
			ttl  int
			err  error
		)
		if tc, ok := s.conn.(ttlPacketConn); ok {
			n, addr, ttl, err = tc.ReadFromWithTTL(buf)
		} else {
			n, addr, err = s.conn.ReadFrom(buf)
		}
		if err != nil {
			if e.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			if isReadTimeout(err) {
				retries = 0
				continue
			}
			if isRetryableReadError(err) && retries < maxReadRetries {
				retries++
				time.Sleep(readRetryDelay(retries))
				if e.isClosed() {
					return
				}
				continue
			}
			e.failSocketRead(s.family, err)
			_ = s.conn.Close()
			return
		}
		retries = 0
		if n <= 0 {
			continue
		}
		peer := addrToIP(addr)
		if peer == nil {
			continue
		}
		packet := make([]byte, n)
		copy(packet, buf[:n])
		e.HandleICMPWithTTL(s.family, packet, peer, ttl)
	}
}

func addrToIP(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.IPAddr:
		return NormalizeIP(a.IP)
	case *net.UDPAddr:
		return NormalizeIP(a.IP)
	case *net.TCPAddr:
		return NormalizeIP(a.IP)
	default:
		return nil
	}
}

func (e *Engine) registerPendingLocked(p *Pending) error {
	if e.closed {
		return errEngineClosed
	}
	if err := e.familyErr[p.family]; err != nil {
		return err
	}
	if _, ok := e.sockets[p.family]; !ok {
		return errNoSocket
	}
	p.active = true
	e.active[p] = struct{}{}
	return nil
}

// RegisterICMP allocates an ICMP sequence/key pair and registers a pending
// probe. The caller must send it with SendICMP.
func (e *Engine) RegisterICMP(target net.IP, fam Family) (*Pending, error) {
	target = NormalizeIP(target)
	if target == nil {
		return nil, errors.New("followit: invalid target IP")
	}
	p := &Pending{
		C:         make(chan Notification, 1),
		kind:      kindICMP,
		family:    fam,
		target:    target,
		targetKey: addrKey(target),
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.registerPendingLocked(p); err != nil {
		return nil, err
	}
	for tries := 0; tries < 65536; tries++ {
		key := e.nextKey
		e.nextKey++
		seq := uint16(key)
		if e.seqInUse[seq] > 0 {
			continue
		}
		if _, exists := e.icmpByKey[key]; exists {
			continue
		}
		p.key = key
		p.seq = seq
		e.icmpByKey[key] = p
		e.icmpBySeq[icmpSeqKey{seq: seq, target: p.targetKey}] = p
		e.seqInUse[seq]++
		return p, nil
	}
	delete(e.active, p)
	p.active = false
	return nil, errNoICMPSeq
}

// RegisterUDP allocates a unique destination port and registers a pending UDP
// probe. The pending probe is entered into the reply-matching index only after
// BindUDPSourcePort supplies the bound local UDP source port (before the packet
// is sent).
func (e *Engine) RegisterUDP(target net.IP, fam Family) (*Pending, error) {
	target = NormalizeIP(target)
	if target == nil {
		return nil, errors.New("followit: invalid target IP")
	}
	p := &Pending{
		C:             make(chan Notification, 1),
		kind:          kindUDP,
		family:        fam,
		target:        target,
		targetKey:     addrKey(target),
		usesPortAlloc: true,
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.registerPendingLocked(p); err != nil {
		return nil, err
	}
	port, err := e.udpAlloc.allocate()
	if err != nil {
		delete(e.active, p)
		p.active = false
		return nil, err
	}
	p.Port = port
	return p, nil
}

// RegisterUDPFixedDstPort registers a UDP pending probe with a caller-chosen
// destination port instead of allocating a unique port from udpAlloc. The
// caller must still bind and report its local source port with
// BindUDPSourcePort before sending. Fixed-port registrations do not release an
// allocator port when removed.
func (e *Engine) RegisterUDPFixedDstPort(target net.IP, fam Family, dstPort int) (*Pending, error) {
	target = NormalizeIP(target)
	if target == nil {
		return nil, errors.New("followit: invalid target IP")
	}
	if dstPort < 1 || dstPort > 65535 {
		return nil, errors.New("followit: invalid UDP destination port")
	}
	p := &Pending{
		C:         make(chan Notification, 1),
		kind:      kindUDP,
		family:    fam,
		target:    target,
		targetKey: addrKey(target),
		Port:      uint16(dstPort),
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.registerPendingLocked(p); err != nil {
		return nil, err
	}
	return p, nil
}

// BindUDPSourcePort records the local UDP source port bound by the probe
// socket and indexes the pending probe by (source port, destination port,
// target IP). It must be called before sending the datagram so replies from
// another engine/process using the same destination port and target cannot be
// matched to this pending probe.
func (e *Engine) BindUDPSourcePort(p *Pending, srcPort int) error {
	if srcPort < 1 || srcPort > 65535 {
		return errors.New("followit: invalid UDP source port")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !p.active || p.kind != kindUDP {
		return errors.New("followit: UDP pending probe is not active")
	}
	if p.srcPort != 0 {
		return errors.New("followit: UDP source port already bound")
	}
	key := udpTupleKey{srcPort: uint16(srcPort), dstPort: p.Port, target: p.targetKey}
	if existing := e.udpByTuple[key]; existing != nil && existing != p {
		return errors.New("followit: duplicate UDP probe tuple")
	}
	p.srcPort = uint16(srcPort)
	e.udpByTuple[key] = p
	return nil
}

// RegisterTCPBound registers a pending TCP probe using the actual local
// source port already bound by the probe socket (normally chosen by the OS
// with bind(port=0)). It must be called before connect so ICMP Time Exceeded
// replies can be matched by (source port, destination port, target IP).
func (e *Engine) RegisterTCPBound(target net.IP, fam Family, dstPort, localPort int) (*Pending, error) {
	target = NormalizeIP(target)
	if target == nil {
		return nil, errors.New("followit: invalid target IP")
	}
	if dstPort < 1 || dstPort > 65535 {
		return nil, errors.New("followit: invalid TCP destination port")
	}
	if localPort < 1 || localPort > 65535 {
		return nil, errors.New("followit: invalid TCP local source port")
	}
	p := &Pending{
		C:         make(chan Notification, 1),
		kind:      kindTCP,
		family:    fam,
		target:    target,
		targetKey: addrKey(target),
		Port:      uint16(localPort),
		dstPort:   uint16(dstPort),
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.registerPendingLocked(p); err != nil {
		return nil, err
	}
	now := e.now()
	for port, until := range e.tcpQuarantine {
		if !now.Before(until) {
			delete(e.tcpQuarantine, port)
		}
	}
	if until, ok := e.tcpQuarantine[uint16(localPort)]; ok && now.Before(until) {
		delete(e.active, p)
		p.active = false
		return nil, ErrTCPPortInUse
	}
	key := tcpTupleKey{srcPort: uint16(localPort), dstPort: uint16(dstPort), target: p.targetKey}
	if existing := e.tcpByTuple[key]; existing != nil {
		delete(e.active, p)
		p.active = false
		return nil, ErrTCPPortInUse
	}
	e.tcpByTuple[key] = p
	return p, nil
}

func (e *Engine) removePendingLocked(p *Pending) {
	if !p.active {
		return
	}
	delete(e.active, p)
	switch p.kind {
	case kindICMP:
		delete(e.icmpByKey, p.key)
		delete(e.icmpBySeq, icmpSeqKey{seq: p.seq, target: p.targetKey})
		e.seqInUse[p.seq]--
		if e.seqInUse[p.seq] <= 0 {
			delete(e.seqInUse, p.seq)
		}
	case kindUDP:
		if p.srcPort != 0 {
			key := udpTupleKey{srcPort: p.srcPort, dstPort: p.Port, target: p.targetKey}
			if e.udpByTuple[key] == p {
				delete(e.udpByTuple, key)
			}
		}
		if p.usesPortAlloc {
			e.udpAlloc.release(p.Port)
		}
	case kindTCP:
		key := tcpTupleKey{srcPort: p.Port, dstPort: p.dstPort, target: p.targetKey}
		if e.tcpByTuple[key] == p {
			delete(e.tcpByTuple, key)
		}
		if e.quarantine > 0 {
			e.tcpQuarantine[p.Port] = e.now().Add(e.quarantine)
		}
	}
	p.active = false
}

func (e *Engine) completeLocked(p *Pending, outcome Outcome, peer net.IP, ttl int, mpls []MPLSStackEntry, nextHopMTU int, err error) (Notification, bool) {
	if !p.active {
		return Notification{}, false
	}
	e.removePendingLocked(p)
	n := Notification{Outcome: outcome, Peer: cloneIP(NormalizeIP(peer)), TTL: ttl, MPLS: cloneMPLS(mpls), NextHopMTU: nextHopMTU, Err: err}
	if outcome != OutcomeError && p.sentValid.Load() {
		diff := e.now().UnixNano() - p.sentAt.Load()
		if diff > 0 {
			n.RTT = time.Duration(diff)
		}
	}
	select {
	case p.C <- n:
	default:
	}
	return n, true
}

// Complete finishes a pending probe from outside the ICMP read loop (for
// example when a TCP connect succeeds or returns RST).
func (e *Engine) Complete(p *Pending, outcome Outcome, peer net.IP) (Notification, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.completeLocked(p, outcome, peer, 0, nil, 0, nil)
}

// Unregister removes a pending probe and releases its identifiers. Late
// replies are ignored afterwards.
func (e *Engine) Unregister(p *Pending) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.removePendingLocked(p)
}

// SetDF enables or disables the Don't Fragment socket option on the raw
// sockets that support it. It is best-effort for platforms without a DF
// socket option and is intended for an engine dedicated to PMTU probing.
func (e *Engine) SetDF(enabled bool) error {
	e.mu.Lock()
	sockets := make([]*rawSocket, 0, len(e.sockets))
	for _, s := range e.sockets {
		sockets = append(sockets, s)
	}
	e.mu.Unlock()
	var first error
	for _, s := range sockets {
		if s == nil || s.conn == nil {
			continue
		}
		dfc, ok := s.conn.(interface{ SetDF(bool) error })
		if !ok {
			continue
		}
		if err := dfc.SetDF(enabled); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// SendICMP serializes TTL/HopLimit selection and the raw write on the shared
// socket so every probe leaves with the intended TTL. Payload/message
// construction happens before taking the socket send lock.
func (e *Engine) SendICMP(p *Pending, ttl, payloadSize int) error {
	if payloadSize <= 0 {
		payloadSize = 56
	}
	if payloadSize < echoHeaderSize {
		return errBadPayload
	}
	data := make([]byte, payloadSize)
	binary.BigEndian.PutUint32(data[:4], p.key)
	copy(data[4:8], e.echoToken[:])
	var typ icmp.Type
	if p.family == FamilyV4 {
		typ = ipv4.ICMPTypeEcho
	} else {
		typ = ipv6.ICMPTypeEchoRequest
	}
	msg := &icmp.Message{
		Type: typ,
		Code: 0,
		Body: &icmp.Echo{ID: int(e.id), Seq: int(p.seq), Data: data},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		return err
	}

	e.mu.Lock()
	s := e.sockets[p.family]
	closed := e.closed
	famErr := e.familyErr[p.family]
	e.mu.Unlock()
	if closed {
		return errEngineClosed
	}
	if famErr != nil {
		return famErr
	}
	if s == nil {
		return errNoSocket
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	// Re-check after waiting for the socket lock in case the engine closed or
	// the receiver failed while this probe was queued.
	e.mu.Lock()
	closed = e.closed
	famErr = e.familyErr[p.family]
	e.mu.Unlock()
	if closed {
		return errEngineClosed
	}
	if famErr != nil {
		return famErr
	}

	if err := setRawTTL(s, ttl); err != nil {
		return err
	}
	p.MarkSent(e.now())
	_, err = s.conn.WriteTo(b, &net.IPAddr{IP: p.target})
	return err
}

func setRawTTL(s *rawSocket, ttl int) error {
	if ttl < 1 {
		ttl = 1
	}
	if ttl > 255 {
		ttl = 255
	}
	if s.conn == nil {
		return errNoSocket
	}
	switch s.family {
	case FamilyV4, FamilyV6:
		return s.conn.SetTTL(ttl)
	default:
		return fmt.Errorf("followit: unsupported address family %d", s.family)
	}
}

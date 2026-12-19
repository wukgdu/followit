package engine

import (
	"encoding/binary"
	"errors"
	"math"
	"net"
	"testing"
	"time"
)

func newTestEngine(t *testing.T, clk *fakeClock) *Engine {
	t.Helper()
	if clk == nil {
		clk = &fakeClock{t: time.Unix(2000, 0)}
	}
	e, err := newBase(Config{Now: clk.now, Quarantine: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	e.sockets[FamilyV4] = &rawSocket{family: FamilyV4}
	e.sockets[FamilyV6] = &rawSocket{family: FamilyV6}
	return e
}

func mustIP(t *testing.T, s string) net.IP {
	t.Helper()
	ip := NormalizeIP(net.ParseIP(s))
	if ip == nil {
		t.Fatalf("bad ip %q", s)
	}
	return ip
}

func icmpErrPacket(v6, timeExceeded bool, code int, quoted []byte) []byte {
	var typ byte
	if v6 {
		if timeExceeded {
			typ = 3
		} else {
			typ = 1
		}
	} else {
		if timeExceeded {
			typ = 11
		} else {
			typ = 3
		}
	}
	b := make([]byte, 8+len(quoted))
	b[0] = typ
	b[1] = byte(code)
	copy(b[8:], quoted)
	return b
}

func echoReplyPacket(v6 bool, id, seq uint16, data []byte) []byte {
	typ := byte(0)
	if v6 {
		typ = 129
	}
	b := make([]byte, 8+len(data))
	b[0] = typ
	binary.BigEndian.PutUint16(b[4:6], id)
	binary.BigEndian.PutUint16(b[6:8], seq)
	copy(b[8:], data)
	return b
}

func icmpQuotedFor(v4 bool, proto byte, dst net.IP, id, seq, src, dstPort uint16) []byte {
	var tr []byte
	switch proto {
	case 1, 58:
		tr = icmpTransport(id, seq)
	case 17:
		tr = udpTransport(src, dstPort)
	case 6:
		tr = tcpTransport(src, dstPort)
	default:
		tr = make([]byte, 8)
	}
	if v4 {
		var d [4]byte
		copy(d[:], dst.To4())
		return buildIPv4Quoted(proto, d, tr, 0)
	}
	var s16, d16 [16]byte
	d16 = [16]byte(dst.To16())
	return buildIPv6Quoted(proto, s16, d16, nil, tr)
}

func waitNotify(t *testing.T, p *Pending, want Outcome) Notification {
	t.Helper()
	select {
	case n := <-p.C:
		if want != 0 && n.Outcome != want {
			t.Fatalf("outcome = %v, want %v (n=%+v)", n.Outcome, want, n)
		}
		return n
	default:
		t.Fatalf("no notification delivered")
		return Notification{}
	}
}

func expectNoNotify(t *testing.T, p *Pending) {
	t.Helper()
	select {
	case n := <-p.C:
		t.Fatalf("unexpected notification: %+v", n)
	default:
	}
}

func TestICMPMatchEchoReplyAndErrors(t *testing.T) {
	clk := &fakeClock{t: time.Unix(3000, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()
	target := mustIP(t, "8.8.8.8")
	router := mustIP(t, "10.0.0.1")

	p, err := e.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p.MarkSent(clk.t)
	clk.advance(5 * time.Millisecond)
	data := make([]byte, 16)
	binary.BigEndian.PutUint32(data[:4], p.key)
	copy(data[4:8], e.echoToken[:])
	// Wrong magic, wrong ID, wrong seq, wrong peer must all be ignored.
	bad := append([]byte(nil), data...)
	bad[4] ^= 0xff
	e.HandleICMP(FamilyV4, echoReplyPacket(false, e.id, p.seq, bad), target)
	e.HandleICMP(FamilyV4, echoReplyPacket(false, e.id^1, p.seq, data), target)
	e.HandleICMP(FamilyV4, echoReplyPacket(false, e.id, p.seq+1, data), target)
	e.HandleICMP(FamilyV4, echoReplyPacket(false, e.id, p.seq, data), mustIP(t, "1.1.1.2"))
	e.HandleICMP(FamilyV4, echoReplyPacket(false, e.id, p.seq, data[:7]), target)
	e.HandleICMP(FamilyV4, []byte{0, 1, 2}, target)
	expectNoNotify(t, p)
	e.HandleICMP(FamilyV4, echoReplyPacket(false, e.id, p.seq, data), target)
	n := waitNotify(t, p, OutcomeDestination)
	if !n.Peer.Equal(target) || n.RTT != 5*time.Millisecond {
		t.Fatalf("unexpected notification: %+v", n)
	}
	// Duplicate reply is ignored.
	e.HandleICMP(FamilyV4, echoReplyPacket(false, e.id, p.seq, data), target)
	expectNoNotify(t, p)

	// Quoted errors: wrong id/seq/target/proto are ignored, right one hits.
	p2, err := e.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p2.MarkSent(clk.t)
	qWrongID := icmpQuotedFor(true, 1, target, e.id^1, p2.seq, 0, 0)
	qWrongSeq := icmpQuotedFor(true, 1, target, e.id, p2.seq+1, 0, 0)
	qWrongDst := icmpQuotedFor(true, 1, mustIP(t, "1.0.0.1"), e.id, p2.seq, 0, 0)
	qWrongProto := icmpQuotedFor(true, 17, target, e.id, p2.seq, 1234, 33434)
	qRight := icmpQuotedFor(true, 1, target, e.id, p2.seq, 0, 0)
	for _, q := range [][]byte{qWrongID, qWrongSeq, qWrongDst, qWrongProto} {
		e.HandleICMP(FamilyV4, icmpErrPacket(false, true, 0, q), router)
	}
	expectNoNotify(t, p2)
	e.HandleICMP(FamilyV4, icmpErrPacket(false, true, 2, qRight), router) // code not 0/1 ignored
	expectNoNotify(t, p2)
	e.HandleICMP(FamilyV4, icmpErrPacket(false, true, 0, qRight), router)
	n = waitNotify(t, p2, OutcomeHop)
	if !n.Peer.Equal(router) || n.RTT != 0 {
		t.Fatalf("unexpected hop notification: %+v", n)
	}

	// ICMP destination unreachable: port unreachable from target is destination,
	// from another peer is unreachable, other codes are unreachable.
	p3, _ := e.RegisterICMP(target, FamilyV4)
	q3 := icmpQuotedFor(true, 1, target, e.id, p3.seq, 0, 0)
	e.HandleICMP(FamilyV4, icmpErrPacket(false, false, 3, q3), mustIP(t, "10.9.9.9"))
	n = waitNotify(t, p3, 0)
	if n.Outcome != OutcomeUnreachable {
		t.Fatalf("non-target port unreachable outcome = %v", n.Outcome)
	}
	p4, _ := e.RegisterICMP(target, FamilyV4)
	q4 := icmpQuotedFor(true, 1, target, e.id, p4.seq, 0, 0)
	e.HandleICMP(FamilyV4, icmpErrPacket(false, false, 3, q4), target)
	waitNotify(t, p4, OutcomeDestination)
	p5, _ := e.RegisterICMP(target, FamilyV4)
	q5 := icmpQuotedFor(true, 1, target, e.id, p5.seq, 0, 0)
	e.HandleICMP(FamilyV4, icmpErrPacket(false, false, 1, q5), target)
	waitNotify(t, p5, OutcomeUnreachable)
}

func TestICMPv6Matching(t *testing.T) {
	clk := &fakeClock{t: time.Unix(4000, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()
	target := mustIP(t, "2001:db8::1")
	router := mustIP(t, "2001:db8::ff")

	p, err := e.RegisterICMP(target, FamilyV6)
	if err != nil {
		t.Fatal(err)
	}
	p.MarkSent(clk.t)
	data := make([]byte, 12)
	binary.BigEndian.PutUint32(data[:4], p.key)
	copy(data[4:8], e.echoToken[:])
	e.HandleICMP(FamilyV6, echoReplyPacket(true, e.id, p.seq, data), router)
	expectNoNotify(t, p)
	e.HandleICMP(FamilyV6, echoReplyPacket(true, e.id, p.seq, data), target)
	waitNotify(t, p, OutcomeDestination)

	p2, _ := e.RegisterICMP(target, FamilyV6)
	q := icmpQuotedFor(false, 58, target, e.id, p2.seq, 0, 0)
	e.HandleICMP(FamilyV6, icmpErrPacket(true, true, 0, q), router)
	waitNotify(t, p2, OutcomeHop)

	p3, _ := e.RegisterICMP(target, FamilyV6)
	q3 := icmpQuotedFor(false, 58, target, e.id, p3.seq, 0, 0)
	e.HandleICMP(FamilyV6, icmpErrPacket(true, false, 4, q3), target)
	waitNotify(t, p3, OutcomeDestination)
	p4, _ := e.RegisterICMP(target, FamilyV6)
	q4 := icmpQuotedFor(false, 58, target, e.id, p4.seq, 0, 0)
	e.HandleICMP(FamilyV6, icmpErrPacket(true, false, 4, q4), router)
	waitNotify(t, p4, OutcomeUnreachable)
}

func TestUDPMatchingAndQuarantine(t *testing.T) {
	clk := &fakeClock{t: time.Unix(5000, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()
	target := mustIP(t, "8.8.8.8")
	router := mustIP(t, "192.168.1.1")

	p, err := e.RegisterUDP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if p.DestinationPort() != 33434 {
		t.Fatalf("first UDP port = %d", p.DestinationPort())
	}
	// An unbound pending probe is not matchable yet.
	e.HandleICMP(FamilyV4, icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, target, 0, 0, 5555, p.Port)), router)
	expectNoNotify(t, p)
	if err := e.BindUDPSourcePort(p, 5555); err != nil {
		t.Fatal(err)
	}
	if err := e.BindUDPSourcePort(p, 5556); err == nil {
		t.Fatal("duplicate UDP source bind should fail")
	}
	if err := e.BindUDPSourcePort(p, 0); err == nil {
		t.Fatal("invalid UDP source port should fail")
	}
	p.MarkSent(clk.t)
	// Wrong source port, wrong destination port, wrong target IP, wrong
	// protocol and wrong address family must all be ignored.
	badPkts := [][]byte{
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, target, 0, 0, 5556, p.Port)),
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, target, 0, 0, 5555, p.Port+1)),
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, mustIP(t, "8.8.4.4"), 0, 0, 5555, p.Port)),
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 6, target, 0, 0, 5555, p.Port)),
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, target, 0, 0, 5555, p.Port)),
	}
	for _, pkt := range badPkts[:4] {
		e.HandleICMP(FamilyV4, pkt, router)
	}
	e.HandleICMP(FamilyV6, badPkts[4], router)
	expectNoNotify(t, p)
	clk.advance(2 * time.Millisecond)
	e.HandleICMP(FamilyV4, icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, target, 0, 0, 5555, p.Port)), router)
	n := waitNotify(t, p, OutcomeHop)
	if n.RTT != 2*time.Millisecond || !n.Peer.Equal(router) {
		t.Fatalf("UDP hop notification = %+v", n)
	}
	// A new registration gets a different port and the released port is quarantined.
	p2, err := e.RegisterUDP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if p2.Port == p.Port {
		t.Fatal("reused port immediately")
	}
	if err := e.BindUDPSourcePort(p2, 5556); err != nil {
		t.Fatal(err)
	}
	// Port unreachable from a non-target peer becomes Unreachable, not Destination.
	e.HandleICMP(FamilyV4, icmpErrPacket(false, false, 3, icmpQuotedFor(true, 17, target, 0, 0, 5556, p2.Port)), mustIP(t, "10.1.1.1"))
	n = waitNotify(t, p2, 0)
	if n.Outcome != OutcomeUnreachable {
		t.Fatalf("non-target port unreachable = %v", n.Outcome)
	}
	// From target -> Destination.
	p3, _ := e.RegisterUDP(target, FamilyV4)
	if err := e.BindUDPSourcePort(p3, 5557); err != nil {
		t.Fatal(err)
	}
	e.HandleICMP(FamilyV4, icmpErrPacket(false, false, 3, icmpQuotedFor(true, 17, target, 0, 0, 5557, p3.Port)), target)
	waitNotify(t, p3, OutcomeDestination)
	// Other unreachable code from target -> Unreachable.
	p4, _ := e.RegisterUDP(target, FamilyV4)
	if err := e.BindUDPSourcePort(p4, 5558); err != nil {
		t.Fatal(err)
	}
	e.HandleICMP(FamilyV4, icmpErrPacket(false, false, 13, icmpQuotedFor(true, 17, target, 0, 0, 5558, p4.Port)), target)
	waitNotify(t, p4, OutcomeUnreachable)

	// Late reply after explicit unregister is ignored.
	p5, _ := e.RegisterUDP(target, FamilyV4)
	if err := e.BindUDPSourcePort(p5, 5559); err != nil {
		t.Fatal(err)
	}
	port5 := p5.Port
	e.Unregister(p5)
	e.Unregister(p5)
	e.HandleICMP(FamilyV4, icmpErrPacket(false, false, 3, icmpQuotedFor(true, 17, target, 0, 0, 5559, port5)), target)
	expectNoNotify(t, p5)
	if err := e.BindUDPSourcePort(p5, 5560); err == nil {
		t.Fatal("binding an unregistered UDP pending probe should fail")
	}
	// Port remains quarantined until time advances.
	p6, _ := e.RegisterUDP(target, FamilyV4)
	if p6.Port == port5 {
		t.Fatal("port reused during quarantine window")
	}

	// IPv6 UDP error path.
	t6 := mustIP(t, "2001:4860:4860::8888")
	p7, _ := e.RegisterUDP(t6, FamilyV6)
	if err := e.BindUDPSourcePort(p7, 5555); err != nil {
		t.Fatal(err)
	}
	e.HandleICMP(FamilyV6, icmpErrPacket(true, false, 4, icmpQuotedFor(false, 17, t6, 0, 0, 5555, p7.Port)), t6)
	waitNotify(t, p7, OutcomeDestination)
}

func TestUDPMultiEngineDisambiguation(t *testing.T) {
	clk := &fakeClock{t: time.Unix(5500, 0)}
	eA := newTestEngine(t, clk)
	defer eA.Close()
	eB := newTestEngine(t, clk)
	defer eB.Close()
	target := mustIP(t, "8.8.8.8")
	router := mustIP(t, "192.168.1.1")

	// Two independent engines probing the same target both allocate the same
	// first destination port (33434) from their per-engine allocators.
	pA, err := eA.RegisterUDP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	pB, err := eB.RegisterUDP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if pA.Port != pB.Port || pA.Port != 33434 {
		t.Fatalf("destination ports = %d/%d, want both 33434", pA.Port, pB.Port)
	}
	if err := eA.BindUDPSourcePort(pA, 6001); err != nil {
		t.Fatal(err)
	}
	if err := eB.BindUDPSourcePort(pB, 6002); err != nil {
		t.Fatal(err)
	}
	// The error quoting B's source port is seen by both raw receivers but only
	// matches engine B.
	pktB := icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, target, 0, 0, 6002, pB.Port))
	eA.HandleICMP(FamilyV4, pktB, router)
	eB.HandleICMP(FamilyV4, pktB, router)
	expectNoNotify(t, pA)
	nB := waitNotify(t, pB, OutcomeHop)
	if !nB.Peer.Equal(router) {
		t.Fatalf("B notification = %+v", nB)
	}
	// The error quoting A's source port matches only A.
	pktA := icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, target, 0, 0, 6001, pA.Port))
	eA.HandleICMP(FamilyV4, pktA, router)
	eB.HandleICMP(FamilyV4, pktA, router)
	nA := waitNotify(t, pA, OutcomeHop)
	if !nA.Peer.Equal(router) {
		t.Fatalf("A notification = %+v", nA)
	}
	expectNoNotify(t, pB)
}

func TestTCPMatchingAndUniqueSourcePorts(t *testing.T) {
	clk := &fakeClock{t: time.Unix(6000, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()
	target := mustIP(t, "203.0.113.1")
	router := mustIP(t, "192.0.2.1")

	var pendings []*Pending
	seenPorts := make(map[int]bool)
	for i := 0; i < 8; i++ {
		p, err := e.RegisterTCPBound(target, FamilyV4, 443, 45000+i)
		if err != nil {
			t.Fatal(err)
		}
		if p.LocalPort() != 45000+i {
			t.Fatalf("source port = %d, want %d", p.LocalPort(), 45000+i)
		}
		if seenPorts[p.LocalPort()] {
			t.Fatalf("duplicate source port %d", p.LocalPort())
		}
		seenPorts[p.LocalPort()] = true
		pendings = append(pendings, p)
	}
	p := pendings[0]
	p.MarkSent(clk.t)
	// Wrong source port, wrong destination port, wrong target, wrong protocol.
	bad := [][]byte{
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 6, target, 0, 0, 39999, 443)),
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 6, target, 0, 0, p.Port, 80)),
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 6, mustIP(t, "203.0.113.2"), 0, 0, p.Port, 443)),
		icmpErrPacket(false, true, 0, icmpQuotedFor(true, 17, target, 0, 0, p.Port, 443)),
	}
	for _, pkt := range bad {
		e.HandleICMP(FamilyV4, pkt, router)
	}
	expectNoNotify(t, p)
	clk.advance(3 * time.Millisecond)
	e.HandleICMP(FamilyV4, icmpErrPacket(false, true, 0, icmpQuotedFor(true, 6, target, 0, 0, p.Port, 443)), router)
	n := waitNotify(t, p, OutcomeHop)
	if n.RTT != 3*time.Millisecond {
		t.Fatalf("TCP hop RTT = %v", n.RTT)
	}
	// All other probes remained independently pending; completing one by
	// target connect does not affect the others.
	p2 := pendings[1]
	p2.MarkSent(clk.t)
	clk.advance(4 * time.Millisecond)
	n, ok := e.Complete(p2, OutcomeDestination, target)
	if !ok || n.Outcome != OutcomeDestination || n.RTT != 4*time.Millisecond {
		t.Fatalf("Complete = %+v, %v", n, ok)
	}
	waitNotify(t, p2, OutcomeDestination)
	if _, ok := e.Complete(p2, OutcomeDestination, target); ok {
		t.Fatal("second Complete should fail")
	}
	// TCP ICMP unreachable is never classified as destination, even from target.
	p3 := pendings[2]
	e.HandleICMP(FamilyV4, icmpErrPacket(false, false, 3, icmpQuotedFor(true, 6, target, 0, 0, p3.Port, 443)), target)
	waitNotify(t, p3, OutcomeUnreachable)

	// IPv6 TCP matching with quoted tuple.
	t6 := mustIP(t, "2001:db8::10")
	p6, err := e.RegisterTCPBound(t6, FamilyV6, 80, 45100)
	if err != nil {
		t.Fatal(err)
	}
	e.HandleICMP(FamilyV6, icmpErrPacket(true, true, 0, icmpQuotedFor(false, 6, t6, 0, 0, p6.Port, 80)), router)
	waitNotify(t, p6, OutcomeHop)
}

func TestPendingLifecycleAndEngineClose(t *testing.T) {
	clk := &fakeClock{t: time.Unix(7000, 0)}
	e := newTestEngine(t, clk)
	target := mustIP(t, "1.2.3.4")

	p, err := e.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := e.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if p.key == p2.key || p.seq == p2.seq {
		t.Fatalf("duplicate ICMP key/seq: %v/%v", p.key, p2.key)
	}
	if p2.key != p.key+1 || p2.seq != uint16(p2.key) {
		t.Fatalf("expected monotonic key/seq, got %d/%d", p2.key, p2.seq)
	}
	e.Close()
	// Close wakes pending probes with OutcomeError.
	select {
	case n := <-p.C:
		if n.Outcome != OutcomeError || !errors.Is(n.Err, errEngineClosed) {
			t.Fatalf("close notification = %+v", n)
		}
	default:
		t.Fatal("Close did not wake pending probe")
	}
	e.Close() // idempotent
	if _, err := e.RegisterICMP(target, FamilyV4); !errors.Is(err, errEngineClosed) {
		t.Fatalf("register after close = %v", err)
	}
	// Invalid target and bad port registration errors.
	e2 := newTestEngine(t, clk)
	defer e2.Close()
	if _, err := e2.RegisterICMP(nil, FamilyV4); err == nil {
		t.Fatal("expected invalid target error")
	}
	if _, err := e2.RegisterUDP(nil, FamilyV4); err == nil {
		t.Fatal("expected invalid target error")
	}
	if _, err := e2.RegisterTCPBound(target, FamilyV4, 0, 45000); err == nil {
		t.Fatal("expected invalid destination port error")
	}
	if _, err := e2.RegisterTCPBound(target, FamilyV4, 443, 0); err == nil {
		t.Fatal("expected invalid local port error")
	}
	// Missing family socket returns descriptive error.
	e3, err := newBase(Config{Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer e3.Close()
	if _, err := e3.RegisterICMP(target, FamilyV4); err == nil || errors.Is(err, errEngineClosed) {
		t.Fatalf("expected missing socket error, got %v", err)
	}
	if e3.FamilyError(FamilyV4) == nil {
		t.Fatal("expected FamilyError for v4")
	}
	e3.familyErr[FamilyV4] = errors.New("boom")
	if err := e3.FamilyError(FamilyV4); err == nil || err.Error() != "boom" {
		t.Fatalf("FamilyError = %v", err)
	}
}

func TestSendICMPValidationAndLimits(t *testing.T) {
	clk := &fakeClock{t: time.Unix(8000, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()
	target := mustIP(t, "8.8.8.8")
	p, _ := e.RegisterICMP(target, FamilyV4)
	if err := e.SendICMP(p, 1, 7); !errors.Is(err, errBadPayload) {
		t.Fatalf("payload error = %v", err)
	}
	// Dummy rawSocket has nil pc; SendICMP into nil socket wrapper will panic
	// if reached, so exercise closed engine path instead.
	e.Close()
	if err := e.SendICMP(p, 1, 56); !errors.Is(err, errEngineClosed) {
		t.Fatalf("closed send error = %v", err)
	}
}

func TestICMPSeqExhaustionAndInFlightUnique(t *testing.T) {
	clk := &fakeClock{t: time.Unix(9000, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()
	target := mustIP(t, "8.8.8.8")
	// Allocate and release many probes; sequence numbers advance monotonically.
	var prev uint16
	for i := 0; i < 16; i++ {
		p, err := e.RegisterICMP(target, FamilyV4)
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 && p.seq != prev+1 {
			t.Fatalf("seq did not advance: %d -> %d", prev, p.seq)
		}
		prev = p.seq
		e.Unregister(p)
	}
	// Fill all 65536 sequences to exercise exhaustion detection.
	kept := make([]*Pending, 0, 65536)
	for i := 0; i < 65536; i++ {
		p, err := e.RegisterICMP(target, FamilyV4)
		if err != nil {
			t.Fatalf("register %d: %v", i, err)
		}
		kept = append(kept, p)
	}
	if _, err := e.RegisterICMP(target, FamilyV4); !errors.Is(err, errNoICMPSeq) {
		t.Fatalf("expected sequence exhaustion, got %v", err)
	}
	for _, p := range kept {
		e.Unregister(p)
	}
}

func TestEngineExplicitLowUDPPortAndInvalidPort(t *testing.T) {
	clk := &fakeClock{t: time.Unix(9500, 0)}
	e, err := newBase(Config{UDPPort: 53, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	e.sockets[FamilyV4] = &rawSocket{family: FamilyV4}
	defer e.Close()
	target := mustIP(t, "8.8.8.8")
	p, err := e.RegisterUDP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if p.DestinationPort() != 53 {
		t.Fatalf("first port for explicit Port=53 = %d, want 53", p.DestinationPort())
	}
	e.Unregister(p)
	if _, err := newBase(Config{UDPPort: 70000}); !errors.Is(err, errBadPortRange) {
		t.Fatalf("invalid UDP port error = %v", err)
	}
}

func TestTCPBoundRegistrationAndQuarantine(t *testing.T) {
	clk := &fakeClock{t: time.Unix(9700, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()
	target := mustIP(t, "203.0.113.5")
	other := mustIP(t, "203.0.113.6")
	p, err := e.RegisterTCPBound(target, FamilyV4, 443, 45000)
	if err != nil {
		t.Fatal(err)
	}
	if p.LocalPort() != 45000 {
		t.Fatalf("local port = %d, want 45000", p.LocalPort())
	}
	// Duplicate active tuple is rejected and does not leave a pending entry.
	if _, err := e.RegisterTCPBound(target, FamilyV4, 443, 45000); !errors.Is(err, ErrTCPPortInUse) {
		t.Fatalf("duplicate tuple error = %v, want ErrTCPPortInUse", err)
	}
	key := tcpTupleKey{srcPort: 45000, dstPort: 443, target: p.targetKey}
	e.mu.Lock()
	if len(e.active) != 1 || e.tcpByTuple[key] != p {
		t.Fatalf("duplicate registration leaked state: active=%d", len(e.active))
	}
	e.mu.Unlock()
	p.MarkSent(clk.t)
	e.Unregister(p)
	// Released TCP source ports enter quarantine to protect against late ICMP
	// replies matching a newly bound pending probe.
	if _, err := e.RegisterTCPBound(target, FamilyV4, 443, 45000); !errors.Is(err, ErrTCPPortInUse) {
		t.Fatalf("quarantined port error = %v, want ErrTCPPortInUse", err)
	}
	if _, err := e.RegisterTCPBound(other, FamilyV4, 80, 45000); !errors.Is(err, ErrTCPPortInUse) {
		t.Fatalf("quarantined port on other target = %v, want ErrTCPPortInUse", err)
	}
	clk.advance(10 * time.Second)
	p2, err := e.RegisterTCPBound(target, FamilyV4, 443, 45000)
	if err != nil {
		t.Fatalf("register after quarantine expiry: %v", err)
	}
	e.Unregister(p2)
}

func TestEchoTokenRandomizedPerEngine(t *testing.T) {
	clk := &fakeClock{t: time.Unix(9800, 0)}
	e1, err := newBase(Config{Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	e2, err := newBase(Config{Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	if e1.echoToken == e2.echoToken {
		t.Fatalf("two engines received the same echo token %x", e1.echoToken)
	}
}

func TestICMPKeyRandomizedStartMonotonicAndWrap(t *testing.T) {
	clk := &fakeClock{t: time.Unix(9900, 0)}
	target := mustIP(t, "8.8.8.8")
	e1 := newTestEngine(t, clk)
	defer e1.Close()
	e2 := newTestEngine(t, clk)
	defer e2.Close()

	p1, err := e1.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p1b, err := e1.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if p1b.key != p1.key+1 || p1b.seq != uint16(p1b.key) {
		t.Fatalf("within-engine keys not monotonic: %d -> %d (seq=%d)", p1.key, p1b.key, p1b.seq)
	}
	p2, err := e2.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if p2.key == p1.key {
		t.Fatalf("two engines started at the same random key %d", p1.key)
	}

	// Verify uint32 key wrap remains valid and sequence uniqueness scanning
	// still skips active sequences after the wrap.
	e3 := newTestEngine(t, clk)
	defer e3.Close()
	e3.mu.Lock()
	e3.nextKey = math.MaxUint32
	e3.mu.Unlock()
	w1, err := e3.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	w2, err := e3.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if w1.key != math.MaxUint32 || w2.key != 0 {
		t.Fatalf("key wrap: got %d then %d, want %d then 0", w1.key, w2.key, uint32(math.MaxUint32))
	}
	if w1.seq != math.MaxUint16 || w2.seq != 0 {
		t.Fatalf("seq wrap: got %d then %d", w1.seq, w2.seq)
	}
}

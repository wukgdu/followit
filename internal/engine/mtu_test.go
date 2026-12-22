package engine

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestICMPFragNeededAndPacketTooBigMTU(t *testing.T) {
	clk := &fakeClock{t: time.Unix(4000, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()
	router4 := mustIP(t, "192.0.2.1")
	target4 := mustIP(t, "203.0.113.9")
	p4, err := e.RegisterUDPFixedDstPort(target4, FamilyV4, 33434)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.BindUDPSourcePort(p4, 40001); err != nil {
		t.Fatal(err)
	}
	q4 := icmpQuotedFor(true, 17, target4, 0, 0, 40001, 33434)
	pkt4 := icmpErrPacket(false, false, 4, q4)
	binary.BigEndian.PutUint16(pkt4[6:8], 1400)
	e.HandleICMP(FamilyV4, pkt4, router4)
	n4 := waitNotify(t, p4, OutcomeUnreachable)
	if n4.NextHopMTU != 1400 {
		t.Fatalf("IPv4 Frag Needed NextHopMTU = %d, want 1400", n4.NextHopMTU)
	}

	router6 := mustIP(t, "2001:db8::1")
	target6 := mustIP(t, "2001:db8::9")
	p6, err := e.RegisterUDPFixedDstPort(target6, FamilyV6, 33434)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.BindUDPSourcePort(p6, 40002); err != nil {
		t.Fatal(err)
	}
	q6 := icmpQuotedFor(false, 17, target6, 0, 0, 40002, 33434)
	pkt6 := icmpErrPacket(true, false, 0, q6)
	pkt6[0] = 2 // Packet Too Big
	binary.BigEndian.PutUint32(pkt6[4:8], 1380)
	e.HandleICMP(FamilyV6, pkt6, router6)
	n6 := waitNotify(t, p6, OutcomeUnreachable)
	if n6.NextHopMTU != 1380 {
		t.Fatalf("IPv6 PTB NextHopMTU = %d, want 1380", n6.NextHopMTU)
	}
}

func TestUDPFixedDstPortDoesNotReleaseAllocatorPort(t *testing.T) {
	e := newTestEngine(t, &fakeClock{t: time.Unix(4100, 0)})
	defer e.Close()
	target := mustIP(t, "203.0.113.9")
	dynamic, err := e.RegisterUDP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := e.RegisterUDPFixedDstPort(target, FamilyV4, 33434)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.BindUDPSourcePort(fixed, 40000); err != nil {
		t.Fatal(err)
	}
	e.Unregister(fixed)
	e.udpAlloc.mu.Lock()
	_, stillActive := e.udpAlloc.active[int(dynamic.Port)]
	e.udpAlloc.mu.Unlock()
	if !stillActive {
		t.Fatalf("fixed-port unregister released dynamic allocator port %d", dynamic.Port)
	}
	if _, err := e.RegisterUDPFixedDstPort(target, FamilyV4, 0); err == nil {
		t.Fatal("RegisterUDPFixedDstPort accepted port 0")
	}
	if _, err := e.RegisterUDPFixedDstPort(net.IPv4(203, 0, 113, 9), FamilyV4, 70000); err == nil {
		t.Fatal("RegisterUDPFixedDstPort accepted port 70000")
	}
}

func TestIPv6PacketTooBigWithQuotedFragmentHeader(t *testing.T) {
	e := newTestEngine(t, &fakeClock{t: time.Unix(4200, 0)})
	defer e.Close()
	router6 := mustIP(t, "2001:db8::1")
	target6 := mustIP(t, "2001:db8::9")
	p, err := e.RegisterUDPFixedDstPort(target6, FamilyV6, 33434)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.BindUDPSourcePort(p, 40003); err != nil {
		t.Fatal(err)
	}
	var s16, d16 [16]byte
	copy(d16[:], target6.To16())
	// Fragment header: next=UDP(17), reserved=0, offset=0, M=0, ident=0x1234.
	frag := []byte{17, 0, 0, 0, 0, 0, 0x12, 0x34}
	quoted := buildIPv6Quoted(44, s16, d16, frag, udpTransport(40003, 33434))
	pkt := icmpErrPacket(true, false, 0, quoted)
	pkt[0] = 2
	binary.BigEndian.PutUint32(pkt[4:8], 1300)
	e.HandleICMP(FamilyV6, pkt, router6)
	n := waitNotify(t, p, OutcomeUnreachable)
	if n.NextHopMTU != 1300 {
		t.Fatalf("IPv6 PTB with fragment quoted MTU = %d, want 1300", n.NextHopMTU)
	}
}

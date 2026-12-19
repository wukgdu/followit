package engine

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func echoProbeData(e *Engine, p *Pending) []byte {
	data := make([]byte, 16)
	binary.BigEndian.PutUint32(data[:4], p.key)
	copy(data[4:8], e.echoToken[:])
	return data
}

func TestHandleICMPWithTTLPropagatesToNotification(t *testing.T) {
	clk := &fakeClock{t: time.Unix(3500, 0)}
	e := newTestEngine(t, clk)
	defer e.Close()

	target4 := mustIP(t, "8.8.8.8")
	p4, err := e.RegisterICMP(target4, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p4.MarkSent(clk.t)
	e.HandleICMPWithTTL(FamilyV4, echoReplyPacket(false, e.id, p4.seq, echoProbeData(e, p4)), target4, 57)
	n := waitNotify(t, p4, OutcomeDestination)
	if n.TTL != 57 || !n.Peer.Equal(target4) {
		t.Fatalf("IPv4 notification = %+v, want TTL 57", n)
	}

	target6 := mustIP(t, "2001:db8::1")
	p6, err := e.RegisterICMP(target6, FamilyV6)
	if err != nil {
		t.Fatal(err)
	}
	p6.MarkSent(clk.t)
	e.HandleICMPWithTTL(FamilyV6, echoReplyPacket(true, e.id, p6.seq, echoProbeData(e, p6)), target6, 42)
	n = waitNotify(t, p6, OutcomeDestination)
	if n.TTL != 42 || !n.Peer.Equal(target6) {
		t.Fatalf("IPv6 notification = %+v, want TTL 42", n)
	}
}

func TestReadLoopPropagatesTTL(t *testing.T) {
	fake := newFakeRawConn(FamilyV4)
	withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) { return fake, nil })
	clk := &fakeClock{t: time.Unix(3600, 0)}
	eng, err := New(Config{WantV4: true, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	target := mustIP(t, "8.8.8.8")
	p, err := eng.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p.MarkSent(clk.t)
	fake.readCh <- readEvent{
		data: echoReplyPacket(false, eng.id, p.seq, echoProbeData(eng, p)),
		peer: &net.IPAddr{IP: target},
		ttl:  61,
	}
	select {
	case n := <-p.C:
		if n.Outcome != OutcomeDestination || n.TTL != 61 {
			t.Fatalf("read-loop notification = %+v, want destination TTL 61", n)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for read-loop notification")
	}
}

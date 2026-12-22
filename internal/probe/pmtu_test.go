package probe

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
)

func TestPayloadConstantsAndHeaderSize(t *testing.T) {
	if MaxPayloadForFamily(engine.FamilyV4) != 65507 || MaxPayloadForFamily(engine.FamilyV6) != 65527 {
		t.Fatalf("MaxPayloadForFamily mismatch")
	}
	if HeaderSize(engine.FamilyV4, KindUDP) != 28 || HeaderSize(engine.FamilyV6, KindICMP) != 48 {
		t.Fatalf("HeaderSize mismatch")
	}
}

func TestProbePayloadICMPAndLocalEMSGSIZE(t *testing.T) {
	target := net.IPv4(127, 0, 0, 1).To4()
	f := newFakeEngine()
	p := pendingWithPort(0)
	f.icmpP = p
	f.onSend = func(p *engine.Pending, ttl, size int) {
		notify(p, engine.Notification{
			Outcome: engine.OutcomeUnreachable, Peer: net.IPv4(10, 0, 0, 1).To4(),
			RTT: time.Millisecond, NextHopMTU: 1400,
		})
	}
	pr := New(Config{Engine: f, Kind: KindICMP, Timeout: time.Second, PayloadSize: 56, DontFragment: true})
	res := pr.ProbePayload(context.Background(), 64, target, engine.FamilyV4, 123)
	if res.Outcome != OutcomeUnreachable || res.NextHopMTU != 1400 || !res.Sent {
		t.Fatalf("ICMP payload result = %+v", res)
	}
	if len(f.sends) != 1 || f.sends[0].size != 123 || f.sends[0].ttl != 64 {
		t.Fatalf("ICMP payload sends = %+v", f.sends)
	}

	f2 := newFakeEngine()
	f2.icmpP = pendingWithPort(0)
	f2.sendErr = syscall.EMSGSIZE
	pr2 := New(Config{Engine: f2, Kind: KindICMP, Timeout: time.Second})
	res = pr2.ProbePayload(context.Background(), 64, target, engine.FamilyV4, 70000)
	if res.Outcome != OutcomeError || !res.LocalEMSGSIZE || res.Sent || !errors.Is(res.Err, syscall.EMSGSIZE) {
		t.Fatalf("ICMP EMSGSIZE result = %+v", res)
	}
}

func TestProbePayloadUDPFixedPort(t *testing.T) {
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.LocalAddr().(*net.UDPAddr).Port
	target := net.IPv4(127, 0, 0, 1).To4()
	f := newFakeEngine()
	p := pendingWithPort(port)
	f.udpP = p
	received := make(chan int, 1)
	go func() {
		buf := make([]byte, 128)
		n, _, err := l.ReadFromUDP(buf)
		if err != nil {
			received <- -1
			return
		}
		received <- n
		notify(p, engine.Notification{Outcome: engine.OutcomeDestination, Peer: target, RTT: 2 * time.Millisecond})
	}()
	pr := New(Config{Engine: f, Kind: KindUDP, Timeout: time.Second, Port: port, Source: target, DontFragment: true})
	res := pr.ProbePayload(context.Background(), 64, target, engine.FamilyV4, 20)
	if res.Outcome != OutcomeDestination || !res.Sent || res.Err != nil {
		t.Fatalf("UDP fixed result = %+v", res)
	}
	if n := <-received; n != 20 {
		t.Fatalf("received payload size = %d, want 20", n)
	}
	f.mu.Lock()
	fixed := append([]int(nil), f.fixedUDPPorts...)
	f.mu.Unlock()
	if len(fixed) != 1 || fixed[0] != port {
		t.Fatalf("fixed UDP ports = %v, want [%d]", fixed, port)
	}
}

func TestNotificationToResultNextHopMTU(t *testing.T) {
	res := notificationToResult(engine.Notification{
		Outcome: engine.OutcomeUnreachable, NextHopMTU: 1380,
	}, true)
	if res.NextHopMTU != 1380 || res.Outcome != OutcomeUnreachable {
		t.Fatalf("notificationToResult = %+v", res)
	}
}

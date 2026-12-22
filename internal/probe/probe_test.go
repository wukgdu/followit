package probe

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
)

type sendCall struct {
	ttl, size int
}

type completeCall struct {
	outcome engine.Outcome
	peer    net.IP
}

type fakeEngine struct {
	mu            sync.Mutex
	now           time.Time
	regErr        error
	sendErr       error
	icmpP         *engine.Pending
	udpP          *engine.Pending
	tcpP          *engine.Pending
	onSend        func(p *engine.Pending, ttl, size int)
	unregisters   []*engine.Pending
	sends         []sendCall
	completes     []completeCall
	completeRTT   time.Duration
	completeErr   error
	registers     int
	tcpRegisters  int
	tcpRegErrs    []error
	boundTCPPorts []int
	bindErr       error
	bindPorts     []int
	fixedUDPPorts []int
	sendHookP     *engine.Pending
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{now: time.Unix(100, 0), completeRTT: 2 * time.Millisecond}
}

func (f *fakeEngine) RegisterICMP(target net.IP, fam engine.Family) (*engine.Pending, error) {
	f.mu.Lock()
	f.registers++
	err := f.regErr
	p := f.icmpP
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (f *fakeEngine) RegisterUDP(target net.IP, fam engine.Family) (*engine.Pending, error) {
	f.mu.Lock()
	f.registers++
	err := f.regErr
	p := f.udpP
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (f *fakeEngine) RegisterUDPFixedDstPort(target net.IP, fam engine.Family, dstPort int) (*engine.Pending, error) {
	f.mu.Lock()
	f.registers++
	f.fixedUDPPorts = append(f.fixedUDPPorts, dstPort)
	err := f.regErr
	p := f.udpP
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (f *fakeEngine) BindUDPSourcePort(p *engine.Pending, srcPort int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.bindErr != nil {
		return f.bindErr
	}
	f.bindPorts = append(f.bindPorts, srcPort)
	return nil
}

func (f *fakeEngine) RegisterTCPBound(target net.IP, fam engine.Family, dstPort, localPort int) (*engine.Pending, error) {
	f.mu.Lock()
	f.registers++
	f.tcpRegisters++
	f.boundTCPPorts = append(f.boundTCPPorts, localPort)
	err := f.regErr
	if len(f.tcpRegErrs) > 0 {
		err = f.tcpRegErrs[0]
		f.tcpRegErrs = f.tcpRegErrs[1:]
	}
	p := f.tcpP
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if p == nil {
		p = &engine.Pending{C: make(chan engine.Notification, 1)}
	}
	p.Port = uint16(localPort)
	return p, nil
}

func (f *fakeEngine) SendICMP(p *engine.Pending, ttl, payloadSize int) error {
	f.mu.Lock()
	f.sends = append(f.sends, sendCall{ttl: ttl, size: payloadSize})
	err := f.sendErr
	hook := f.onSend
	now := f.now
	f.mu.Unlock()
	if err != nil {
		return err
	}
	p.MarkSent(now)
	if hook != nil {
		hook(p, ttl, payloadSize)
	}
	return nil
}

func (f *fakeEngine) Complete(p *engine.Pending, outcome engine.Outcome, peer net.IP) (engine.Notification, bool) {
	f.mu.Lock()
	f.completes = append(f.completes, completeCall{outcome: outcome, peer: peer})
	rtt := f.completeRTT
	err := f.completeErr
	f.mu.Unlock()
	n := engine.Notification{Outcome: outcome, Peer: peer, RTT: rtt, Err: err}
	select {
	case p.C <- n:
	default:
	}
	return n, true
}

func (f *fakeEngine) Unregister(p *engine.Pending) {
	f.mu.Lock()
	f.unregisters = append(f.unregisters, p)
	f.mu.Unlock()
}

func (f *fakeEngine) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeEngine) unregisterCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.unregisters)
}

func (f *fakeEngine) completeList() []completeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]completeCall(nil), f.completes...)
}

func pendingWithPort(port int) *engine.Pending {
	return &engine.Pending{C: make(chan engine.Notification, 1), Port: uint16(port)}
}

func notify(p *engine.Pending, n engine.Notification) {
	select {
	case p.C <- n:
	default:
	}
}

func TestNewDefaultsAndValidation(t *testing.T) {
	p := New(Config{})
	if p.cfg.Timeout != 3*time.Second || p.cfg.PayloadSize != 56 {
		t.Fatalf("defaults = %+v", p.cfg)
	}
	p2 := New(Config{Timeout: time.Millisecond, PayloadSize: 12})
	if p2.cfg.Timeout != time.Millisecond || p2.cfg.PayloadSize != 12 {
		t.Fatalf("explicit = %+v", p2.cfg)
	}
	f := newFakeEngine()
	pr := New(Config{Engine: f, Kind: Kind(99), Timeout: time.Millisecond})
	if res := pr.Probe(context.Background(), 1, net.ParseIP("127.0.0.1").To4(), engine.FamilyV4); res.Outcome != OutcomeError || res.Err == nil || res.Sent {
		t.Fatalf("unsupported kind = %+v", res)
	}
	// Nil context is treated as Background.
	if res := pr.Probe(nil, 1, net.ParseIP("127.0.0.1").To4(), engine.FamilyV4); res.Outcome != OutcomeError {
		t.Fatalf("nil ctx result = %+v", res)
	}
	// Invalid target.
	prICMP := New(Config{Engine: f, Kind: KindICMP})
	if res := prICMP.Probe(context.Background(), 1, nil, engine.FamilyV4); res.Outcome != OutcomeError || res.Err == nil {
		t.Fatalf("invalid target = %+v", res)
	}
	// Closed context before registration.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := prICMP.Probe(ctx, 1, net.ParseIP("127.0.0.1").To4(), engine.FamilyV4); res.Outcome != OutcomeError || !errors.Is(res.Err, context.Canceled) || res.Sent {
		t.Fatalf("canceled before = %+v", res)
	}
	if f.registers != 0 {
		t.Fatalf("registered on canceled ctx: %d", f.registers)
	}
}

func TestProbeICMPFlows(t *testing.T) {
	target := net.ParseIP("127.0.0.1").To4()
	t.Run("destination notification", func(t *testing.T) {
		f := newFakeEngine()
		p := pendingWithPort(0)
		f.icmpP = p
		f.onSend = func(p *engine.Pending, ttl, size int) {
			notify(p, engine.Notification{Outcome: engine.OutcomeDestination, Peer: target, RTT: 7 * time.Millisecond})
		}
		pr := New(Config{Engine: f, Kind: KindICMP, Timeout: time.Second, PayloadSize: 56})
		res := pr.Probe(context.Background(), 3, target, engine.FamilyV4)
		if res.Outcome != OutcomeDestination || !res.Sent || res.RTT != 7*time.Millisecond || !res.Addr.Equal(target) {
			t.Fatalf("result = %+v", res)
		}
		if len(f.sends) != 1 || f.sends[0].ttl != 3 || f.sends[0].size != 56 {
			t.Fatalf("sends = %+v", f.sends)
		}
		if f.unregisterCount() != 0 {
			t.Fatalf("unexpected unregister on completion")
		}
	})
	t.Run("outcome mappings", func(t *testing.T) {
		cases := []struct {
			name    string
			notif   engine.Notification
			outcome Outcome
			wantErr bool
		}{
			{"hop", engine.Notification{Outcome: engine.OutcomeHop, Peer: target, RTT: time.Millisecond}, OutcomeHop, false},
			{"unreachable", engine.Notification{Outcome: engine.OutcomeUnreachable, Peer: target, RTT: time.Millisecond}, OutcomeUnreachable, false},
			{"error", engine.Notification{Outcome: engine.OutcomeError, Err: errors.New("closed")}, OutcomeError, true},
			{"unknown", engine.Notification{Outcome: engine.Outcome(99)}, OutcomeError, false},
		}
		for _, tc := range cases {
			f := newFakeEngine()
			p := pendingWithPort(0)
			f.icmpP = p
			tc := tc
			f.onSend = func(p *engine.Pending, ttl, size int) { notify(p, tc.notif) }
			pr := New(Config{Engine: f, Kind: KindICMP, Timeout: time.Second})
			res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
			if res.Outcome != tc.outcome || res.Sent != true {
				t.Fatalf("%s: result = %+v", tc.name, res)
			}
			if (res.Err != nil) != tc.wantErr {
				t.Fatalf("%s: err = %v wantErr %v", tc.name, res.Err, tc.wantErr)
			}
			if tc.name == "hop" || tc.name == "unreachable" {
				if res.RTT != time.Millisecond || !res.Addr.Equal(target) {
					t.Fatalf("%s: addr/rtt = %+v", tc.name, res)
				}
			}
		}
	})
	t.Run("timeout", func(t *testing.T) {
		f := newFakeEngine()
		f.icmpP = pendingWithPort(0)
		pr := New(Config{Engine: f, Kind: KindICMP, Timeout: 15 * time.Millisecond})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeTimeout || !res.Sent || res.Addr != nil || res.RTT != 0 || res.Err != nil {
			t.Fatalf("timeout result = %+v", res)
		}
		if f.unregisterCount() != 1 {
			t.Fatalf("unregister count = %d", f.unregisterCount())
		}
	})
	t.Run("send error", func(t *testing.T) {
		f := newFakeEngine()
		f.icmpP = pendingWithPort(0)
		f.sendErr = errors.New("send failed")
		pr := New(Config{Engine: f, Kind: KindICMP, Timeout: time.Second})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeError || res.Sent || !errors.Is(res.Err, f.sendErr) {
			t.Fatalf("send error result = %+v", res)
		}
		if f.unregisterCount() != 1 {
			t.Fatalf("unregister count = %d", f.unregisterCount())
		}
	})
	t.Run("register error", func(t *testing.T) {
		f := newFakeEngine()
		f.regErr = errors.New("no ports")
		pr := New(Config{Engine: f, Kind: KindICMP, Timeout: time.Second})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeError || res.Sent || !errors.Is(res.Err, f.regErr) || f.unregisterCount() != 0 {
			t.Fatalf("register error result = %+v unreg=%d", res, f.unregisterCount())
		}
	})
	t.Run("context canceled while waiting", func(t *testing.T) {
		f := newFakeEngine()
		p := pendingWithPort(0)
		f.icmpP = p
		sent := make(chan struct{}, 1)
		f.onSend = func(p *engine.Pending, ttl, size int) { sent <- struct{}{} }
		ctx, cancel := context.WithCancel(context.Background())
		pr := New(Config{Engine: f, Kind: KindICMP, Timeout: time.Second})
		done := make(chan Result, 1)
		go func() { done <- pr.Probe(ctx, 1, target, engine.FamilyV4) }()
		<-sent
		cancel()
		res := <-done
		if res.Outcome != OutcomeError || !res.Sent || !errors.Is(res.Err, context.Canceled) {
			t.Fatalf("canceled result = %+v", res)
		}
		if f.unregisterCount() != 1 {
			t.Fatalf("unregister count = %d", f.unregisterCount())
		}
	})
	t.Run("context canceled after registration before send", func(t *testing.T) {
		f := newFakeEngine()
		f.icmpP = pendingWithPort(0)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		// Call probeICMP directly so the top-level ctx check is bypassed.
		pr := New(Config{Engine: f, Kind: KindICMP, Timeout: time.Second})
		res := pr.probeICMP(ctx, 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeError || !errors.Is(res.Err, context.Canceled) || res.Sent || f.unregisterCount() != 1 {
			t.Fatalf("post-register cancel result = %+v unreg=%d", res, f.unregisterCount())
		}
	})
}

func TestProbeUDPLoopbackFlows(t *testing.T) {
	listenUDP := func(t *testing.T) *net.UDPConn {
		t.Helper()
		l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	t.Run("success payload and notification", func(t *testing.T) {
		l := listenUDP(t)
		defer l.Close()
		port := l.LocalAddr().(*net.UDPAddr).Port
		f := newFakeEngine()
		p := pendingWithPort(port)
		f.udpP = p
		received := make(chan int, 1)
		target := net.IPv4(127, 0, 0, 1).To4()
		go func() {
			buf := make([]byte, 128)
			n, _, err := l.ReadFromUDP(buf)
			if err != nil {
				received <- -1
				return
			}
			received <- n
			notify(p, engine.Notification{Outcome: engine.OutcomeHop, Peer: target, RTT: 3 * time.Millisecond})
		}()
		pr := New(Config{Engine: f, Kind: KindUDP, Timeout: time.Second, PayloadSize: 12, Source: net.IPv4(127, 0, 0, 1)})
		res := pr.Probe(context.Background(), 2, target, engine.FamilyV4)
		if res.Outcome != OutcomeHop || !res.Sent || res.RTT != 3*time.Millisecond || !res.Addr.Equal(target) {
			t.Fatalf("UDP result = %+v", res)
		}
		if n := <-received; n != 12 {
			t.Fatalf("received payload size = %d, want 12", n)
		}
		if f.unregisterCount() != 0 {
			t.Fatalf("unexpected unregister")
		}
		f.mu.Lock()
		bound := append([]int(nil), f.bindPorts...)
		f.mu.Unlock()
		if len(bound) != 1 || bound[0] <= 0 {
			t.Fatalf("bound UDP source ports = %v, want one positive port", bound)
		}
	})
	t.Run("small payload padded to 8", func(t *testing.T) {
		l := listenUDP(t)
		defer l.Close()
		port := l.LocalAddr().(*net.UDPAddr).Port
		f := newFakeEngine()
		p := pendingWithPort(port)
		f.udpP = p
		received := make(chan int, 1)
		target := net.IPv4(127, 0, 0, 1).To4()
		go func() {
			buf := make([]byte, 64)
			n, _, err := l.ReadFromUDP(buf)
			if err != nil {
				received <- -1
				return
			}
			received <- n
			notify(p, engine.Notification{Outcome: engine.OutcomeDestination, Peer: target, RTT: time.Millisecond})
		}()
		pr := New(Config{Engine: f, Kind: KindUDP, Timeout: time.Second, PayloadSize: 2})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeDestination {
			t.Fatalf("result = %+v", res)
		}
		if n := <-received; n != 8 {
			t.Fatalf("payload size = %d, want 8", n)
		}
	})
	t.Run("dial error wrong family", func(t *testing.T) {
		f := newFakeEngine()
		f.udpP = pendingWithPort(33434)
		pr := New(Config{Engine: f, Kind: KindUDP, Timeout: 100 * time.Millisecond})
		// IPv6 target with an IPv4 probe triggers a dial failure.
		res := pr.Probe(context.Background(), 1, net.ParseIP("::1"), engine.FamilyV4)
		if res.Outcome != OutcomeError || res.Sent || res.Err == nil {
			t.Fatalf("dial error result = %+v", res)
		}
		if f.unregisterCount() != 1 {
			t.Fatalf("unregister count = %d", f.unregisterCount())
		}
	})
	t.Run("register error and canceled context", func(t *testing.T) {
		f := newFakeEngine()
		f.regErr = errors.New("boom")
		pr := New(Config{Engine: f, Kind: KindUDP, Timeout: time.Second})
		res := pr.Probe(context.Background(), 1, net.IPv4(127, 0, 0, 1).To4(), engine.FamilyV4)
		if res.Outcome != OutcomeError || !errors.Is(res.Err, f.regErr) || res.Sent {
			t.Fatalf("register error = %+v", res)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res = pr.Probe(ctx, 1, net.IPv4(127, 0, 0, 1).To4(), engine.FamilyV4)
		if res.Outcome != OutcomeError || !errors.Is(res.Err, context.Canceled) || res.Sent {
			t.Fatalf("pre-cancel = %+v", res)
		}
		f.regErr = nil
		f.udpP = pendingWithPort(33434)
		pr2 := New(Config{Engine: f, Kind: KindUDP, Timeout: time.Second})
		res = pr2.probeUDP(ctx, 1, net.IPv4(127, 0, 0, 1).To4(), engine.FamilyV4)
		if res.Outcome != OutcomeError || !errors.Is(res.Err, context.Canceled) || res.Sent || f.unregisterCount() != 1 {
			t.Fatalf("post-register cancel = %+v unreg=%d", res, f.unregisterCount())
		}
	})
	t.Run("bind source port failure", func(t *testing.T) {
		f := newFakeEngine()
		pend := pendingWithPort(freeUDPPort(t))
		f.udpP = pend
		f.bindErr = errors.New("bind index failed")
		pr := New(Config{Engine: f, Kind: KindUDP, Timeout: time.Second, PayloadSize: 8})
		res := pr.Probe(context.Background(), 1, net.IPv4(127, 0, 0, 1).To4(), engine.FamilyV4)
		if res.Outcome != OutcomeError || res.Sent || !errors.Is(res.Err, f.bindErr) {
			t.Fatalf("bind error result = %+v", res)
		}
		if f.unregisterCount() != 1 {
			t.Fatalf("unregister count = %d", f.unregisterCount())
		}
	})
	t.Run("cancel while waiting", func(t *testing.T) {
		l := listenUDP(t)
		defer l.Close()
		port := l.LocalAddr().(*net.UDPAddr).Port
		f := newFakeEngine()
		p := pendingWithPort(port)
		f.udpP = p
		packetSeen := make(chan struct{}, 1)
		go func() {
			buf := make([]byte, 64)
			_, _, _ = l.ReadFromUDP(buf)
			packetSeen <- struct{}{}
		}()
		ctx, cancel := context.WithCancel(context.Background())
		target := net.IPv4(127, 0, 0, 1).To4()
		pr := New(Config{Engine: f, Kind: KindUDP, Timeout: time.Second, PayloadSize: 8})
		done := make(chan Result, 1)
		go func() { done <- pr.Probe(ctx, 1, target, engine.FamilyV4) }()
		<-packetSeen
		cancel()
		res := <-done
		if res.Outcome != OutcomeError || !res.Sent || !errors.Is(res.Err, context.Canceled) {
			t.Fatalf("canceled UDP = %+v", res)
		}
		if f.unregisterCount() != 1 {
			t.Fatalf("unregister count = %d", f.unregisterCount())
		}
	})
	t.Run("timeout", func(t *testing.T) {
		l := listenUDP(t)
		defer l.Close()
		port := l.LocalAddr().(*net.UDPAddr).Port
		go func() {
			buf := make([]byte, 64)
			_, _, _ = l.ReadFromUDP(buf)
		}()
		f := newFakeEngine()
		f.udpP = pendingWithPort(port)
		pr := New(Config{Engine: f, Kind: KindUDP, Timeout: 15 * time.Millisecond, PayloadSize: 8})
		res := pr.Probe(context.Background(), 1, net.IPv4(127, 0, 0, 1).To4(), engine.FamilyV4)
		if res.Outcome != OutcomeTimeout || !res.Sent || res.Addr != nil {
			t.Fatalf("UDP timeout = %+v", res)
		}
		if f.unregisterCount() != 1 {
			t.Fatalf("unregister count = %d", f.unregisterCount())
		}
	})
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	_ = l.Close()
	return port
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func TestProbeTCPFlows(t *testing.T) {
	target := net.IPv4(127, 0, 0, 1).To4()
	t.Run("connect success is destination", func(t *testing.T) {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		accepted := make(chan int, 1)
		go func() {
			c, err := l.AcceptTCP()
			if err == nil {
				port := c.RemoteAddr().(*net.TCPAddr).Port
				_ = c.Close()
				accepted <- port
			}
		}()
		f := newFakeEngine()
		p := pendingWithPort(0)
		f.tcpP = p
		f.completeRTT = 2 * time.Millisecond
		pr := New(Config{Engine: f, Kind: KindTCP, Timeout: time.Second, Port: l.Addr().(*net.TCPAddr).Port, Source: net.IPv4(127, 0, 0, 1)})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeDestination || !res.Sent || res.RTT != 2*time.Millisecond || !res.Addr.Equal(target) {
			t.Fatalf("TCP success result = %+v", res)
		}
		clientPort := <-accepted
		f.mu.Lock()
		boundPorts := append([]int(nil), f.boundTCPPorts...)
		f.mu.Unlock()
		if len(boundPorts) != 1 || boundPorts[0] != clientPort || clientPort <= 0 {
			t.Fatalf("registered local port(s) = %v, listener saw client port %d", boundPorts, clientPort)
		}
		calls := f.completeList()
		if len(calls) != 1 || calls[0].outcome != engine.OutcomeDestination || !calls[0].peer.Equal(target) {
			t.Fatalf("complete calls = %+v", calls)
		}
	})
	t.Run("connection refused is destination", func(t *testing.T) {
		closedPort := freeTCPPort(t)
		f := newFakeEngine()
		f.tcpP = pendingWithPort(0)
		pr := New(Config{Engine: f, Kind: KindTCP, Timeout: time.Second, Port: closedPort})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeDestination || !res.Sent || !res.Addr.Equal(target) {
			t.Fatalf("TCP refused result = %+v", res)
		}
		if len(f.completeList()) != 1 {
			t.Fatalf("expected Complete on RST")
		}
	})
	t.Run("local bind failure before connect is error", func(t *testing.T) {
		f := newFakeEngine()
		f.tcpP = pendingWithPort(0)
		// Source address 192.0.2.1 is not assigned locally, so the Control
		// callback's bind fails before pending registration/connect.
		pr := New(Config{Engine: f, Kind: KindTCP, Timeout: 200 * time.Millisecond, Port: freeTCPPort(t), Source: net.ParseIP("192.0.2.1")})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeError || res.Sent || res.Err == nil {
			t.Fatalf("bind failure result = %+v", res)
		}
		if len(f.completeList()) != 0 || f.unregisterCount() != 0 || f.tcpRegisters != 0 {
			t.Fatalf("bind failure complete=%d unreg=%d tcpRegs=%d", len(f.completeList()), f.unregisterCount(), f.tcpRegisters)
		}
	})
	t.Run("register error and pre-cancel", func(t *testing.T) {
		f := newFakeEngine()
		f.regErr = errors.New("no port")
		pr := New(Config{Engine: f, Kind: KindTCP, Timeout: time.Second, Port: 80})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeError || !errors.Is(res.Err, f.regErr) || res.Sent {
			t.Fatalf("register error = %+v", res)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res = pr.Probe(ctx, 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeError || !errors.Is(res.Err, context.Canceled) || res.Sent {
			t.Fatalf("pre-cancel = %+v", res)
		}
		f.regErr = nil
		f.tcpP = pendingWithPort(0)
		res, retry := pr.probeTCPAttempt(ctx, 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeError || !errors.Is(res.Err, context.Canceled) || res.Sent || retry || f.unregisterCount() != 0 {
			t.Fatalf("post-register cancel = %+v retry=%v unreg=%d", res, retry, f.unregisterCount())
		}
	})
	t.Run("EADDRINUSE retries with fresh socket", func(t *testing.T) {
		dest, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer dest.Close()
		accepted := make(chan struct{}, 1)
		go func() {
			c, err := dest.AcceptTCP()
			if err == nil {
				_ = c.Close()
				accepted <- struct{}{}
			}
		}()

		oldBind := bindEphemeralFunc
		defer func() { bindEphemeralFunc = oldBind }()
		var bindCalls atomic.Int32
		bindEphemeralFunc = func(fam engine.Family, src net.IP, c syscall.RawConn) (int, error) {
			if bindCalls.Add(1) == 1 {
				return 0, testBindInUseErr()
			}
			return oldBind(fam, src, c)
		}

		f := newFakeEngine()
		f.tcpP = pendingWithPort(0)
		pr := New(Config{Engine: f, Kind: KindTCP, Timeout: time.Second, Port: dest.Addr().(*net.TCPAddr).Port, Source: net.IPv4(127, 0, 0, 1)})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeDestination || !res.Sent || res.Addr == nil || !res.Addr.Equal(target) {
			t.Fatalf("retry result = %+v", res)
		}
		if bindCalls.Load() != 2 {
			t.Fatalf("bind attempts = %d, want 2", bindCalls.Load())
		}
		if f.tcpRegisters != 1 || len(f.completeList()) != 1 || f.completeList()[0].outcome != engine.OutcomeDestination {
			t.Fatalf("tcpRegisters=%d completes=%+v", f.tcpRegisters, f.completeList())
		}
		f.mu.Lock()
		boundPorts := append([]int(nil), f.boundTCPPorts...)
		f.mu.Unlock()
		if len(boundPorts) != 1 || boundPorts[0] <= 0 {
			t.Fatalf("bound TCP ports = %v, want one actual port", boundPorts)
		}
		select {
		case <-accepted:
		case <-time.After(time.Second):
			t.Fatal("destination port never accepted the retried connection")
		}
	})
	t.Run("engine port conflict retries with fresh socket", func(t *testing.T) {
		dest, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer dest.Close()
		go func() {
			if c, err := dest.AcceptTCP(); err == nil {
				_ = c.Close()
			}
		}()
		f := newFakeEngine()
		f.tcpP = pendingWithPort(0)
		f.tcpRegErrs = []error{engine.ErrTCPPortInUse}
		pr := New(Config{Engine: f, Kind: KindTCP, Timeout: time.Second, Port: dest.Addr().(*net.TCPAddr).Port, Source: net.IPv4(127, 0, 0, 1)})
		res := pr.Probe(context.Background(), 1, target, engine.FamilyV4)
		if res.Outcome != OutcomeDestination || !res.Sent {
			t.Fatalf("port-conflict retry result = %+v", res)
		}
		f.mu.Lock()
		regs := f.tcpRegisters
		bound := append([]int(nil), f.boundTCPPorts...)
		f.mu.Unlock()
		if regs != 2 || len(bound) != 2 {
			t.Fatalf("registrations=%d bound=%v, want two attempts", regs, bound)
		}
		if len(f.completeList()) != 1 || f.unregisterCount() != 0 {
			t.Fatalf("completes=%+v unreg=%d", f.completeList(), f.unregisterCount())
		}
	})
	t.Run("timeout with non-refused dial error is not destination", func(t *testing.T) {
		f := newFakeEngine()
		f.tcpP = pendingWithPort(freeTCPPort(t))
		// Documentation-only IPv6 prefix is normally unreachable; if it has a
		// route the dialer timeout still yields the same timeout result.
		pr := New(Config{Engine: f, Kind: KindTCP, Timeout: 30 * time.Millisecond, Port: 80})
		res := pr.Probe(context.Background(), 1, net.ParseIP("2001:db8::1"), engine.FamilyV6)
		if res.Outcome != OutcomeTimeout || res.Sent != true || res.Addr != nil {
			t.Fatalf("TCP timeout result = %+v", res)
		}
		if len(f.completeList()) != 0 {
			t.Fatalf("timeout must not Complete destination: %+v", f.completeList())
		}
		if f.unregisterCount() != 1 {
			t.Fatalf("unregister count = %d", f.unregisterCount())
		}
	})
	t.Run("context cancel while connecting", func(t *testing.T) {
		f := newFakeEngine()
		f.tcpP = pendingWithPort(freeTCPPort(t))
		pr := New(Config{Engine: f, Kind: KindTCP, Timeout: 5 * time.Second, Port: 80})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan Result, 1)
		go func() { done <- pr.Probe(ctx, 1, net.ParseIP("2001:db8::1"), engine.FamilyV6) }()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case res := <-done:
			if res.Outcome != OutcomeError || !res.Sent || !errors.Is(res.Err, context.Canceled) {
				t.Fatalf("canceled TCP result = %+v", res)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("TCP probe did not cancel promptly")
		}
		if len(f.completeList()) != 0 || f.unregisterCount() != 1 {
			t.Fatalf("cancel complete=%d unreg=%d", len(f.completeList()), f.unregisterCount())
		}
	})
}

func TestSourceForAndTTLControl(t *testing.T) {
	v4 := net.ParseIP("127.0.0.1")
	v6 := net.ParseIP("::1")
	p := New(Config{Source: v4})
	if src := p.sourceFor(engine.FamilyV4); src == nil || !src.Equal(v4) {
		t.Fatalf("v4 source = %v", src)
	}
	if src := p.sourceFor(engine.FamilyV6); src != nil {
		t.Fatalf("v6 source should be nil for v4 config: %v", src)
	}
	p6 := New(Config{Source: v6})
	if src := p6.sourceFor(engine.FamilyV6); src == nil || !src.Equal(v6) {
		t.Fatalf("v6 source = %v", src)
	}
	if src := p6.sourceFor(engine.FamilyV4); src != nil {
		t.Fatal("v4 source should be nil for v6 config")
	}
	if src := New(Config{}).sourceFor(engine.FamilyV4); src != nil {
		t.Fatal("empty source should be nil")
	}
	if src := New(Config{Source: []byte{1, 2, 3}}).sourceFor(engine.FamilyV4); src != nil {
		t.Fatal("invalid source should be nil")
	}
	// controlTTL wraps applyTTL; exercise it with a failing RawConn so no real
	// socket is needed.
	rc := &fakeRawConn{controlErr: errors.New("control failed")}
	if err := controlTTL(engine.FamilyV4, 1)("udp4", "", rc); err == nil {
		t.Fatal("expected control error")
	}
}

type fakeRawConn struct {
	controlErr error
	serr       error
}

func (c *fakeRawConn) Control(f func(fd uintptr)) error {
	if c.controlErr != nil {
		return c.controlErr
	}
	f(^uintptr(0))
	return c.serr
}
func (c *fakeRawConn) Read(func(uintptr) bool) error  { return errors.New("unused") }
func (c *fakeRawConn) Write(func(uintptr) bool) error { return errors.New("unused") }

var _ syscall.RawConn = (*fakeRawConn)(nil)

func TestNotificationToResultDirect(t *testing.T) {
	target := net.IPv4(1, 2, 3, 4).To4()
	for _, tc := range []struct {
		n    engine.Notification
		want Outcome
	}{
		{engine.Notification{Outcome: engine.OutcomeHop, Peer: target, RTT: time.Millisecond, TTL: 63}, OutcomeHop},
		{engine.Notification{Outcome: engine.OutcomeDestination, Peer: target, TTL: 64}, OutcomeDestination},
		{engine.Notification{Outcome: engine.OutcomeUnreachable, Peer: target, TTL: 55}, OutcomeUnreachable},
		{engine.Notification{Outcome: engine.OutcomeError, Err: context.Canceled}, OutcomeError},
	} {
		res := notificationToResult(tc.n, true)
		if res.Outcome != tc.want || !res.Sent || res.TTL != tc.n.TTL {
			t.Fatalf("notificationToResult(%+v) = %+v", tc.n, res)
		}
		if tc.want == OutcomeError && res.Err == nil {
			t.Fatal("error result missing Err")
		}
	}
}

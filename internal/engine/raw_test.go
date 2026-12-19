package engine

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/icmp"
)

type readEvent struct {
	data []byte
	peer net.Addr
	ttl  int
	err  error
}

type fakeRawConn struct {
	mu        sync.Mutex
	family    Family
	ttlCalls  []int
	writes    [][]byte
	writeDsts []net.Addr
	setErr    error
	writeErr  error
	onSet     func(int)
	onWrite   func([]byte, net.Addr)
	readCh    chan readEvent
	closed    chan struct{}
	closeOnce sync.Once
	active    int32
	maxActive int32
}

func newFakeRawConn(fam Family) *fakeRawConn {
	return &fakeRawConn{
		family: fam,
		readCh: make(chan readEvent, 16),
		closed: make(chan struct{}),
	}
}

func (c *fakeRawConn) read(b []byte) (int, net.Addr, int, error) {
	select {
	case ev := <-c.readCh:
		if ev.err != nil {
			return 0, nil, 0, ev.err
		}
		n := copy(b, ev.data)
		return n, ev.peer, ev.ttl, nil
	case <-c.closed:
		return 0, nil, 0, net.ErrClosed
	}
}

func (c *fakeRawConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, _, err := c.read(b)
	return n, addr, err
}

func (c *fakeRawConn) ReadFromWithTTL(b []byte) (int, net.Addr, int, error) {
	return c.read(b)
}

func (c *fakeRawConn) WriteTo(b []byte, dst net.Addr) (int, error) {
	cur := atomic.AddInt32(&c.active, 1)
	for {
		prev := atomic.LoadInt32(&c.maxActive)
		if cur <= prev || atomic.CompareAndSwapInt32(&c.maxActive, prev, cur) {
			break
		}
	}
	c.mu.Lock()
	onWrite := c.onWrite
	writeErr := c.writeErr
	c.mu.Unlock()
	if onWrite != nil {
		onWrite(b, dst)
	}
	time.Sleep(time.Millisecond)
	atomic.AddInt32(&c.active, -1)
	c.mu.Lock()
	cp := append([]byte(nil), b...)
	c.writes = append(c.writes, cp)
	c.writeDsts = append(c.writeDsts, dst)
	c.mu.Unlock()
	if writeErr != nil {
		return 0, writeErr
	}
	return len(b), nil
}

func (c *fakeRawConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *fakeRawConn) SetTTL(ttl int) error {
	c.mu.Lock()
	c.ttlCalls = append(c.ttlCalls, ttl)
	onSet := c.onSet
	setErr := c.setErr
	c.mu.Unlock()
	if onSet != nil {
		onSet(ttl)
	}
	time.Sleep(time.Millisecond)
	return setErr
}

func (c *fakeRawConn) setErrors(setErr, writeErr error) {
	c.mu.Lock()
	c.setErr = setErr
	c.writeErr = writeErr
	c.mu.Unlock()
}

func (c *fakeRawConn) snapshot() ([]int, [][]byte, []net.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ttls := append([]int(nil), c.ttlCalls...)
	writes := make([][]byte, len(c.writes))
	for i := range c.writes {
		writes[i] = append([]byte(nil), c.writes[i]...)
	}
	dsts := append([]net.Addr(nil), c.writeDsts...)
	return ttls, writes, dsts
}

func withFakeOpener(t *testing.T, fn func(fam Family, src net.IP) (packetConn, error)) {
	t.Helper()
	old := openRawSocketFunc
	openRawSocketFunc = fn
	t.Cleanup(func() { openRawSocketFunc = old })
}

func TestNewFamiliesErrorsAndSources(t *testing.T) {
	t.Run("all fail returns joined error", func(t *testing.T) {
		err4 := errors.New("v4 denied")
		err6 := errors.New("v6 denied")
		withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) {
			if fam == FamilyV4 {
				return nil, err4
			}
			return nil, err6
		})
		eng, err := New(Config{WantV4: true, WantV6: true})
		if err == nil || eng != nil {
			t.Fatalf("New = %v, %v", eng, err)
		}
		if !errors.Is(err, err4) || !errors.Is(err, err6) {
			t.Fatalf("joined error = %v", err)
		}
	})
	t.Run("one family fails but engine works", func(t *testing.T) {
		fake4 := newFakeRawConn(FamilyV4)
		var calls []net.IP
		err6 := errors.New("no ipv6")
		withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) {
			calls = append(calls, src)
			if fam == FamilyV4 {
				return fake4, nil
			}
			return nil, err6
		})
		eng, err := New(Config{WantV4: true, WantV6: true, Source: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		if len(calls) != 2 || calls[0] == nil || !calls[0].Equal(net.ParseIP("127.0.0.1")) || calls[1] != nil {
			t.Fatalf("opener source calls = %v", calls)
		}
		if eng.FamilyError(FamilyV4) != nil {
			t.Fatalf("v4 FamilyError = %v", eng.FamilyError(FamilyV4))
		}
		if !errors.Is(eng.FamilyError(FamilyV6), err6) {
			t.Fatalf("v6 FamilyError = %v", eng.FamilyError(FamilyV6))
		}
		if _, err := eng.RegisterICMP(net.ParseIP("2001:db8::1"), FamilyV6); !errors.Is(err, err6) {
			t.Fatalf("register v6 = %v", err)
		}
		eng.Close()
	})
	t.Run("v6 source only binds v6", func(t *testing.T) {
		fake6 := newFakeRawConn(FamilyV6)
		var src4, src6 net.IP
		withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) {
			if fam == FamilyV4 {
				src4 = src
				return newFakeRawConn(FamilyV4), nil
			}
			src6 = src
			return fake6, nil
		})
		eng, err := New(Config{Source: net.ParseIP("::1")}) // zero Want flags => both
		if err != nil {
			t.Fatal(err)
		}
		defer eng.Close()
		if src4 != nil || src6 == nil || !src6.Equal(net.ParseIP("::1")) {
			t.Fatalf("sources v4=%v v6=%v", src4, src6)
		}
	})
	if _, err := openRawSocket(Family(99), nil); err == nil {
		t.Fatal("unsupported family opener should error")
	}
}

func TestEngineSendICMPConcurrentAcrossFamilies(t *testing.T) {
	fake4 := newFakeRawConn(FamilyV4)
	fake6 := newFakeRawConn(FamilyV6)
	withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) {
		if fam == FamilyV4 {
			return fake4, nil
		}
		return fake6, nil
	})
	eng, err := New(Config{WantV4: true, WantV6: true})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	p4, err := eng.RegisterICMP(NormalizeIP(net.ParseIP("127.0.0.1")), FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p6, err := eng.RegisterICMP(NormalizeIP(net.ParseIP("2001:db8::1")), FamilyV6)
	if err != nil {
		t.Fatal(err)
	}
	entered4 := make(chan struct{}, 1)
	entered6 := make(chan struct{}, 1)
	release := make(chan struct{})
	fake4.onWrite = func([]byte, net.Addr) {
		entered4 <- struct{}{}
		<-release
	}
	fake6.onWrite = func([]byte, net.Addr) {
		entered6 <- struct{}{}
		<-release
	}
	errCh := make(chan error, 2)
	go func() { errCh <- eng.SendICMP(p4, 1, 24) }()
	select {
	case <-entered4:
	case <-time.After(time.Second):
		t.Fatal("IPv4 send did not start")
	}
	go func() { errCh <- eng.SendICMP(p6, 1, 24) }()
	serialized := false
	select {
	case <-entered6:
	case <-time.After(200 * time.Millisecond):
		serialized = true
	}
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("SendICMP error: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("SendICMP did not finish")
		}
	}
	if serialized {
		t.Fatal("IPv4 and IPv6 SendICMP were serialized by a shared send lock")
	}
}

func TestEngineSendICMPAndReadLoop(t *testing.T) {
	fake := newFakeRawConn(FamilyV4)
	withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) { return fake, nil })
	clk := &fakeClock{t: time.Unix(1200, 0)}
	eng, err := New(Config{WantV4: true, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	if eng.Now() != clk.t || eng.isClosed() {
		t.Fatalf("engine clock/closed mismatch")
	}
	if FamilyV4.String() != "ipv4" || FamilyV6.String() != "ipv6" || Family(9).String() != "unknown" {
		t.Fatal("Family.String mismatch")
	}
	target := NormalizeIP(net.ParseIP("127.0.0.1"))
	p, err := eng.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if p.Target().String() != "127.0.0.1" {
		t.Fatalf("Pending.Target = %v", p.Target())
	}
	// TTL clamping and serialization: run several sends concurrently.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q := p
			if i > 0 {
				var rerr error
				q, rerr = eng.RegisterICMP(target, FamilyV4)
				if rerr != nil {
					t.Errorf("register: %v", rerr)
					return
				}
				defer eng.Unregister(q)
			}
			if err := eng.SendICMP(q, []int{7, 0, 300, 64}[i], 24); err != nil {
				t.Errorf("SendICMP: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if fake.maxActive > 1 {
		t.Fatalf("SetTTL/WriteTo overlapped: max active = %d", fake.maxActive)
	}
	ttls, writes, dsts := fake.snapshot()
	if len(writes) != 4 || len(ttls) != 4 || len(dsts) != 4 {
		t.Fatalf("writes=%d ttls=%d dsts=%d", len(writes), len(ttls), len(dsts))
	}
	seenTTLs := map[int]bool{}
	for _, ttl := range ttls {
		seenTTLs[ttl] = true
	}
	for _, want := range []int{1, 7, 64, 255} {
		if !seenTTLs[want] {
			t.Fatalf("clamped TTL %d missing from %v", want, ttls)
		}
	}
	// Inspect the original probe write's ICMP Echo fields.
	var original []byte
	for i, w := range writes {
		msg, err := icmp.ParseMessage(1, w)
		if err != nil {
			t.Fatalf("parse written ICMP: %v", err)
		}
		echo, ok := msg.Body.(*icmp.Echo)
		if !ok {
			t.Fatalf("written body = %T", msg.Body)
		}
		if echo.ID != int(eng.id) || len(echo.Data) != 24 {
			t.Fatalf("echo header/data = id %d len %d", echo.ID, len(echo.Data))
		}
		if echo.Seq == int(p.seq) {
			original = w
		}
		if i < len(dsts) {
			ipa, ok := dsts[i].(*net.IPAddr)
			if !ok || !ipa.IP.Equal(target) {
				t.Fatalf("write dst = %#v", dsts[i])
			}
		}
	}
	if original == nil {
		t.Fatal("did not find original probe write")
	}
	// Feed a timeout error (read loop continues), then an echo reply matching
	// the original probe.
	fake.readCh <- readEvent{err: timeoutErr{}}
	// net.DNSError does not implement net.Error Timeout()? Use a custom one below.
	reply := echoReplyPacket(false, eng.id, p.seq, mustEchoData(t, original))
	fake.readCh <- readEvent{data: reply, peer: &net.IPAddr{IP: target}}
	select {
	case n := <-p.C:
		if n.Outcome != OutcomeDestination || !n.Peer.Equal(target) {
			t.Fatalf("notification = %+v", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read loop did not deliver echo reply")
	}
	// Empty/peerless packets are ignored without crashing the loop.
	fake.readCh <- readEvent{data: nil, peer: nil}
	fake.readCh <- readEvent{data: reply, peer: &net.IPAddr{IP: net.ParseIP("10.0.0.1")}}
	// Send errors propagate.
	ttlErr := errors.New("ttl err")
	fake.setErrors(ttlErr, nil)
	p2, _ := eng.RegisterICMP(target, FamilyV4)
	if err := eng.SendICMP(p2, 1, 24); !errors.Is(err, ttlErr) {
		t.Fatalf("expected SetTTL error, got %v", err)
	}
	fake.setErrors(nil, errors.New("write err"))
	if err := eng.SendICMP(p2, 1, 24); err == nil {
		t.Fatal("expected WriteTo error")
	}
	eng.Unregister(p2)
	// setRawTTL handles a rawSocket with no conn and unsupported family.
	if err := setRawTTL(&rawSocket{family: FamilyV4}, 1); !errors.Is(err, errNoSocket) {
		t.Fatalf("setRawTTL nil conn = %v", err)
	}
	if err := setRawTTL(&rawSocket{family: Family(9), conn: fake}, 1); err == nil {
		t.Fatal("setRawTTL unsupported family should error")
	}
	if err := (&icmpRawConn{family: FamilyV4}).SetTTL(1); !errors.Is(err, errNoSocket) {
		t.Fatalf("icmpRawConn nil SetTTL = %v", err)
	}
	if err := (&icmpRawConn{family: FamilyV6}).SetTTL(1); !errors.Is(err, errNoSocket) {
		t.Fatalf("icmpRawConn nil v6 SetTTL = %v", err)
	}
	if err := (&icmpRawConn{family: Family(9)}).SetTTL(1); err == nil {
		t.Fatal("icmpRawConn unsupported family should error")
	}
	// addrToIP covers all address types.
	for _, tc := range []struct {
		addr net.Addr
		want string
	}{
		{&net.IPAddr{IP: net.ParseIP("127.0.0.1")}, "127.0.0.1"},
		{&net.UDPAddr{IP: net.ParseIP("::1")}, "::1"},
		{&net.TCPAddr{IP: net.ParseIP("10.0.0.1")}, "10.0.0.1"},
		{nil, ""},
	} {
		got := addrToIP(tc.addr)
		if (got == nil && tc.want != "") || (got != nil && got.String() != tc.want) {
			t.Fatalf("addrToIP(%#v) = %v, want %q", tc.addr, got, tc.want)
		}
	}
}

func mustEchoData(t *testing.T, written []byte) []byte {
	t.Helper()
	msg, err := icmp.ParseMessage(1, written)
	if err != nil {
		t.Fatal(err)
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok {
		t.Fatalf("body = %T", msg.Body)
	}
	return append([]byte(nil), echo.Data...)
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type temporaryReadError struct{ cause error }

func (temporaryReadError) Error() string   { return "temporary read error" }
func (temporaryReadError) Timeout() bool   { return false }
func (temporaryReadError) Temporary() bool { return true }
func (e temporaryReadError) Unwrap() error { return e.cause }

func TestReadLoopTimeoutAndFatalError(t *testing.T) {
	fake := newFakeRawConn(FamilyV4)
	withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) { return fake, nil })
	eng, err := New(Config{WantV4: true})
	if err != nil {
		t.Fatal(err)
	}
	target := mustIP(t, "1.1.1.1")
	p, err := eng.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p.MarkSent(time.Now())
	fatalCause := errors.New("fatal read error")
	// Timeout errors are ignored, then a malformed packet is ignored, then a
	// fatal error ends the loop and fails active/future probes instead of
	// leaving them to time out silently.
	fake.readCh <- readEvent{err: timeoutErr{}}
	fake.readCh <- readEvent{data: []byte{1, 2, 3}, peer: &net.IPAddr{IP: net.IPv4(1, 1, 1, 1)}}
	fake.readCh <- readEvent{err: fatalCause}
	select {
	case n := <-p.C:
		if n.Outcome != OutcomeError || !errors.Is(n.Err, ErrReadFailed) || !errors.Is(n.Err, fatalCause) {
			t.Fatalf("fatal read notification = %+v", n)
		}
	case <-time.After(time.Second):
		t.Fatal("fatal read error did not wake pending probe")
	}
	waitDone := make(chan struct{})
	go func() {
		eng.wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(time.Second):
		t.Fatal("read loop did not exit on fatal error")
	}
	famErr := eng.FamilyError(FamilyV4)
	if !errors.Is(famErr, ErrReadFailed) || !errors.Is(famErr, fatalCause) {
		t.Fatalf("FamilyError after fatal read = %v", famErr)
	}
	if _, err := eng.RegisterICMP(target, FamilyV4); !errors.Is(err, ErrReadFailed) || !errors.Is(err, fatalCause) {
		t.Fatalf("RegisterICMP after fatal read = %v", err)
	}
	if err := eng.SendICMP(p, 1, 24); !errors.Is(err, ErrReadFailed) || !errors.Is(err, fatalCause) {
		t.Fatalf("SendICMP after fatal read = %v", err)
	}
	eng.Close()
}

func TestReadLoopRetriesTransientError(t *testing.T) {
	fake := newFakeRawConn(FamilyV4)
	withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) { return fake, nil })
	eng, err := New(Config{WantV4: true})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	target := mustIP(t, "1.1.1.1")
	p, err := eng.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p.MarkSent(time.Now())
	fake.readCh <- readEvent{err: temporaryReadError{cause: errors.New("transient")}}
	fake.readCh <- readEvent{
		data: echoReplyPacket(false, eng.id, p.seq, echoProbeData(eng, p)),
		peer: &net.IPAddr{IP: target},
		ttl:  55,
	}
	select {
	case n := <-p.C:
		if n.Outcome != OutcomeDestination || n.TTL != 55 {
			t.Fatalf("notification after transient read error = %+v", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read loop did not recover from transient error")
	}
	if err := eng.FamilyError(FamilyV4); err != nil {
		t.Fatalf("FamilyError after recovered transient error = %v", err)
	}
}

func TestReadLoopRetryExhaustionFailsFamily(t *testing.T) {
	fake := newFakeRawConn(FamilyV4)
	withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) { return fake, nil })
	eng, err := New(Config{WantV4: true})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	target := mustIP(t, "1.1.1.1")
	p, err := eng.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	p.MarkSent(time.Now())
	cause := errors.New("persistent transient failure")
	for i := 0; i <= maxReadRetries; i++ {
		fake.readCh <- readEvent{err: temporaryReadError{cause: cause}}
	}
	select {
	case n := <-p.C:
		if n.Outcome != OutcomeError || !errors.Is(n.Err, ErrReadFailed) || !errors.Is(n.Err, cause) {
			t.Fatalf("retry exhaustion notification = %+v", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("retry exhaustion did not fail pending probe")
	}
	if famErr := eng.FamilyError(FamilyV4); !errors.Is(famErr, ErrReadFailed) || !errors.Is(famErr, cause) {
		t.Fatalf("FamilyError after retry exhaustion = %v", famErr)
	}
	if _, err := eng.RegisterICMP(target, FamilyV4); !errors.Is(err, ErrReadFailed) {
		t.Fatalf("RegisterICMP after retry exhaustion = %v", err)
	}
}

func TestReadLoopPeerlessAndEmptyPackets(t *testing.T) {
	fake := newFakeRawConn(FamilyV6)
	withFakeOpener(t, func(fam Family, src net.IP) (packetConn, error) { return fake, nil })
	eng, err := New(Config{WantV6: true})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	fake.readCh <- readEvent{data: []byte{1}, peer: nil}
	fake.readCh <- readEvent{data: nil, peer: &net.IPAddr{IP: net.ParseIP("::1")}}
	time.Sleep(10 * time.Millisecond)
	// Close unblocks the read loop waiting on readCh.
	closed := make(chan struct{})
	go func() { eng.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close hung")
	}
}

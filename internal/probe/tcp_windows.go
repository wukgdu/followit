//go:build windows

package probe

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"
	"unsafe"

	"github.com/wukgdu/followit/internal/engine"
	"golang.org/x/sys/windows"
)

// windowsSocketRawConn adapts a winsock handle to syscall.RawConn so the
// shared applyTTL/bindEphemeral helpers can operate on a manually created
// socket.
type windowsSocketRawConn struct {
	handle windows.Handle
}

func (c *windowsSocketRawConn) Control(f func(fd uintptr)) error {
	f(uintptr(c.handle))
	return nil
}
func (c *windowsSocketRawConn) Read(func(uintptr) bool) error {
	return errors.New("followit: raw read unsupported")
}
func (c *windowsSocketRawConn) Write(func(uintptr) bool) error {
	return errors.New("followit: raw write unsupported")
}

func windowsSockaddr(fam engine.Family, ip net.IP, port int) (windows.Sockaddr, error) {
	switch fam {
	case engine.FamilyV4:
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, errors.New("followit: invalid IPv4 TCP target")
		}
		sa := &windows.SockaddrInet4{Port: port}
		copy(sa.Addr[:], ip4)
		return sa, nil
	case engine.FamilyV6:
		ip16 := ip.To16()
		if ip16 == nil {
			return nil, errors.New("followit: invalid IPv6 TCP target")
		}
		sa := &windows.SockaddrInet6{Port: port}
		copy(sa.Addr[:], ip16)
		return sa, nil
	default:
		return nil, errors.New("followit: unsupported address family")
	}
}

// tuneWindowsLoopbackConnect requests the Windows 10 1709+ TCP option that
// disables SYN retransmissions for an unreachable loopback port, so a closed
// 127.0.0.1/[::1] port fails with WSAECONNREFUSED promptly instead of waiting
// roughly two seconds (which would exceed a 1s MTR probe timeout).
func tuneWindowsLoopbackConnect(h windows.Handle) {
	major, _, build := windows.RtlGetNtVersionNumbers()
	if major < 10 || build < 16299 {
		return
	}
	const sioTCPInitialRTO = windows.IOC_IN | windows.IOC_VENDOR | 17
	// TCP_INITIAL_RTO_PARAMETERS: unspecified RTT, no SYN retransmissions.
	params := struct {
		rtt                   uint16
		maxSynRetransmissions uint8
		pad                   uint8
	}{rtt: 0xffff, maxSynRetransmissions: 0xfe}
	var out uint32
	_ = windows.WSAIoctl(
		h,
		sioTCPInitialRTO,
		(*byte)(unsafe.Pointer(&params)),
		uint32(unsafe.Sizeof(params)),
		nil,
		0,
		&out,
		nil,
		0,
	)
}

// startTCPAttempt implements the port-0 bind + getsockname + pre-connect
// pending registration on Windows with a manually created winsock socket.
// Go's Windows connect path rejects a socket already bound inside the dialer
// Control callback (ConnectEx/rebind), so this platform uses a blocking
// winsock connect per attempt; cancel closes the socket to abort it promptly.
func startTCPAttempt(
	ctx context.Context,
	fam engine.Family,
	source, target net.IP,
	dstPort, ttl int,
	timeout time.Duration,
	register func(localPort int) (*engine.Pending, error),
	onSent func(*engine.Pending),
) *tcpAttempt {
	probeCtx, cancelCtx := context.WithCancel(ctx)
	setupCh := make(chan *engine.Pending, 1)
	resultCh := make(chan error, 1)

	_ = timeout // the shared probe timer cancels this attempt via cancel
	var mu sync.Mutex
	var sock windows.Handle
	var closeOnce sync.Once
	closeSock := func() {
		closeOnce.Do(func() {
			mu.Lock()
			h := sock
			sock = 0
			mu.Unlock()
			if h != 0 && h != windows.InvalidHandle {
				_ = windows.Closesocket(h)
			}
		})
	}
	cancel := func() {
		cancelCtx()
		closeSock()
	}

	go func() {
		if err := probeCtx.Err(); err != nil {
			resultCh <- err
			return
		}
		domain := windows.AF_INET
		if fam == engine.FamilyV6 {
			domain = windows.AF_INET6
		}
		h, err := windows.Socket(domain, windows.SOCK_STREAM, windows.IPPROTO_TCP)
		if err != nil {
			resultCh <- os.NewSyscallError("socket", err)
			return
		}
		mu.Lock()
		if probeCtx.Err() != nil {
			mu.Unlock()
			_ = windows.Closesocket(h)
			resultCh <- probeCtx.Err()
			return
		}
		sock = h
		mu.Unlock()
		defer closeSock()

		raw := &windowsSocketRawConn{handle: h}
		if err := applyTTL(fam, ttl, raw); err != nil {
			resultCh <- os.NewSyscallError("setsockopt", err)
			return
		}
		localPort, err := bindEphemeralFunc(fam, source, raw)
		if err != nil {
			resultCh <- err
			return
		}
		pend, err := register(localPort)
		if err != nil {
			resultCh <- err
			return
		}
		setupCh <- pend
		onSent(pend)
		if err := probeCtx.Err(); err != nil {
			resultCh <- err
			return
		}
		sa, err := windowsSockaddr(fam, target, dstPort)
		if err != nil {
			resultCh <- err
			return
		}
		if target.IsLoopback() {
			tuneWindowsLoopbackConnect(h)
		}
		if err := windows.Connect(h, sa); err != nil {
			if ctxErr := probeCtx.Err(); ctxErr != nil {
				resultCh <- ctxErr
			} else {
				resultCh <- os.NewSyscallError("connect", err)
			}
			return
		}
		resultCh <- nil
	}()

	return &tcpAttempt{
		setupCh:  setupCh,
		resultCh: resultCh,
		cancel:   cancel,
	}
}

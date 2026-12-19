//go:build windows

package probe

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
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

const windowsConnectPollMillis = 20

// waitWindowsConnect waits for an overlapped ConnectEx operation to finish,
// cancelling it with CancelIoEx when ctx ends. It always waits for the
// canceled operation to complete and retrieves its final result before
// returning so the caller can safely close the socket and unpin overlapped.
func waitWindowsConnect(ctx context.Context, h, event windows.Handle, overlapped *windows.Overlapped) error {
	for {
		res, err := windows.WaitForSingleObject(event, windowsConnectPollMillis)
		if err != nil {
			_ = windows.CancelIoEx(h, overlapped)
			_, _ = windows.WaitForSingleObject(event, windows.INFINITE)
			return os.NewSyscallError("WaitForSingleObject", err)
		}
		if res == windows.WAIT_OBJECT_0 {
			break
		}
		if ctx.Err() == nil {
			continue
		}
		// CancelIoEx may report ERROR_NOT_FOUND if connect completed just
		// before cancellation; in both cases wait for the completion event
		// before reading the result or closing the socket.
		if err := windows.CancelIoEx(h, overlapped); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			// Keep waiting for the operation to finish before cleanup; the
			// operation may already have completed or will time out in Winsock.
		}
		if _, err := windows.WaitForSingleObject(event, windows.INFINITE); err != nil {
			return os.NewSyscallError("WaitForSingleObject", err)
		}
		break
	}
	var qty, flags uint32
	err := windows.WSAGetOverlappedResult(h, overlapped, &qty, false, &flags)
	if ctxErr := ctx.Err(); ctxErr != nil && err != nil {
		return ctxErr
	}
	if err != nil {
		return os.NewSyscallError("connectex", err)
	}
	return nil
}

// startTCPAttempt implements the port-0 bind + getsockname + pre-connect
// pending registration on Windows with a manually created winsock socket.
// Go's Windows connect path rejects a socket already bound inside the dialer
// Control callback (ConnectEx/rebind), so this platform binds and connects
// itself. ConnectEx runs as an overlapped operation; cancellation uses
// CancelIoEx and waits for completion before the owning goroutine closes the
// socket, avoiding Closesocket during a blocking connect from another thread.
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
	cancel := func() {
		cancelCtx()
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
		h, err := windows.WSASocket(
			int32(domain), int32(windows.SOCK_STREAM), int32(windows.IPPROTO_TCP),
			nil, 0, uint32(windows.WSA_FLAG_OVERLAPPED|windows.WSA_FLAG_NO_HANDLE_INHERIT),
		)
		if err != nil {
			resultCh <- os.NewSyscallError("socket", err)
			return
		}
		defer func() { _ = windows.Closesocket(h) }()
		if err := probeCtx.Err(); err != nil {
			resultCh <- err
			return
		}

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

		event, err := windows.CreateEvent(nil, 0, 0, nil)
		if err != nil {
			resultCh <- os.NewSyscallError("CreateEvent", err)
			return
		}
		defer windows.CloseHandle(event)
		overlapped := &windows.Overlapped{HEvent: event}
		var pinner runtime.Pinner
		pinner.Pin(overlapped)
		defer pinner.Unpin()

		if err := probeCtx.Err(); err != nil {
			resultCh <- err
			return
		}
		// Mark the send timestamp immediately before ConnectEx so RTT does not
		// include socket tuning, event creation or pinning setup.
		onSent(pend)
		if err := windows.ConnectEx(h, sa, nil, 0, nil, overlapped); err != nil {
			if !errors.Is(err, windows.ERROR_IO_PENDING) {
				if ctxErr := probeCtx.Err(); ctxErr != nil {
					resultCh <- ctxErr
				} else {
					resultCh <- os.NewSyscallError("connectex", err)
				}
				return
			}
			if err := waitWindowsConnect(probeCtx, h, event, overlapped); err != nil {
				resultCh <- err
				return
			}
		}
		resultCh <- nil
	}()

	return &tcpAttempt{
		setupCh:  setupCh,
		resultCh: resultCh,
		cancel:   cancel,
	}
}

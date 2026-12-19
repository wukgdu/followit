//go:build unix

package probe

import (
	"context"
	"net"
	"strconv"
	"syscall"
	"time"

	"github.com/wukgdu/followit/internal/engine"
)

// startTCPAttempt binds a new TCP socket to source with port 0 in the dialer
// Control callback (before Go's bind/connect), reads the kernel-assigned local
// port via getsockname, invokes register before connect starts, then lets Go's
// net.Dialer perform its non-blocking connect and context/poll handling.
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
	network := "tcp4"
	if fam == engine.FamilyV6 {
		network = "tcp6"
	}
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			if err := applyTTL(fam, ttl, c); err != nil {
				return err
			}
			localPort, err := bindEphemeralFunc(fam, source, c)
			if err != nil {
				return err
			}
			pend, err := register(localPort)
			if err != nil {
				return err
			}
			setupCh <- pend
			// Go's net.Dialer offers no hook between Control returning and the
			// connect syscall; marking here is the closest available point.
			onSent(pend)
			return nil
		},
	}
	dst := net.JoinHostPort(target.String(), strconv.Itoa(dstPort))
	go func() {
		conn, derr := dialer.DialContext(probeCtx, network, dst)
		if derr == nil && conn != nil {
			_ = conn.Close()
		}
		resultCh <- derr
	}()
	return &tcpAttempt{
		setupCh:  setupCh,
		resultCh: resultCh,
		cancel:   cancelCtx,
	}
}

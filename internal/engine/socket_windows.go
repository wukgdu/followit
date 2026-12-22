//go:build windows

package engine

import (
	"fmt"
	"net"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/windows"
)

type windowsRawConn struct {
	conn      *net.IPConn
	family    Family
	oob       [256]byte
	plainRead atomic.Bool
}

func openPlatformRawSocket(fam Family, network, address string) (packetConn, error) {
	pc, err := net.ListenPacket(network, address)
	if err != nil {
		return nil, fmt.Errorf("followit: open raw %s socket on %s: %w", fam, address, err)
	}
	ipc, ok := pc.(*net.IPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("followit: raw %s socket has unexpected type %T", fam, pc)
	}
	c := &windowsRawConn{conn: ipc, family: fam}
	if fam == FamilyV6 {
		// Hop Limit reception is best-effort metadata; if IPV6_HOPLIMIT cannot
		// be enabled, keep the raw socket usable with TTL 0.
		_ = setWindowsSockoptInt(ipc, windows.IPPROTO_IPV6, windowsIPv6HopLimitOpt, 1)
	}
	return c, nil
}

func setWindowsSockoptInt(conn syscall.Conn, level, opt, value int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), level, opt, value)
	}); err != nil {
		return err
	}
	return serr
}

func (c *windowsRawConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, _, err := c.ReadFromWithTTL(b)
	return n, addr, err
}

func (c *windowsRawConn) ReadFromWithTTL(b []byte) (int, net.Addr, int, error) {
	if c == nil || c.conn == nil {
		return 0, nil, 0, errNoSocket
	}
	if c.plainRead.Load() {
		n, addr, err := c.readPlain(b)
		return n, addr, 0, err
	}
	n, oobn, _, addr, err := c.conn.ReadMsgIP(b, c.oob[:])
	if err != nil {
		if !windowsReadFallbackAllowed(err) {
			return 0, nil, 0, err
		}
		n, addr, err := c.readPlain(b)
		if err != nil {
			return 0, addr, 0, err
		}
		// WSARecvMsg is unavailable or rejected the control buffer; avoid
		// retrying it on every packet and continue with TTL 0.
		c.plainRead.Store(true)
		return n, addr, 0, nil
	}
	ttl := 0
	if c.family == FamilyV4 {
		n, ttl, err = stripWindowsIPv4Header(b, n)
		if err != nil {
			// Ignore malformed/truncated datagrams instead of stopping the
			// shared read loop.
			return 0, addr, 0, nil
		}
	} else if c.family == FamilyV6 && oobn > 0 {
		if oobn > len(c.oob) {
			oobn = len(c.oob)
		}
		ttl = parseWindowsIPv6HopLimit(c.oob[:oobn])
	}
	return n, addr, ttl, nil
}

// readPlain uses net.IPConn.ReadFrom, which already trims any IPv4 header, and
// yields no TTL metadata. It is the degraded path when WSARecvMsg fails.
func (c *windowsRawConn) readPlain(b []byte) (int, net.Addr, error) {
	return c.conn.ReadFrom(b)
}

func (c *windowsRawConn) WriteTo(b []byte, dst net.Addr) (int, error) {
	if c == nil || c.conn == nil {
		return 0, errNoSocket
	}
	return c.conn.WriteTo(b, dst)
}

func (c *windowsRawConn) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *windowsRawConn) SetDF(enabled bool) error {
	return applyWindowsDF(c, enabled)
}

func (c *windowsRawConn) SetTTL(ttl int) error {
	if c == nil || c.conn == nil {
		return errNoSocket
	}
	level, opt := windows.IPPROTO_IP, windows.IP_TTL
	if c.family == FamilyV6 {
		level, opt = windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS
	}
	return setWindowsSockoptInt(c.conn, level, opt, ttl)
}

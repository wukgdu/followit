//go:build linux || darwin

package engine

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var listenRawPacket = net.ListenPacket

type syscallPacketConn interface {
	SyscallConn() (syscall.RawConn, error)
}

// posixRawConn adapts a raw net.IPConn to the engine packetConn contract and
// retains the underlying syscall.Conn so socket-level DF can be enabled.
type posixRawConn struct {
	conn   net.PacketConn
	family Family
	p4     *ipv4.PacketConn
	p6     *ipv6.PacketConn
	raw    syscallPacketConn
}

func openPlatformRawSocket(fam Family, network, address string) (packetConn, error) {
	pc, err := listenRawPacket(network, address)
	if err != nil {
		return nil, fmt.Errorf("followit: open raw %s socket on %s: %w", fam, address, err)
	}
	c := &posixRawConn{conn: pc, family: fam}
	if sc, ok := pc.(syscallPacketConn); ok {
		c.raw = sc
	}
	switch fam {
	case FamilyV4:
		c.p4 = ipv4.NewPacketConn(pc)
		_ = c.p4.SetControlMessage(ipv4.FlagTTL, true)
	case FamilyV6:
		c.p6 = ipv6.NewPacketConn(pc)
		_ = c.p6.SetControlMessage(ipv6.FlagHopLimit, true)
	default:
		_ = pc.Close()
		return nil, fmt.Errorf("followit: unsupported address family %d", fam)
	}
	return c, nil
}

func (c *posixRawConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, _, err := c.ReadFromWithTTL(b)
	return n, addr, err
}

func (c *posixRawConn) ReadFromWithTTL(b []byte) (int, net.Addr, int, error) {
	if c == nil || c.conn == nil {
		return 0, nil, 0, errNoSocket
	}
	switch c.family {
	case FamilyV4:
		if c.p4 == nil {
			return 0, nil, 0, errNoSocket
		}
		n, cm, addr, err := c.p4.ReadFrom(b)
		ttl := 0
		if cm != nil {
			ttl = cm.TTL
		}
		return n, addr, ttl, err
	case FamilyV6:
		if c.p6 == nil {
			return 0, nil, 0, errNoSocket
		}
		n, cm, addr, err := c.p6.ReadFrom(b)
		ttl := 0
		if cm != nil {
			ttl = cm.HopLimit
		}
		return n, addr, ttl, err
	default:
		return 0, nil, 0, fmt.Errorf("followit: unsupported address family %d", c.family)
	}
}

func (c *posixRawConn) WriteTo(b []byte, dst net.Addr) (int, error) {
	if c == nil || c.conn == nil {
		return 0, errNoSocket
	}
	return c.conn.WriteTo(b, dst)
}

func (c *posixRawConn) Close() error {
	if c == nil || c.conn == nil {
		return errNoSocket
	}
	return c.conn.Close()
}

func (c *posixRawConn) SetTTL(ttl int) error {
	if c == nil || c.conn == nil {
		return errNoSocket
	}
	if ttl < 1 {
		ttl = 1
	}
	if ttl > 255 {
		ttl = 255
	}
	switch c.family {
	case FamilyV4:
		if c.p4 == nil {
			return errNoSocket
		}
		return c.p4.SetTTL(ttl)
	case FamilyV6:
		if c.p6 == nil {
			return errNoSocket
		}
		return c.p6.SetHopLimit(ttl)
	default:
		return fmt.Errorf("followit: unsupported address family %d", c.family)
	}
}

func (c *posixRawConn) SetDF(enabled bool) error {
	if c == nil || c.conn == nil {
		return errNoSocket
	}
	if !enabled {
		return nil
	}
	if c.raw == nil {
		return errors.New("followit: raw socket does not expose SyscallConn")
	}
	raw, err := c.raw.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = applySocketDF(c.family, fd)
	}); err != nil {
		return err
	}
	return serr
}

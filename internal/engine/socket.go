package engine

import (
	"fmt"
	"net"

	"golang.org/x/net/icmp"
)

// packetConn is the raw ICMP packet connection contract used by the engine.
// It is satisfied by *icmpRawConn in production and can be faked in tests.
type packetConn interface {
	ReadFrom(b []byte) (int, net.Addr, error)
	WriteTo(b []byte, dst net.Addr) (int, error)
	Close() error
	SetTTL(ttl int) error
}

// ttlPacketConn is optionally implemented by platform raw sockets that can
// report the received IP TTL / IPv6 Hop Limit alongside each packet.
type ttlPacketConn interface {
	ReadFromWithTTL(b []byte) (int, net.Addr, int, error)
}

type icmpRawConn struct {
	pc     *icmp.PacketConn
	family Family
}

func (c *icmpRawConn) ReadFrom(b []byte) (int, net.Addr, error) { return c.pc.ReadFrom(b) }
func (c *icmpRawConn) WriteTo(b []byte, dst net.Addr) (int, error) {
	return c.pc.WriteTo(b, dst)
}
func (c *icmpRawConn) Close() error { return c.pc.Close() }
func (c *icmpRawConn) SetTTL(ttl int) error {
	switch c.family {
	case FamilyV4:
		pc := c.pc.IPv4PacketConn()
		if pc == nil {
			return errNoSocket
		}
		return pc.SetTTL(ttl)
	case FamilyV6:
		pc := c.pc.IPv6PacketConn()
		if pc == nil {
			return errNoSocket
		}
		return pc.SetHopLimit(ttl)
	default:
		return fmt.Errorf("followit: unsupported address family %d", c.family)
	}
}

var openRawSocketFunc = openRawSocket

func openRawSocket(fam Family, src net.IP) (packetConn, error) {
	var network, address string
	switch fam {
	case FamilyV4:
		network = "ip4:icmp"
		address = "0.0.0.0"
		if src != nil {
			address = NormalizeIP(src).String()
		}
	case FamilyV6:
		network = "ip6:ipv6-icmp"
		address = "::"
		if src != nil {
			address = NormalizeIP(src).String()
		}
	default:
		return nil, fmt.Errorf("followit: unsupported address family %d", fam)
	}
	pc, err := icmp.ListenPacket(network, address)
	if err != nil {
		return nil, fmt.Errorf("followit: open raw %s socket on %s: %w", fam, address, err)
	}
	if err := enableRawSocketTTL(pc, fam); err != nil {
		_ = pc.Close()
		return nil, fmt.Errorf("followit: enable %s TTL reception on %s: %w", fam, address, err)
	}
	return &icmpRawConn{pc: pc, family: fam}, nil
}

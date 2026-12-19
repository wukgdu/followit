//go:build linux || darwin

package engine

import (
	"fmt"
	"net"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func openPlatformRawSocket(fam Family, network, address string) (packetConn, error) {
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

func enableRawSocketTTL(pc *icmp.PacketConn, fam Family) error {
	if pc == nil {
		return errNoSocket
	}
	switch fam {
	case FamilyV4:
		p4 := pc.IPv4PacketConn()
		if p4 == nil {
			return errNoSocket
		}
		return p4.SetControlMessage(ipv4.FlagTTL, true)
	case FamilyV6:
		p6 := pc.IPv6PacketConn()
		if p6 == nil {
			return errNoSocket
		}
		return p6.SetControlMessage(ipv6.FlagHopLimit, true)
	default:
		return fmt.Errorf("followit: unsupported address family %d", fam)
	}
}

// ReadFromWithTTL reads one ICMP message and returns the received IP TTL or
// IPv6 Hop Limit via ancillary control data (IP_RECVTTL /
// IPV6_RECVHOPLIMIT).
func (c *icmpRawConn) ReadFromWithTTL(b []byte) (int, net.Addr, int, error) {
	if c == nil || c.pc == nil {
		return 0, nil, 0, errNoSocket
	}
	switch c.family {
	case FamilyV4:
		p4 := c.pc.IPv4PacketConn()
		if p4 == nil {
			return 0, nil, 0, errNoSocket
		}
		n, cm, addr, err := p4.ReadFrom(b)
		ttl := 0
		if cm != nil {
			ttl = cm.TTL
		}
		return n, addr, ttl, err
	case FamilyV6:
		p6 := c.pc.IPv6PacketConn()
		if p6 == nil {
			return 0, nil, 0, errNoSocket
		}
		n, cm, addr, err := p6.ReadFrom(b)
		ttl := 0
		if cm != nil {
			ttl = cm.HopLimit
		}
		return n, addr, ttl, err
	default:
		return 0, nil, 0, fmt.Errorf("followit: unsupported address family %d", c.family)
	}
}

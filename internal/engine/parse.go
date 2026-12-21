package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

var (
	errQuotedShort      = errors.New("quoted packet too short")
	errQuotedVersion    = errors.New("unsupported quoted IP version")
	errQuotedHeader     = errors.New("malformed quoted IP header")
	errQuotedFragment   = errors.New("quoted packet is a non-first fragment")
	errQuotedTransport  = errors.New("quoted transport header too short")
	errQuotedExtensions = errors.New("too many quoted IPv6 extension headers")
)

// Quoted describes the transport header and destination address found in the
// original-datagram portion of an ICMP error message.
type Quoted struct {
	Family   int // 4 or 6
	SrcIP    net.IP
	DstIP    net.IP
	Protocol uint8
	SrcPort  uint16
	DstPort  uint16

	ICMPType uint8
	ICMPCode uint8
	ICMPID   uint16
	ICMPSeq  uint16
}

// ExtractQuoted parses the quoted IP header and the first eight bytes of the
// quoted transport header from an ICMP error payload. It never panics on
// malformed or truncated input.
func ExtractQuoted(b []byte) (*Quoted, error) {
	if len(b) < 1 {
		return nil, errQuotedShort
	}
	switch b[0] >> 4 {
	case 4:
		return extractQuotedIPv4(b)
	case 6:
		return extractQuotedIPv6(b)
	default:
		return nil, errQuotedVersion
	}
}

func extractQuotedIPv4(b []byte) (*Quoted, error) {
	if len(b) < 20 {
		return nil, errQuotedShort
	}
	ihl := int(b[0]&0x0f) << 2
	if ihl < 20 || len(b) < ihl+8 {
		return nil, errQuotedShort
	}
	if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		return nil, errQuotedFragment
	}
	q := &Quoted{
		Family:   4,
		Protocol: b[9],
		SrcIP:    cloneIPBytes(b[12:16]),
		DstIP:    cloneIPBytes(b[16:20]),
	}
	parseQuotedTransport(q, b[ihl:])
	return q, nil
}

func extractQuotedIPv6(b []byte) (*Quoted, error) {
	if len(b) < 40 {
		return nil, errQuotedShort
	}
	if b[0]>>4 != 6 {
		return nil, errQuotedVersion
	}
	next := b[6]
	off := 40
	for i := 0; i < 16; i++ {
		switch next {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			hdr, err := ipv6ExtLen(b, off, false)
			if err != nil {
				return nil, err
			}
			next = b[off]
			off += hdr
			continue
		case 44: // Fragment
			if off+8 > len(b) {
				return nil, errQuotedShort
			}
			fragField := binary.BigEndian.Uint16(b[off+2 : off+4])
			if fragField&0xfff8 != 0 {
				return nil, errQuotedFragment
			}
			next = b[off]
			off += 8
			continue
		case 51: // Authentication Header
			hdr, err := ipv6ExtLen(b, off, true)
			if err != nil {
				return nil, err
			}
			next = b[off]
			off += hdr
			continue
		default:
			if off+8 > len(b) {
				return nil, errQuotedTransport
			}
			q := &Quoted{
				Family:   6,
				Protocol: next,
				SrcIP:    cloneIPBytes(b[8:24]),
				DstIP:    cloneIPBytes(b[24:40]),
			}
			parseQuotedTransport(q, b[off:])
			return q, nil
		}
	}
	return nil, errQuotedExtensions
}

func ipv6ExtLen(b []byte, off int, auth bool) (int, error) {
	if off+2 > len(b) {
		return 0, errQuotedShort
	}
	if auth {
		l := (int(b[off+1]) + 2) * 4
		if l < 8 || off+l > len(b) {
			return 0, errQuotedHeader
		}
		return l, nil
	}
	l := (int(b[off+1]) + 1) * 8
	if l < 8 || off+l > len(b) {
		return 0, errQuotedHeader
	}
	return l, nil
}

func parseQuotedTransport(q *Quoted, p []byte) {
	if len(p) < 8 {
		return
	}
	switch q.Protocol {
	case 6, 17: // TCP, UDP
		q.SrcPort = binary.BigEndian.Uint16(p[0:2])
		q.DstPort = binary.BigEndian.Uint16(p[2:4])
	case 1, 58: // ICMP, ICMPv6
		q.ICMPType = p[0]
		q.ICMPCode = p[1]
		q.ICMPID = binary.BigEndian.Uint16(p[4:6])
		q.ICMPSeq = binary.BigEndian.Uint16(p[6:8])
	}
}

func cloneIPBytes(b []byte) net.IP {
	ip := make(net.IP, len(b))
	copy(ip, b)
	return ip
}

// addrKey produces a canonical map key for an IPv4 or IPv6 address.
func addrKey(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return "4:" + string(v4)
	}
	if v6 := ip.To16(); v6 != nil {
		return "6:" + string(v6)
	}
	return ""
}

// NormalizeIP returns a 4-byte slice for IPv4 addresses and a 16-byte slice
// for IPv6 addresses. IPv4-mapped IPv6 addresses are unmapped.
func NormalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		out := make(net.IP, 4)
		copy(out, v4)
		return out
	}
	if v6 := ip.To16(); v6 != nil {
		out := make(net.IP, 16)
		copy(out, v6)
		return out
	}
	return nil
}

func familyOf(ip net.IP) Family {
	if ip == nil {
		return 0
	}
	if ip.To4() != nil {
		return FamilyV4
	}
	if ip.To16() != nil {
		return FamilyV6
	}
	return 0
}

func (q *Quoted) String() string {
	return fmt.Sprintf("v%d %s proto=%d %s:%d -> %s:%d", q.Family, q.SrcIP, q.Protocol, q.SrcIP, q.SrcPort, q.DstIP, q.DstPort)
}

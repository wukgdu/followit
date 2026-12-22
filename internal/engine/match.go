package engine

import (
	"encoding/binary"
	"net"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// HandleICMP parses a raw ICMP/ICMPv6 message received on fam's shared
// socket and delivers it to the matching pending probe, if any. It is safe for
// concurrent use and ignores unrelated or malformed traffic.
func (e *Engine) HandleICMP(fam Family, data []byte, peer net.IP) {
	e.HandleICMPWithTTL(fam, data, peer, 0)
}

// HandleICMPWithTTL is HandleICMP with the received IP TTL / IPv6 Hop Limit
// that the platform read path extracted from the packet; 0 means unavailable.
func (e *Engine) HandleICMPWithTTL(fam Family, data []byte, peer net.IP, ttl int) {
	if len(data) < 8 {
		return
	}
	proto := 1
	if fam == FamilyV6 {
		proto = 58
	}
	msg, err := icmp.ParseMessage(proto, data)
	if err != nil {
		return
	}
	peer = NormalizeIP(peer)
	if peer == nil {
		return
	}
	switch fam {
	case FamilyV4:
		switch t := msg.Type.(type) {
		case ipv4.ICMPType:
			switch t {
			case ipv4.ICMPTypeEchoReply:
				e.handleEchoReply(fam, msg, peer, ttl)
			case ipv4.ICMPTypeTimeExceeded:
				if msg.Code == 0 || msg.Code == 1 {
					e.handleError(fam, msg, peer, ttl, true, false, msg.Code, data)
				}
			case ipv4.ICMPTypeDestinationUnreachable:
				e.handleError(fam, msg, peer, ttl, false, false, msg.Code, data)
			}
		}
	case FamilyV6:
		switch t := msg.Type.(type) {
		case ipv6.ICMPType:
			switch t {
			case ipv6.ICMPTypeEchoReply:
				e.handleEchoReply(fam, msg, peer, ttl)
			case ipv6.ICMPTypeTimeExceeded:
				if msg.Code == 0 || msg.Code == 1 {
					e.handleError(fam, msg, peer, ttl, true, false, msg.Code, data)
				}
			case ipv6.ICMPTypeDestinationUnreachable:
				e.handleError(fam, msg, peer, ttl, false, false, msg.Code, data)
			case ipv6.ICMPTypePacketTooBig:
				if msg.Code == 0 {
					e.handleError(fam, msg, peer, ttl, false, true, 0, data)
				}
			}
		}
	}
}

func (e *Engine) handleEchoReply(fam Family, msg *icmp.Message, peer net.IP, ttl int) {
	if msg.Code != 0 {
		return
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok || echo.ID != int(e.id) {
		return
	}
	if len(echo.Data) < echoHeaderSize {
		return
	}
	var token [4]byte
	copy(token[:], echo.Data[4:8])
	if token != e.echoToken {
		return
	}
	key := binary.BigEndian.Uint32(echo.Data[:4])
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	p := e.icmpByKey[key]
	if p == nil || !p.active || p.kind != kindICMP || p.family != fam {
		return
	}
	if int(p.seq) != echo.Seq || !peer.Equal(p.target) {
		return
	}
	_, _ = e.completeLocked(p, OutcomeDestination, peer, ttl, nil, 0, nil)
}

func (e *Engine) handleError(fam Family, msg *icmp.Message, peer net.IP, ttl int, timeExceeded, packetTooBig bool, code int, rawICMP []byte) {
	var raw []byte
	switch body := msg.Body.(type) {
	case *icmp.TimeExceeded:
		raw = body.Data
	case *icmp.DstUnreach:
		raw = body.Data
	case *icmp.PacketTooBig:
		raw = body.Data
	default:
		return
	}
	quoted, err := ExtractQuoted(raw)
	if err != nil {
		return
	}
	if quoted.Family != int(fam) {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	p := e.matchErrorPendingLocked(fam, quoted)
	if p == nil {
		return
	}
	var outcome Outcome
	if timeExceeded {
		outcome = OutcomeHop
	} else {
		portUnreach := isPortUnreachableCode(fam, code)
		if p.kind != kindTCP && portUnreach && peer.Equal(p.target) {
			outcome = OutcomeDestination
		} else {
			outcome = OutcomeUnreachable
		}
	}

	// Parse extensions only after a real pending probe matched this error, so
	// unrelated ICMP traffic on the raw socket cannot trigger MPLS allocations,
	// and keep matching/completion atomic with probe timeout unregistration.
	mpls := ExtractMPLS(rawICMP, fam)
	nextHopMTU := 0
	if packetTooBig {
		if len(rawICMP) >= 8 {
			mtu := binary.BigEndian.Uint32(rawICMP[4:8])
			if uint64(mtu) <= uint64(int(^uint(0)>>1)) {
				nextHopMTU = int(mtu)
			}
		}
	} else if !timeExceeded && fam == FamilyV4 && code == 4 {
		if len(rawICMP) >= 8 {
			nextHopMTU = int(binary.BigEndian.Uint16(rawICMP[6:8]))
		}
	}
	_, _ = e.completeLocked(p, outcome, peer, ttl, mpls, nextHopMTU, nil)
}

func (e *Engine) matchErrorPendingLocked(fam Family, quoted *Quoted) *Pending {
	switch quoted.Protocol {
	case 1, 58:
		if (fam == FamilyV4 && quoted.Protocol != 1) || (fam == FamilyV6 && quoted.Protocol != 58) {
			return nil
		}
		if quoted.ICMPID != e.id {
			return nil
		}
		p := e.icmpBySeq[icmpSeqKey{seq: quoted.ICMPSeq, target: addrKey(quoted.DstIP)}]
		if p == nil || !p.active || p.kind != kindICMP || p.family != fam {
			return nil
		}
		return p
	case 17:
		key := udpTupleKey{
			srcPort: quoted.SrcPort,
			dstPort: quoted.DstPort,
			target:  addrKey(quoted.DstIP),
		}
		p := e.udpByTuple[key]
		if p == nil || !p.active || p.kind != kindUDP || p.family != fam {
			return nil
		}
		return p
	case 6:
		key := tcpTupleKey{
			srcPort: quoted.SrcPort,
			dstPort: quoted.DstPort,
			target:  addrKey(quoted.DstIP),
		}
		p := e.tcpByTuple[key]
		if p == nil || !p.active || p.kind != kindTCP || p.family != fam {
			return nil
		}
		return p
	default:
		return nil
	}
}

func isPortUnreachableCode(fam Family, code int) bool {
	if fam == FamilyV4 {
		return code == 3
	}
	return code == 4
}

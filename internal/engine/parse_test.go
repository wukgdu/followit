package engine

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildIPv4Quoted(proto byte, dst [4]byte, transport []byte, options int) []byte {
	ihl := 5 + options
	b := make([]byte, ihl*4+len(transport))
	b[0] = byte(0x40 | ihl)
	b[8] = 64
	b[9] = proto
	copy(b[12:16], []byte{10, 0, 0, 1})
	copy(b[16:20], dst[:])
	for i := 0; i < options; i++ {
		b[20+i*4] = 1 // NOP
	}
	copy(b[ihl*4:], transport)
	return b
}

func buildIPv6Quoted(next byte, src, dst [16]byte, extensions []byte, transport []byte) []byte {
	b := make([]byte, 40+len(extensions)+len(transport))
	b[0] = 0x60
	b[6] = next
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	copy(b[40:], extensions)
	copy(b[40+len(extensions):], transport)
	return b
}

func icmpTransport(id, seq uint16) []byte {
	b := make([]byte, 8)
	b[0] = 8
	binary.BigEndian.PutUint16(b[4:6], id)
	binary.BigEndian.PutUint16(b[6:8], seq)
	return b
}

func udpTransport(src, dst uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:2], src)
	binary.BigEndian.PutUint16(b[2:4], dst)
	return b
}

func tcpTransport(src, dst uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:2], src)
	binary.BigEndian.PutUint16(b[2:4], dst)
	return b
}

func TestExtractQuotedIPv4(t *testing.T) {
	tests := []struct {
		name      string
		pkt       []byte
		wantProto byte
		wantDst   string
		wantSrc   uint16
		wantDstP  uint16
		wantID    uint16
		wantSeq   uint16
	}{
		{
			name:      "udp basic",
			pkt:       buildIPv4Quoted(17, [4]byte{1, 2, 3, 4}, udpTransport(1234, 33434), 0),
			wantProto: 17, wantDst: "1.2.3.4", wantSrc: 1234, wantDstP: 33434,
		},
		{
			name:      "tcp with options",
			pkt:       buildIPv4Quoted(6, [4]byte{8, 8, 8, 8}, tcpTransport(40001, 443), 3),
			wantProto: 6, wantDst: "8.8.8.8", wantSrc: 40001, wantDstP: 443,
		},
		{
			name:      "icmp",
			pkt:       buildIPv4Quoted(1, [4]byte{127, 0, 0, 1}, icmpTransport(0x1234, 0x5678), 0),
			wantProto: 1, wantDst: "127.0.0.1", wantID: 0x1234, wantSeq: 0x5678,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			q, err := ExtractQuoted(tc.pkt)
			if err != nil {
				t.Fatalf("ExtractQuoted error: %v", err)
			}
			if q.Family != 4 || q.Protocol != tc.wantProto || q.DstIP.String() != tc.wantDst {
				t.Fatalf("unexpected quoted=%+v", q)
			}
			if q.SrcPort != tc.wantSrc || q.DstPort != tc.wantDstP || q.ICMPID != tc.wantID || q.ICMPSeq != tc.wantSeq {
				t.Fatalf("unexpected ports/icmp fields: %+v", q)
			}
		})
	}
}

func TestExtractQuotedIPv4Fragment(t *testing.T) {
	// A first fragment (MF set, offset 0) still has the transport header and
	// must be accepted.
	first := buildIPv4Quoted(17, [4]byte{1, 2, 3, 4}, udpTransport(1234, 33434), 0)
	first[6] = 0x20 // MF
	q, err := ExtractQuoted(first)
	if err != nil || q.Protocol != 17 || q.SrcPort != 1234 || q.DstPort != 33434 {
		t.Fatalf("first IPv4 fragment rejected or misparsed: q=%+v err=%v", q, err)
	}

	// Non-first fragments do not contain a valid transport header and must be
	// rejected instead of being matched as a probe.
	nonFirst := buildIPv4Quoted(17, [4]byte{1, 2, 3, 4}, udpTransport(1234, 33434), 0)
	binary.BigEndian.PutUint16(nonFirst[6:8], 1) // fragment offset 1 (8 bytes)
	if q, err := ExtractQuoted(nonFirst); err == nil {
		t.Fatalf("non-first IPv4 fragment accepted: %+v", q)
	}
	binary.BigEndian.PutUint16(nonFirst[6:8], 0x2001) // MF + offset 1
	if q, err := ExtractQuoted(nonFirst); err == nil {
		t.Fatalf("non-first MF IPv4 fragment accepted: %+v", q)
	}
}

func TestExtractQuotedIPv6(t *testing.T) {
	var src, dst [16]byte
	src[15] = 1
	dst[0] = 0x20
	dst[15] = 9

	hopByHop := []byte{43, 0, 0, 0, 0, 0, 0, 0}      // len (0+1)*8, next=routing(43)
	routing := []byte{60, 0, 0, 0, 0, 0, 0, 0}       // next=dest options(60)
	destOpts := []byte{44, 0, 0, 0, 0, 0, 0, 0}      // next=fragment(44)
	fragmentFirst := []byte{17, 0, 0, 0, 0, 0, 0, 1} // next=udp, offset 0, M=1
	chain := append(append(append(append([]byte{}, hopByHop...), routing...), destOpts...), fragmentFirst...)

	q, err := ExtractQuoted(buildIPv6Quoted(0, src, dst, chain, udpTransport(40000, 33434)))
	if err != nil {
		t.Fatalf("ExtractQuoted error: %v", err)
	}
	if q.Family != 6 || q.Protocol != 17 || q.DstIP.String() != dstString(dst) || q.SrcPort != 40000 || q.DstPort != 33434 {
		t.Fatalf("unexpected quoted: %+v", q)
	}

	// Authentication header followed by TCP.
	ah := []byte{6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0} // len (1+2)*4 = 12, next=TCP(6)
	q, err = ExtractQuoted(buildIPv6Quoted(51, src, dst, ah, tcpTransport(40001, 80)))
	if err != nil {
		t.Fatalf("ExtractQuoted AH error: %v", err)
	}
	if q.Protocol != 6 || q.SrcPort != 40001 || q.DstPort != 80 {
		t.Fatalf("unexpected AH quoted: %+v", q)
	}

	// ICMPv6 quoted.
	q, err = ExtractQuoted(buildIPv6Quoted(58, src, dst, nil, icmpTransport(7, 8)))
	if err != nil {
		t.Fatalf("ExtractQuoted ICMPv6 error: %v", err)
	}
	if q.Protocol != 58 || q.ICMPID != 7 || q.ICMPSeq != 8 {
		t.Fatalf("unexpected ICMPv6 quoted: %+v", q)
	}
}

func dstString(dst [16]byte) string {
	q, err := ExtractQuoted(buildIPv6Quoted(58, [16]byte{}, dst, nil, icmpTransport(1, 1)))
	if err != nil {
		return ""
	}
	return q.DstIP.String()
}

func TestExtractQuotedMalformed(t *testing.T) {
	var src, dst [16]byte
	cases := [][]byte{
		nil,
		{},
		{0x00},
		{0x45},
		{0x60},
		{0x95, 0, 0, 0}, // unknown version
		make([]byte, 19),
		func() []byte {
			b := make([]byte, 20)
			b[0] = 0x44 // ihl too small
			return b
		}(),
		func() []byte {
			b := buildIPv4Quoted(17, [4]byte{1, 1, 1, 1}, udpTransport(1, 2), 0)
			return b[:len(b)-1]
		}(),
		make([]byte, 39),
		func() []byte {
			b := make([]byte, 40)
			b[0] = 0x60
			return b // no transport 8 bytes
		}(),
		buildIPv6Quoted(0, src, dst, []byte{0, 255}, udpTransport(1, 2)),                      // bad ext length
		buildIPv6Quoted(44, src, dst, []byte{17, 0, 0x10, 0, 0, 0, 0, 0}, udpTransport(1, 2)), // non-first fragment
		buildIPv6Quoted(51, src, dst, []byte{6, 255}, tcpTransport(1, 2)),
	}
	for i, b := range cases {
		q, err := ExtractQuoted(b)
		if err == nil {
			t.Fatalf("case %d: expected error, got %+v", i, q)
		}
	}
}

func TestNormalizeIPAndAddrKey(t *testing.T) {
	v4mapped := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4}
	norm := NormalizeIP(v4mapped)
	if len(norm) != 4 || norm.String() != "1.2.3.4" {
		t.Fatalf("NormalizeIP mapped = %v", norm)
	}
	if addrKey(norm) != addrKey([]byte{1, 2, 3, 4}) {
		t.Fatal("IPv4 keys differ")
	}
	if familyOf(norm) != FamilyV4 {
		t.Fatal("expected v4 family")
	}
	if NormalizeIP(nil) != nil || NormalizeIP([]byte{1, 2, 3}) != nil {
		t.Fatal("invalid IP should normalize to nil")
	}
	if addrKey(nil) != "" {
		t.Fatal("nil addr should have empty key")
	}
}

func FuzzExtractQuoted(f *testing.F) {
	f.Add(buildIPv4Quoted(17, [4]byte{1, 2, 3, 4}, udpTransport(1234, 33434), 0))
	f.Add(buildIPv4Quoted(6, [4]byte{8, 8, 8, 8}, tcpTransport(40001, 443), 2))
	valid := buildIPv4Quoted(1, [4]byte{127, 0, 0, 1}, icmpTransport(1, 2), 0)
	if q, err := ExtractQuoted(valid); err != nil || q == nil {
		f.Fatalf("seed extraction failed: %v", err)
	}
	var src, dst [16]byte
	f.Add(buildIPv6Quoted(17, src, dst, nil, udpTransport(1, 2)))
	f.Add(buildIPv6Quoted(58, src, dst, []byte{0, 0, 0, 0, 0, 0, 0, 0}, icmpTransport(3, 4)))
	f.Fuzz(func(t *testing.T, data []byte) {
		q, err := ExtractQuoted(data)
		if err == nil {
			if q == nil || q.Family != 4 && q.Family != 6 {
				t.Fatalf("invalid result: %+v", q)
			}
			_ = q.String()
		}
		// Mutating input after parse must not corrupt parsed addresses.
		if q != nil && len(data) > 0 {
			copy(data, bytes.Repeat([]byte{0xff}, len(data)))
			_ = q.DstIP.String()
		}
	})
}

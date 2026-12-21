package engine

import (
	"encoding/binary"
	"net"
	"testing"
)

func testMPLSLSE(label uint32, tc uint8, s bool, ttl uint8) []byte {
	v := (label&0xfffff)<<12 | uint32(tc&7)<<9 | uint32(ttl)
	if s {
		v |= 1 << 8
	}
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func testExtensionObject(classNum, cType byte, payload []byte) []byte {
	b := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint16(b[:2], uint16(len(b)))
	b[2] = classNum
	b[3] = cType
	copy(b[4:], payload)
	return b
}

func testExtensionChecksum(ext []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(ext); i += 2 {
		if i == 2 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(ext[i : i+2]))
		if sum > 0xffff {
			sum = (sum & 0xffff) + (sum >> 16)
		}
	}
	if len(ext)%2 != 0 {
		sum += uint32(ext[len(ext)-1]) << 8
		if sum > 0xffff {
			sum = (sum & 0xffff) + (sum >> 16)
		}
	}
	return ^uint16(sum)
}

func testExtension(checksum bool, objects ...[]byte) []byte {
	ext := []byte{0x20, 0x00, 0x00, 0x00}
	for _, obj := range objects {
		ext = append(ext, obj...)
	}
	if checksum {
		binary.BigEndian.PutUint16(ext[2:4], testExtensionChecksum(ext))
	}
	return ext
}

func testMPLSExtension(checksum bool, labels ...[]byte) []byte {
	var payload []byte
	for _, l := range labels {
		payload = append(payload, l...)
	}
	return testExtension(checksum, testExtensionObject(1, 1, payload))
}

func testRawICMPWithExtension(fam Family, typ, code byte, lengthAttr byte, originalLen int, ext []byte) []byte {
	raw := make([]byte, 8)
	raw[0] = typ
	raw[1] = code
	if fam == FamilyV4 {
		raw[5] = lengthAttr
	} else {
		raw[4] = lengthAttr
	}
	orig := make([]byte, originalLen)
	// Put a recognizable IPv4/IPv6 header start in the original datagram.
	if fam == FamilyV4 {
		orig[0] = 0x45
	} else {
		orig[0] = 0x60
	}
	raw = append(raw, orig...)
	raw = append(raw, ext...)
	return raw
}

func TestExtractMPLSIPv4AndIPv6(t *testing.T) {
	stack := append(testMPLSLSE(100048, 0, false, 1), testMPLSLSE(100016, 0, true, 3)...)
	ext := testMPLSExtension(true, stack[:4], stack[4:])
	want := []MPLSStackEntry{
		{Label: 100048, TC: 0, S: false, TTL: 1},
		{Label: 100016, TC: 0, S: true, TTL: 3},
	}

	// IPv4 RFC 4884 Length attribute in 32-bit words: 128 bytes = 32.
	raw4 := testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, ext)
	got := ExtractMPLS(raw4, FamilyV4)
	if len(got) != len(want) {
		t.Fatalf("IPv4 labels = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("IPv4 label %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	// IPv4 with a longer compliant original datagram: 160 bytes = 40 words.
	rawLong := testRawICMPWithExtension(FamilyV4, 11, 0, 40, 160, ext)
	if got := ExtractMPLS(rawLong, FamilyV4); len(got) != 2 {
		t.Fatalf("IPv4 long labels = %+v", got)
	}

	// IPv4 legacy/non-compliant sender: no length attribute, fixed 128 bytes.
	rawLegacy := testRawICMPWithExtension(FamilyV4, 3, 3, 0, 128, ext)
	if got := ExtractMPLS(rawLegacy, FamilyV4); len(got) != 2 {
		t.Fatalf("IPv4 legacy labels = %+v", got)
	}

	// IPv6 RFC 4884 Length attribute in 64-bit words: 128 bytes = 16.
	raw6 := testRawICMPWithExtension(FamilyV6, 3, 0, 16, 128, ext)
	got6 := ExtractMPLS(raw6, FamilyV6)
	if len(got6) != len(want) {
		t.Fatalf("IPv6 labels = %+v, want %+v", got6, want)
	}
	for i := range want {
		if got6[i] != want[i] {
			t.Fatalf("IPv6 label %d = %+v, want %+v", i, got6[i], want[i])
		}
	}

	// IPv6 legacy layout.
	raw6Legacy := testRawICMPWithExtension(FamilyV6, 3, 0, 0, 128, ext)
	if got := ExtractMPLS(raw6Legacy, FamilyV6); len(got) != 2 {
		t.Fatalf("IPv6 legacy labels = %+v", got)
	}
}

func TestExtensionChecksumFixedVectors(t *testing.T) {
	// Independent fixed vector: extension header version 2 + one MPLS object
	// (Length=8, Class=1, C-Type=1) with LSE Label=100048, TC=0, S=1, TTL=1.
	// Word sum with checksum zeroed: 0x2000 + 0x0008 + 0x0101 + 0x186d + 0x0101
	// = 0x3a77; one's complement checksum = 0xc588.
	valid := []byte{
		0x20, 0x00, 0xc5, 0x88,
		0x00, 0x08, 0x01, 0x01,
		0x18, 0x6d, 0x01, 0x01,
	}
	if !extensionChecksumValid(valid) {
		t.Fatal("known-valid fixed checksum vector rejected")
	}
	got := parseMPLSExtension(valid)
	want := MPLSStackEntry{Label: 100048, TC: 0, S: true, TTL: 1}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("fixed vector parsed = %+v, want %+v", got, want)
	}

	bad := append([]byte(nil), valid...)
	bad[10] ^= 0x01
	if extensionChecksumValid(bad) {
		t.Fatal("corrupted fixed vector accepted")
	}
	badRaw := testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, bad)
	if got := ExtractMPLS(badRaw, FamilyV4); got != nil {
		t.Fatalf("corrupted fixed raw vector parsed labels: %+v", got)
	}
	goodRaw := testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, valid)
	if got := ExtractMPLS(goodRaw, FamilyV4); len(got) != 1 || got[0] != want {
		t.Fatalf("valid fixed raw vector parsed labels: %+v", got)
	}

	zero := append([]byte(nil), valid...)
	zero[2], zero[3] = 0, 0
	if !extensionChecksumValid(zero) {
		t.Fatal("zero checksum should mean omitted")
	}
}

func TestExtractMPLSChecksumIgnoresTrailingPadding(t *testing.T) {
	valid := []byte{
		0x20, 0x00, 0xc5, 0x88,
		0x00, 0x08, 0x01, 0x01,
		0x18, 0x6d, 0x01, 0x01,
	}
	for _, padding := range [][]byte{
		{0, 0, 0, 0},
		{0xde, 0xad, 0xbe, 0xef},
		{1, 2, 3},
	} {
		ext := append(append([]byte(nil), valid...), padding...)
		got := parseMPLSExtension(ext)
		if len(got) != 1 || got[0] != (MPLSStackEntry{Label: 100048, TC: 0, S: true, TTL: 1}) {
			t.Fatalf("padding %x: labels = %+v", padding, got)
		}
		raw := testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, ext)
		if got := ExtractMPLS(raw, FamilyV4); len(got) != 1 || got[0].Label != 100048 {
			t.Fatalf("padding %x: ExtractMPLS = %+v", padding, got)
		}
	}
}

func TestExtractMPLSLabelCap(t *testing.T) {
	var lses [][]byte
	for i := 0; i < maxMPLSLabels+20; i++ {
		s := i == maxMPLSLabels+19
		lses = append(lses, testMPLSLSE(uint32(100+i), 0, s, 1))
	}
	ext := testMPLSExtension(true, lses...)
	raw := testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, ext)
	got := ExtractMPLS(raw, FamilyV4)
	if len(got) != maxMPLSLabels {
		t.Fatalf("labels = %d, want cap %d", len(got), maxMPLSLabels)
	}
	if got[0].Label != 100 || got[len(got)-1].Label != uint32(100+maxMPLSLabels-1) {
		t.Fatalf("capped label bounds = %+v", got)
	}
}

func TestExtractMPLSSingleObjectAndBottomOfStack(t *testing.T) {
	// Only the first MPLS object is used; later MPLS objects are ignored.
	first := testExtensionObject(1, 1, append(testMPLSLSE(1, 0, false, 1), testMPLSLSE(2, 0, true, 2)...))
	second := testExtensionObject(1, 1, testMPLSLSE(3, 0, true, 3))
	ext := testExtension(true, first, second)
	raw := testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, ext)
	got := ExtractMPLS(raw, FamilyV4)
	if len(got) != 2 || got[0].Label != 1 || got[1].Label != 2 {
		t.Fatalf("multiple MPLS objects = %+v, want only first object's stack", got)
	}

	// Entries after S=1 are ignored even within the same object.
	extra := testExtensionObject(1, 1, append(testMPLSLSE(7, 0, true, 1), testMPLSLSE(8, 0, true, 2)...))
	raw = testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, testExtension(true, extra))
	got = ExtractMPLS(raw, FamilyV4)
	if len(got) != 1 || got[0].Label != 7 {
		t.Fatalf("entries after S=1 = %+v, want only label 7", got)
	}

	// An incomplete first object without S=1 is not concatenated with a
	// second object.
	incomplete := testExtensionObject(1, 1, testMPLSLSE(9, 0, false, 1))
	raw = testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, testExtension(true, incomplete, second))
	got = ExtractMPLS(raw, FamilyV4)
	if len(got) != 1 || got[0].Label != 9 {
		t.Fatalf("incomplete first object = %+v, want only label 9", got)
	}
}

func TestExtractMPLSObjectsAndValidation(t *testing.T) {
	lse := testMPLSLSE(0xfffff, 7, true, 255)
	unknown := testExtensionObject(7, 2, []byte{1, 2, 3, 4})
	// Unknown objects before and after the MPLS object are ignored.
	ext := testExtension(true, unknown, testExtensionObject(1, 1, lse), unknown)
	raw := testRawICMPWithExtension(FamilyV4, 11, 1, 32, 128, ext)
	got := ExtractMPLS(raw, FamilyV4)
	want := MPLSStackEntry{Label: 0xfffff, TC: 7, S: true, TTL: 255}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("labels = %+v, want %+v", got, want)
	}

	// Zero checksum is accepted (means no checksum transmitted).
	rawZero := testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, testExtension(false, testExtensionObject(1, 1, lse)))
	if got := ExtractMPLS(rawZero, FamilyV4); len(got) != 1 || got[0] != want {
		t.Fatalf("zero-checksum labels = %+v", got)
	}

	// Invalid extension version and checksum are rejected.
	badVersion := append([]byte(nil), ext...)
	badVersion[0] = 0x10
	if got := ExtractMPLS(testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, badVersion), FamilyV4); got != nil {
		t.Fatalf("bad version parsed labels: %+v", got)
	}
	// Nonzero reserved bits are tolerated for non-compliant routers when the
	// version and checksum are otherwise valid.
	reserved := append([]byte(nil), ext...)
	reserved[0] |= 0x0f
	reserved[1] = 0xa5
	reserved[2], reserved[3] = 0, 0
	binary.BigEndian.PutUint16(reserved[2:4], testExtensionChecksum(reserved))
	if got := ExtractMPLS(testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, reserved), FamilyV4); len(got) != 1 || got[0] != want {
		t.Fatalf("nonzero reserved bits parsed labels = %+v, want %+v", got, want)
	}
	badChecksum := append([]byte(nil), ext...)
	badChecksum[2] ^= 0xff
	if got := ExtractMPLS(testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, badChecksum), FamilyV4); got != nil {
		t.Fatalf("bad checksum parsed labels: %+v", got)
	}

	// Truncated/short inputs and malformed object lengths never panic.
	validRaw := testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, ext)
	for n := 0; n < len(validRaw); n++ {
		_ = ExtractMPLS(validRaw[:n], FamilyV4)
	}
	for _, bad := range [][]byte{
		{0x20, 0, 0, 0},
		testExtension(true, testExtensionObject(1, 1, nil)),
		testExtension(true, testExtensionObject(1, 1, []byte{1, 2, 3})),
		func() []byte {
			obj := testExtensionObject(1, 1, lse)
			obj[0], obj[1] = 0, 3 // object length too small
			return testExtension(true, obj)
		}(),
		func() []byte {
			obj := testExtensionObject(1, 1, lse)
			obj[1] = 200 // object extends past extension
			return testExtension(true, obj)
		}(),
	} {
		if got := ExtractMPLS(testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, bad), FamilyV4); got != nil {
			t.Fatalf("malformed extension parsed labels: %+v", got)
		}
	}
}

func TestHandleICMPDeliversMPLS(t *testing.T) {
	e := newTestEngine(t, nil)
	defer e.Close()
	target := mustIP(t, "8.8.8.8")
	router := mustIP(t, "192.0.2.1")
	p, err := e.RegisterICMP(target, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	quoted := icmpQuotedFor(true, 1, target, e.id, p.seq, 0, 0)
	orig := make([]byte, 128)
	copy(orig, quoted)
	lse := testMPLSLSE(100048, 2, true, 9)
	ext := testMPLSExtension(true, lse)
	raw := make([]byte, 8)
	raw[0] = 11 // Time Exceeded
	raw[1] = 0
	raw[5] = 32 // 128-byte original datagram
	raw = append(raw, orig...)
	raw = append(raw, ext...)
	e.HandleICMPWithTTL(FamilyV4, raw, router, 64)
	n := waitNotify(t, p, OutcomeHop)
	want := MPLSStackEntry{Label: 100048, TC: 2, S: true, TTL: 9}
	if len(n.MPLS) != 1 || n.MPLS[0] != want {
		t.Fatalf("notification MPLS = %+v, want %+v", n.MPLS, want)
	}

	// IPv6 ICMPv6 Time Exceeded uses byte 4 as the 64-bit-word Length.
	p6, err := e.RegisterICMP(target, FamilyV6)
	if err != nil {
		t.Fatal(err)
	}
	quoted6 := icmpQuotedFor(false, 58, target, e.id, p6.seq, 0, 0)
	orig6 := make([]byte, 128)
	copy(orig6, quoted6)
	raw6 := make([]byte, 8)
	raw6[0] = 3 // ICMPv6 Time Exceeded
	raw6[1] = 0
	raw6[4] = 16 // 128 bytes = 16 * 8
	raw6 = append(raw6, orig6...)
	raw6 = append(raw6, ext...)
	e.HandleICMP(FamilyV6, raw6, net.ParseIP("2001:db8::1"))
	n6 := waitNotify(t, p6, OutcomeHop)
	if len(n6.MPLS) != 1 || n6.MPLS[0] != want {
		t.Fatalf("ICMPv6 notification MPLS = %+v, want %+v", n6.MPLS, want)
	}
}

func FuzzExtractMPLS(f *testing.F) {
	lse := testMPLSLSE(100048, 2, true, 9)
	ext := testMPLSExtension(true, lse)
	f.Add(testRawICMPWithExtension(FamilyV4, 11, 0, 32, 128, ext), uint8(4))
	f.Add(testRawICMPWithExtension(FamilyV6, 3, 0, 16, 128, ext), uint8(6))
	f.Add(testRawICMPWithExtension(FamilyV4, 3, 3, 0, 128, ext), uint8(4))
	f.Add([]byte{}, uint8(4))
	f.Fuzz(func(t *testing.T, raw []byte, fam uint8) {
		switch fam & 1 {
		case 0:
			_ = ExtractMPLS(raw, FamilyV4)
		default:
			_ = ExtractMPLS(raw, FamilyV6)
		}
	})
}

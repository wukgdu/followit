package engine

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"unsafe"
)

type windowsTestTimeoutError struct{}

func (windowsTestTimeoutError) Error() string   { return "timeout" }
func (windowsTestTimeoutError) Timeout() bool   { return true }
func (windowsTestTimeoutError) Temporary() bool { return true }

func testWindowsCMSG(level, typ int32, data []byte) []byte {
	ptrSize := int(unsafe.Sizeof(uintptr(0)))
	headerSize := ptrSize + 8
	total := headerSize + len(data)
	aligned := (total + ptrSize - 1) &^ (ptrSize - 1)
	buf := make([]byte, aligned)
	if ptrSize == 8 {
		binary.NativeEndian.PutUint64(buf[:8], uint64(total))
	} else {
		binary.NativeEndian.PutUint32(buf[:4], uint32(total))
	}
	binary.NativeEndian.PutUint32(buf[ptrSize:ptrSize+4], uint32(level))
	binary.NativeEndian.PutUint32(buf[ptrSize+4:ptrSize+8], uint32(typ))
	copy(buf[headerSize:], data)
	return buf
}

func TestWindowsReadFallbackAllowed(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"closed", net.ErrClosed, false},
		{"deadline", os.ErrDeadlineExceeded, false},
		{"timeout", windowsTestTimeoutError{}, false},
		{"wrapped timeout", &net.OpError{Op: "read", Net: "ip", Err: windowsTestTimeoutError{}}, false},
		{"wsarecvmsg failure", errors.New("wsarecvmsg unsupported"), true},
	} {
		if got := windowsReadFallbackAllowed(tc.err); got != tc.want {
			t.Fatalf("%s: windowsReadFallbackAllowed(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

func TestParseWindowsIPv6HopLimit(t *testing.T) {
	var hopData [4]byte
	binary.NativeEndian.PutUint32(hopData[:], 57)
	oob := append(testWindowsCMSG(41, 19, make([]byte, 8)), testWindowsCMSG(41, 21, hopData[:])...)
	if got := parseWindowsIPv6HopLimit(oob); got != 57 {
		t.Fatalf("hop limit = %d, want 57", got)
	}
	if got := parseWindowsIPv6HopLimit(nil); got != 0 {
		t.Fatalf("nil oob = %d, want 0", got)
	}
	truncated := oob[:len(oob)-6]
	if got := parseWindowsIPv6HopLimit(truncated); got != 0 {
		t.Fatalf("truncated oob = %d, want 0", got)
	}
	if got := parseWindowsIPv6HopLimit(testWindowsCMSG(0, 21, hopData[:])); got != 0 {
		t.Fatalf("wrong level = %d, want 0", got)
	}
}

func TestStripWindowsIPv4Header(t *testing.T) {
	header := make([]byte, 20)
	header[0] = 0x45
	header[8] = 57
	icmp := []byte{0, 0, 0, 0, 1, 2, 3, 4}
	pkt := append(append([]byte(nil), header...), icmp...)
	n, ttl, err := stripWindowsIPv4Header(pkt, len(pkt))
	if err != nil || n != len(icmp) || ttl != 57 || string(pkt[:n]) != string(icmp) {
		t.Fatalf("strip = n %d ttl %d err %v data %v", n, ttl, err, pkt[:n])
	}
	for _, bad := range [][]byte{
		make([]byte, 10),
		{0x65, 0, 0, 0, 0, 0, 0, 0, 57, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{0x44, 0, 0, 0, 0, 0, 0, 0, 57, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		if _, _, err := stripWindowsIPv4Header(bad, len(bad)); err == nil {
			t.Fatalf("invalid header should error: %v", bad)
		}
	}
}

func TestNotificationCarriesTTLFromWindowsParser(t *testing.T) {
	header := make([]byte, 20)
	header[0] = 0x45
	header[8] = 61
	icmp := []byte{0, 0, 0, 0}
	pkt := append(header, icmp...)
	n, ttl, err := stripWindowsIPv4Header(pkt, len(pkt))
	if err != nil || n != len(icmp) || ttl != 61 {
		t.Fatalf("parser = n %d ttl %d err %v", n, ttl, err)
	}
}

package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"unsafe"
)

const (
	windowsIPPROTOIPv6     = 41
	windowsIPv6HopLimitOpt = 21 // IPV6_HOPLIMIT (receive control-data request on Winsock)
)

// stripWindowsIPv4Header parses the IPv4 header returned by a Windows raw
// socket, extracts its TTL, and compacts the ICMP message to the start of b.
func stripWindowsIPv4Header(b []byte, n int) (int, int, error) {
	if n < 20 || n > len(b) {
		return 0, 0, fmt.Errorf("followit: short IPv4 packet (%d bytes)", n)
	}
	if b[0]>>4 != 4 {
		return 0, 0, errors.New("followit: invalid IPv4 version from raw socket")
	}
	hdrLen := int(b[0]&0x0f) << 2
	if hdrLen < 20 || hdrLen > n {
		return 0, 0, fmt.Errorf("followit: invalid IPv4 header length %d", hdrLen)
	}
	ttl := int(b[8])
	copy(b, b[hdrLen:n])
	return n - hdrLen, ttl, nil
}

// windowsReadFallbackAllowed reports whether a failed ReadMsgIP/WSARecvMsg
// attempt should be retried through plain ReadFrom. Timeouts, deadline expiry
// and closed-socket errors are normal read-loop controls and must propagate.
func windowsReadFallbackAllowed(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

// parseWindowsIPv6HopLimit parses Winsock WSACMSGHDR control data returned by
// WSARecvMsg and returns the IPV6_HOPLIMIT value, or 0 if absent/malformed.
// The WSACMSGHDR layout is SIZE_T cmsg_len, int cmsg_level, int cmsg_type;
// cmsg_len includes the header and payload, and entries are aligned to the
// pointer size.
func parseWindowsIPv6HopLimit(oob []byte) int {
	ptrSize := int(unsafe.Sizeof(uintptr(0)))
	headerSize := ptrSize + 8
	alignUp := func(n int) int {
		return (n + ptrSize - 1) &^ (ptrSize - 1)
	}
	for off := 0; off+headerSize <= len(oob); {
		var length int
		if ptrSize == 8 {
			length = int(binary.NativeEndian.Uint64(oob[off : off+8]))
		} else {
			length = int(binary.NativeEndian.Uint32(oob[off : off+4]))
		}
		if length < headerSize || length > len(oob)-off {
			break
		}
		level := int32(binary.NativeEndian.Uint32(oob[off+ptrSize : off+ptrSize+4]))
		typ := int32(binary.NativeEndian.Uint32(oob[off+ptrSize+4 : off+ptrSize+8]))
		if level == windowsIPPROTOIPv6 && typ == windowsIPv6HopLimitOpt && length >= headerSize+4 {
			hop := int(int32(binary.NativeEndian.Uint32(oob[off+headerSize : off+headerSize+4])))
			if hop > 0 && hop <= 255 {
				return hop
			}
		}
		next := alignUp(length)
		if next <= 0 || next > len(oob)-off {
			break
		}
		off += next
	}
	return 0
}

//go:build windows

package engine

import "golang.org/x/sys/windows"

const (
	windowsIPDontFragment   = 14
	windowsIPv6DontFragment = 14
)

func applyWindowsDF(c *windowsRawConn, enabled bool) error {
	if c == nil || c.conn == nil {
		return errNoSocket
	}
	value := 0
	if enabled {
		value = 1
	}
	if c.family == FamilyV6 {
		return setWindowsSockoptInt(c.conn, windows.IPPROTO_IPV6, windowsIPv6DontFragment, value)
	}
	return setWindowsSockoptInt(c.conn, windows.IPPROTO_IP, windowsIPDontFragment, value)
}

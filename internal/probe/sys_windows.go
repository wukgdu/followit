//go:build windows

package probe

import (
	"errors"
	"os"
	"syscall"

	"github.com/wukgdu/followit/internal/engine"
	"golang.org/x/sys/windows"
)

func controlTTL(fam engine.Family, ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return applyTTL(fam, ttl, c)
	}
}

func applyTTL(fam engine.Family, ttl int, c syscall.RawConn) error {
	if ttl < 1 {
		ttl = 1
	}
	if ttl > 255 {
		ttl = 255
	}
	var serr error
	err := c.Control(func(fd uintptr) {
		if fam == engine.FamilyV6 {
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
		} else {
			serr = windows.SetsockoptInt(windows.Handle(fd), 0, windows.IP_TTL, ttl)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

func isConnRefused(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED) || errors.Is(err, syscall.ECONNREFUSED)
}

func isRetryableBindError(err error) bool {
	// Windows returns WSAEACCES for ports inside reserved/dynamic excluded
	// ranges (for example Hyper-V/WinNAT excluded port ranges), so treat it as
	// a retryable local bind failure alongside WSAEADDRINUSE.
	return errors.Is(err, windows.WSAEADDRINUSE) || errors.Is(err, windows.WSAEACCES)
}

func isDialSetupError(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE) ||
		errors.Is(err, windows.WSAEADDRNOTAVAIL) ||
		errors.Is(err, windows.WSAEACCES) ||
		errors.Is(err, windows.WSAEAFNOSUPPORT)
}

// IsPermissionError reports whether err is an OS permission denial.
func IsPermissionError(err error) bool {
	return errors.Is(err, windows.WSAEACCES) ||
		errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, os.ErrPermission)
}

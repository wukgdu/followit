//go:build windows

package probe

import (
	"errors"
	"net"
	"os"
	"syscall"

	"github.com/wukgdu/followit/internal/engine"
	"golang.org/x/sys/windows"
)

func controlTTL(fam engine.Family, ttl int) func(network, address string, c syscall.RawConn) error {
	return controlProbe(fam, ttl, false)
}

func controlProbe(fam engine.Family, ttl int, dontFragment bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if err := applyTTL(fam, ttl, c); err != nil {
			return err
		}
		if dontFragment {
			// DF is best-effort; failure degrades without failing the probe.
			_ = applyDF(fam, c)
		}
		return nil
	}
}

// bindEphemeral binds the TCP socket to src (or the wildcard address) with
// port 0 so the OS assigns a free ephemeral local port, then returns that
// actual port via getsockname.
func bindEphemeral(fam engine.Family, src net.IP, c syscall.RawConn) (int, error) {
	var port int
	var serr error
	err := c.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		switch fam {
		case engine.FamilyV4:
			sa := &windows.SockaddrInet4{Port: 0}
			if src != nil {
				if src4 := src.To4(); src4 != nil {
					copy(sa.Addr[:], src4)
				}
			}
			if serr = windows.Bind(handle, sa); serr != nil {
				return
			}
			got, err := windows.Getsockname(handle)
			if err != nil {
				serr = err
				return
			}
			inet, ok := got.(*windows.SockaddrInet4)
			if !ok {
				serr = errors.New("followit: unexpected IPv4 socket address")
				return
			}
			port = inet.Port
		case engine.FamilyV6:
			sa := &windows.SockaddrInet6{Port: 0}
			if src != nil {
				if src16 := src.To16(); src16 != nil {
					copy(sa.Addr[:], src16)
				}
			}
			if serr = windows.Bind(handle, sa); serr != nil {
				return
			}
			got, err := windows.Getsockname(handle)
			if err != nil {
				serr = err
				return
			}
			inet, ok := got.(*windows.SockaddrInet6)
			if !ok {
				serr = errors.New("followit: unexpected IPv6 socket address")
				return
			}
			port = inet.Port
		default:
			serr = errors.New("followit: unsupported address family")
		}
	})
	if err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	if port < 1 || port > 65535 {
		return 0, errors.New("followit: invalid bound TCP source port")
	}
	return port, nil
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

func isLocalEMSGSIZE(err error) bool {
	return errors.Is(err, windows.WSAEMSGSIZE) || errors.Is(err, syscall.EMSGSIZE)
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

//go:build unix

package probe

import (
	"errors"
	"net"
	"os"
	"syscall"

	"github.com/wukgdu/followit/internal/engine"
	"golang.org/x/sys/unix"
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
// port 0 so the kernel assigns a free ephemeral local port, then returns that
// actual port via getsockname.
func bindEphemeral(fam engine.Family, src net.IP, c syscall.RawConn) (int, error) {
	var port int
	var serr error
	err := c.Control(func(fd uintptr) {
		switch fam {
		case engine.FamilyV4:
			var addr [4]byte
			if src != nil {
				if src4 := src.To4(); src4 != nil {
					copy(addr[:], src4)
				}
			}
			if serr = unix.Bind(int(fd), &unix.SockaddrInet4{Port: 0, Addr: addr}); serr != nil {
				return
			}
			sa, err := unix.Getsockname(int(fd))
			if err != nil {
				serr = err
				return
			}
			inet, ok := sa.(*unix.SockaddrInet4)
			if !ok {
				serr = errors.New("followit: unexpected IPv4 socket address")
				return
			}
			port = inet.Port
		case engine.FamilyV6:
			var addr [16]byte
			if src != nil {
				if src16 := src.To16(); src16 != nil {
					copy(addr[:], src16)
				}
			}
			if serr = unix.Bind(int(fd), &unix.SockaddrInet6{Port: 0, Addr: addr}); serr != nil {
				return
			}
			sa, err := unix.Getsockname(int(fd))
			if err != nil {
				serr = err
				return
			}
			inet, ok := sa.(*unix.SockaddrInet6)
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
		level, opt := unix.IPPROTO_IP, unix.IP_TTL
		if fam == engine.FamilyV6 {
			level, opt = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
		}
		serr = unix.SetsockoptInt(int(fd), level, opt, ttl)
	})
	if err != nil {
		return err
	}
	return serr
}

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isLocalEMSGSIZE(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}

func isRetryableBindError(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}

func isDialSetupError(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EAFNOSUPPORT)
}

// IsPermissionError reports whether err is an OS permission denial.
func IsPermissionError(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, os.ErrPermission)
}

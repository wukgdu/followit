//go:build unix

package probe

import (
	"errors"
	"os"
	"syscall"

	"github.com/wukgdu/followit/internal/engine"
	"golang.org/x/sys/unix"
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

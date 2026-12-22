//go:build linux

package probe

import (
	"errors"
	"syscall"

	"github.com/wukgdu/followit/internal/engine"
	"golang.org/x/sys/unix"
)

func applyDF(fam engine.Family, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		switch fam {
		case engine.FamilyV4:
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
		case engine.FamilyV6:
			if serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO); serr == nil {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
			}
		default:
			serr = errors.New("followit: unsupported address family")
		}
	})
	if err != nil {
		return err
	}
	return serr
}

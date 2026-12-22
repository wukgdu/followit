//go:build linux

package engine

import (
	"errors"

	"golang.org/x/sys/unix"
)

func applySocketDF(fam Family, fd uintptr) error {
	switch fam {
	case FamilyV4:
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
	case FamilyV6:
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO); err != nil {
			return err
		}
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
	default:
		return errors.New("followit: unsupported address family")
	}
}

//go:build darwin

package engine

import (
	"errors"

	"golang.org/x/sys/unix"
)

func applySocketDF(fam Family, fd uintptr) error {
	switch fam {
	case FamilyV4:
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
	case FamilyV6:
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
	default:
		return errors.New("followit: unsupported address family")
	}
}

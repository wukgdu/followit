//go:build windows

package probe

import (
	"errors"
	"syscall"

	"github.com/wukgdu/followit/internal/engine"
	"golang.org/x/sys/windows"
)

const (
	windowsIPDontFragment   = 14
	windowsIPv6DontFragment = 14
)

func applyDF(fam engine.Family, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		switch fam {
		case engine.FamilyV4:
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windowsIPDontFragment, 1)
		case engine.FamilyV6:
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windowsIPv6DontFragment, 1)
		default:
			serr = errors.New("followit: unsupported address family")
		}
	})
	if err != nil {
		return err
	}
	return serr
}

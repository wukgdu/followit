//go:build !linux && !darwin

package engine

import "golang.org/x/net/icmp"

func enableRawSocketTTL(pc *icmp.PacketConn, fam Family) error {
	_ = pc
	_ = fam
	return nil
}

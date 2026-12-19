//go:build !linux && !darwin && !windows

package engine

import (
	"fmt"

	"golang.org/x/net/icmp"
)

func openPlatformRawSocket(fam Family, network, address string) (packetConn, error) {
	pc, err := icmp.ListenPacket(network, address)
	if err != nil {
		return nil, fmt.Errorf("followit: open raw %s socket on %s: %w", fam, address, err)
	}
	return &icmpRawConn{pc: pc, family: fam}, nil
}

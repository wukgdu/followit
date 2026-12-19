//go:build linux || darwin

package engine

import (
	"errors"
	"testing"

	"golang.org/x/net/icmp"
)

func TestOpenPlatformRawSocketBestEffortTTL(t *testing.T) {
	oldListen, oldEnable := listenICMPPacket, enableRawSocketTTLFunc
	t.Cleanup(func() {
		listenICMPPacket = oldListen
		enableRawSocketTTLFunc = oldEnable
	})

	listenErr := errors.New("listen failed")
	listenICMPPacket = func(network, address string) (*icmp.PacketConn, error) {
		return nil, listenErr
	}
	if conn, err := openPlatformRawSocket(FamilyV4, "ip4:icmp", "0.0.0.0"); err == nil || conn != nil || !errors.Is(err, listenErr) {
		t.Fatalf("listen error path = conn %v, err %v", conn, err)
	}

	pc := new(icmp.PacketConn)
	var gotPC *icmp.PacketConn
	var gotFam Family
	listenICMPPacket = func(network, address string) (*icmp.PacketConn, error) {
		return pc, nil
	}
	enableRawSocketTTLFunc = func(p *icmp.PacketConn, fam Family) error {
		gotPC = p
		gotFam = fam
		return errors.New("ttl unsupported")
	}
	conn, err := openPlatformRawSocket(FamilyV4, "ip4:icmp", "0.0.0.0")
	if err != nil || conn == nil {
		t.Fatalf("TTL enable failure must not fail socket open: conn=%v err=%v", conn, err)
	}
	raw, ok := conn.(*icmpRawConn)
	if !ok || raw.pc != pc || raw.family != FamilyV4 {
		t.Fatalf("opened conn = %#v, want raw IPv4 conn with returned pc", conn)
	}
	if gotPC != pc || gotFam != FamilyV4 {
		t.Fatalf("enable TTL called with pc=%p fam=%v", gotPC, gotFam)
	}
}

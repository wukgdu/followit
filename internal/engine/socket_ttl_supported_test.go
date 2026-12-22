//go:build linux || darwin

package engine

import (
	"errors"
	"net"
	"testing"
)

func TestOpenPlatformRawSocket(t *testing.T) {
	oldListen := listenRawPacket
	t.Cleanup(func() { listenRawPacket = oldListen })

	listenErr := errors.New("listen failed")
	listenRawPacket = func(network, address string) (net.PacketConn, error) {
		return nil, listenErr
	}
	if conn, err := openPlatformRawSocket(FamilyV4, "ip4:icmp", "0.0.0.0"); err == nil || conn != nil || !errors.Is(err, listenErr) {
		t.Fatalf("listen error path = conn %v, err %v", conn, err)
	}

	listenRawPacket = net.ListenPacket
	conn, err := openPlatformRawSocket(FamilyV4, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open platform conn: %v", err)
	}
	raw, ok := conn.(*posixRawConn)
	if !ok || raw == nil || raw.family != FamilyV4 || raw.p4 == nil {
		t.Fatalf("opened conn = %#v, want posix IPv4 conn", conn)
	}
	if err := raw.SetTTL(1); err != nil {
		t.Fatalf("SetTTL: %v", err)
	}
	if err := raw.SetDF(true); err != nil {
		t.Fatalf("SetDF: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := (&icmpRawConn{family: FamilyV4}).SetTTL(1); !errors.Is(err, errNoSocket) {
		t.Fatalf("icmpRawConn nil SetTTL = %v", err)
	}
}

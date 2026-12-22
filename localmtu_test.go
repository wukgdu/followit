package followit

import (
	"net"
	"testing"
)

func TestLocalEgressMTU(t *testing.T) {
	if got := localEgressMTU(nil, nil); got != 0 {
		t.Fatalf("nil target/source MTU = %d, want 0", got)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("interfaces unavailable: %v", err)
	}
	for _, iface := range ifaces {
		if iface.MTU <= 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsUnspecified() {
				continue
			}
			target := net.ParseIP("203.0.113.1")
			if ip.To4() == nil {
				target = net.ParseIP("2001:db8::1")
			}
			if got := localEgressMTU(target, ip); got != iface.MTU {
				t.Fatalf("localEgressMTU(%s, %s) = %d, want %d", target, ip, got, iface.MTU)
			}
			return
		}
	}
	t.Skip("no interface address available")
}

func TestLocalEgressMTULoopbackRoute(t *testing.T) {
	target := net.ParseIP("127.0.0.1")
	if target == nil {
		t.Fatal("IPv4 loopback unavailable")
	}
	if got := localEgressMTU(target, nil); got <= 0 {
		t.Skipf("loopback route MTU unavailable: %d", got)
	}
}

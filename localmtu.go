package followit

import "net"

// localEgressMTU returns the MTU of the local interface selected for target.
// It first uses source when provided, otherwise asks the kernel for the source
// address of a UDP route to target without sending any packets. It returns 0
// when the interface cannot be determined.
func localEgressMTU(target, source net.IP) int {
	ip := normalizeIP(source)
	if ip == nil {
		ip = localSourceIP(target)
	}
	if ip == nil {
		return 0
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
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
			var aip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				aip = v.IP
			case *net.IPAddr:
				aip = v.IP
			}
			if aip != nil && aip.Equal(ip) {
				return iface.MTU
			}
		}
	}
	return 0
}

func localSourceIP(target net.IP) net.IP {
	target = normalizeIP(target)
	if target == nil {
		return nil
	}
	network := "udp4"
	if target.To4() == nil {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, nil, &net.UDPAddr{IP: target, Port: 9})
	if err != nil {
		return nil
	}
	defer conn.Close()
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return normalizeIP(la.IP)
	}
	return nil
}

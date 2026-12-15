package followit

import (
	"context"
	"fmt"
	"net"
)

func normalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		out := make(net.IP, 4)
		copy(out, v4)
		return out
	}
	if v6 := ip.To16(); v6 != nil {
		out := make(net.IP, 16)
		copy(out, v6)
		return out
	}
	return nil
}

func matchIPVersion(ip net.IP, v IPVersion) net.IP {
	ip = normalizeIP(ip)
	if ip == nil {
		return nil
	}
	isV4 := ip.To4() != nil
	switch v {
	case IPv4:
		if !isV4 {
			return nil
		}
	case IPv6:
		if isV4 {
			return nil
		}
	}
	return ip
}

// resolveTarget resolves a literal IP or hostname to a normalized IP. IPAny
// prefers IPv4 when both are available.
func resolveTarget(ctx context.Context, target string, v IPVersion) (net.IP, error) {
	if target == "" {
		return nil, fmt.Errorf("%w: empty target", ErrNoAddress)
	}
	if ip := net.ParseIP(target); ip != nil {
		if out := matchIPVersion(ip, v); out != nil {
			return out, nil
		}
		return nil, fmt.Errorf("%w: %s does not match requested IP version %s", ErrNoAddress, target, v)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, target)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: resolve %q: %v", ErrNoAddress, target, err)
	}
	// Prefer IPv4 for IPAny regardless of resolver ordering.
	for _, wantV4 := range []bool{true, false} {
		if v == IPv6 && wantV4 {
			continue
		}
		if v == IPv4 && !wantV4 {
			continue
		}
		for _, a := range addrs {
			ip := normalizeIP(a.IP)
			if ip == nil {
				continue
			}
			isV4 := ip.To4() != nil
			if isV4 != wantV4 {
				continue
			}
			return ip, nil
		}
	}
	return nil, fmt.Errorf("%w: %s has no usable address", ErrNoAddress, target)
}

func familyForIP(ip net.IP) int {
	if ip == nil {
		return 0
	}
	if ip.To4() != nil {
		return 4
	}
	return 6
}

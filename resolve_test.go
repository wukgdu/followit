package followit

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestResolveTargetLiteralsAndVersions(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		target string
		v      IPVersion
		want   string
		fail   bool
	}{
		{"127.0.0.1", IPAny, "127.0.0.1", false},
		{"127.0.0.1", IPv4, "127.0.0.1", false},
		{"127.0.0.1", IPv6, "", true},
		{"::1", IPAny, "::1", false},
		{"::1", IPv6, "::1", false},
		{"::1", IPv4, "", true},
		{"::ffff:1.2.3.4", IPAny, "1.2.3.4", false},
		{"::ffff:1.2.3.4", IPv6, "", true},
		{"", IPAny, "", true},
	}
	for _, tc := range cases {
		got, err := resolveTarget(ctx, tc.target, tc.v)
		if tc.fail {
			if !errors.Is(err, ErrNoAddress) {
				t.Fatalf("resolveTarget(%q,%v) err = %v, want ErrNoAddress", tc.target, tc.v, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("resolveTarget(%q,%v) err = %v", tc.target, tc.v, err)
		}
		if got.String() != tc.want {
			t.Fatalf("resolveTarget(%q,%v) = %v, want %s", tc.target, tc.v, got, tc.want)
		}
		if got.To4() != nil && len(got) != 4 {
			t.Fatalf("IPv4 result length = %d", len(got))
		}
		if got.To4() == nil && len(got) != 16 {
			t.Fatalf("IPv6 result length = %d", len(got))
		}
	}
}

func TestResolveTargetCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := resolveTarget(ctx, "example.invalid", IPAny); err != context.Canceled {
		t.Fatalf("canceled resolve err = %v, want context.Canceled", err)
	}
}

func TestNormalizeAndMatchIP(t *testing.T) {
	if normalizeIP(nil) != nil || normalizeIP(net.IP{1, 2, 3}) != nil {
		t.Fatal("invalid IP should normalize to nil")
	}
	v4 := normalizeIP(net.ParseIP("192.0.2.1"))
	if len(v4) != 4 {
		t.Fatalf("v4 len = %d", len(v4))
	}
	v6 := normalizeIP(net.ParseIP("2001:db8::1"))
	if len(v6) != 16 {
		t.Fatalf("v6 len = %d", len(v6))
	}
	if matchIPVersion(v4, IPv6) != nil || matchIPVersion(v6, IPv4) != nil {
		t.Fatal("version forcing failed")
	}
	if matchIPVersion(v4, IPAny) == nil || matchIPVersion(v6, IPAny) == nil {
		t.Fatal("IPAny should accept both families")
	}
	if familyForIP(v4) != 4 || familyForIP(v6) != 6 || familyForIP(nil) != 0 {
		t.Fatal("familyForIP mismatch")
	}
}

package followit

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestProtocolParsingAndString(t *testing.T) {
	valid := map[string]Protocol{
		"icmp": ProtocolICMP, "ICMP": ProtocolICMP, "i": ProtocolICMP, "ic": ProtocolICMP,
		"udp": ProtocolUDP, "UDP": ProtocolUDP, "u": ProtocolUDP, "ud": ProtocolUDP,
		"tcp": ProtocolTCP, "TCP": ProtocolTCP, "t": ProtocolTCP, "tc": ProtocolTCP,
		"  TCP ": ProtocolTCP,
	}
	for in, want := range valid {
		got, err := ParseProtocol(in)
		if err != nil || got != want {
			t.Fatalf("ParseProtocol(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "sctp", "x", "icmpx", "udp4"} {
		if _, err := ParseProtocol(bad); !errors.Is(err, ErrInvalidArg) {
			t.Fatalf("ParseProtocol(%q) error = %v", bad, err)
		}
	}
	if ProtocolICMP.String() != "icmp" || ProtocolUDP.String() != "udp" || ProtocolTCP.String() != "tcp" || Protocol(99).String() != "unknown" {
		t.Fatal("Protocol.String mismatch")
	}
	if IPAny.String() != "any" || IPv4.String() != "ipv4" || IPv6.String() != "ipv6" || IPVersion(99).String() != "unknown" {
		t.Fatal("IPVersion.String mismatch")
	}
}

func TestNormalizeTraceOptionsDefaults(t *testing.T) {
	opt, err := normalizeTraceOptions(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if opt.Protocol != ProtocolICMP || opt.IPVersion != IPAny || opt.FirstHop != 1 || opt.MaxHops != 30 ||
		opt.Queries != 3 || opt.Timeout != 3*time.Second || opt.Parallel != 32 ||
		opt.PayloadSize != 56 || opt.Port != 0 || opt.ResolveRDNS || opt.Sequential {
		t.Fatalf("defaults = %+v", opt)
	}
	udp, _ := normalizeTraceOptions(Options{Protocol: ProtocolUDP})
	if udp.Port != 33434 {
		t.Fatalf("UDP default port = %d", udp.Port)
	}
	tcp, _ := normalizeTraceOptions(Options{Protocol: ProtocolTCP})
	if tcp.Port != 80 {
		t.Fatalf("TCP default port = %d", tcp.Port)
	}
	// FirstHop > MaxHops is rejected instead of silently clamping.
	if _, err := normalizeTraceOptions(Options{FirstHop: 50, MaxHops: 10}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("FirstHop > MaxHops err = %v, want ErrInvalidArg", err)
	}
	// Explicit values are preserved.
	exp, err := normalizeTraceOptions(Options{
		Protocol: ProtocolUDP, IPVersion: IPv6, FirstHop: 2, MaxHops: 8, Queries: 4,
		Timeout: 250 * time.Millisecond, Parallel: 7, Sequential: true, Port: 53,
		PayloadSize: 12, ResolveRDNS: true, Source: "::1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if exp.FirstHop != 2 || exp.MaxHops != 8 || exp.Queries != 4 || exp.Timeout != 250*time.Millisecond ||
		exp.Parallel != 7 || !exp.Sequential || exp.Port != 53 || exp.PayloadSize != 12 || !exp.ResolveRDNS || exp.Source != "::1" {
		t.Fatalf("explicit = %+v", exp)
	}
	src := sourceIP(exp)
	if src == nil || !src.Equal(net.ParseIP("::1")) {
		t.Fatalf("sourceIP = %v", src)
	}
}

func TestNormalizeMTROptionsDefaults(t *testing.T) {
	opt, err := normalizeMTROptions(MTROptions{})
	if err != nil {
		t.Fatal(err)
	}
	if opt.Queries != 1 || opt.Timeout != time.Second || opt.Interval != time.Second || opt.Cycles != 0 ||
		opt.FirstHop != 1 || opt.MaxHops != 30 || opt.Parallel != 32 || opt.PayloadSize != 56 || opt.ResolveRDNS ||
		opt.RediscoveryThreshold != 3 {
		t.Fatalf("MTR defaults = %+v", opt)
	}
	if opt.Protocol != ProtocolICMP || opt.IPVersion != IPAny {
		t.Fatalf("MTR protocol defaults = %+v", opt.Options)
	}
	if max, err := normalizeTraceOptions(Options{Queries: 100, PayloadSize: 65507}); err != nil || max.Queries != 100 || max.PayloadSize != 65507 {
		t.Fatalf("maximum queries/payload rejected: %+v, %v", max, err)
	}
	if max6, err := normalizeTraceOptions(Options{IPVersion: IPv6, PayloadSize: 65527}); err != nil || max6.PayloadSize != 65527 {
		t.Fatalf("maximum IPv6 payload rejected: %+v, %v", max6, err)
	}
	if _, err := normalizeTraceOptions(Options{IPVersion: IPv4, PayloadSize: 65508}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("IPv4 payload above limit err = %v", err)
	}
	if _, err := normalizeTraceOptions(Options{PayloadSize: 65508}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("auto-family payload above IPv4 limit err = %v", err)
	}
	if maxMTR, err := normalizeMTROptions(MTROptions{Options: Options{IPVersion: IPv6, PayloadSize: 65527}}); err != nil || maxMTR.PayloadSize != 65527 {
		t.Fatalf("MTR maximum IPv6 payload rejected: %+v, %v", maxMTR, err)
	}
	exp, err := normalizeMTROptions(MTROptions{
		Options: Options{PayloadSize: 8}, Cycles: 4, Interval: 50 * time.Millisecond,
		RediscoveryThreshold: 7,
	})
	if err != nil || exp.Cycles != 4 || exp.Interval != 50*time.Millisecond || exp.RediscoveryThreshold != 7 {
		t.Fatalf("MTR explicit = %+v, %v", exp, err)
	}
	if _, err := normalizeMTROptions(MTROptions{Cycles: -1}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("negative cycles err = %v", err)
	}
	if _, err := normalizeMTROptions(MTROptions{Interval: -time.Second}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("negative interval err = %v", err)
	}
	for _, threshold := range []int{-1, 101} {
		if _, err := normalizeMTROptions(MTROptions{RediscoveryThreshold: threshold}); !errors.Is(err, ErrInvalidArg) {
			t.Fatalf("rediscovery threshold %d err = %v", threshold, err)
		}
	}
}

func TestNormalizeOptionErrors(t *testing.T) {
	cases := []Options{
		{Protocol: Protocol(42)},
		{IPVersion: IPVersion(3)},
		{FirstHop: -1},
		{FirstHop: 31, MaxHops: 30},
		{MaxHops: -1},
		{MaxHops: 256},
		{Queries: -1},
		{Queries: 101},
		{Timeout: -time.Second},
		{Parallel: -1},
		{PayloadSize: -1},
		{PayloadSize: 7},
		{PayloadSize: 65508},
		{IPVersion: IPv6, PayloadSize: 65528},
		{IPVersion: IPv4, PayloadSize: 65508},
		{Port: -1},
		{Port: 70000},
		{Source: "not-an-ip"},
		{Source: "::1", IPVersion: IPv4},
		{Source: "127.0.0.1", IPVersion: IPv6},
	}
	for i, c := range cases {
		if _, err := normalizeTraceOptions(c); !errors.Is(err, ErrInvalidArg) {
			t.Fatalf("case %d (%+v) err = %v", i, c, err)
		}
	}
	if err := validateSourceForTarget("", nil); err != nil {
		t.Fatalf("empty source should pass: %v", err)
	}
	if err := validateSourceForTarget("127.0.0.1", net.ParseIP("::1")); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("source mismatch = %v", err)
	}
	if err := validateSourceForTarget("::1", net.ParseIP("127.0.0.1")); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("source mismatch = %v", err)
	}
	if err := validateSourceForTarget("bad", net.ParseIP("127.0.0.1")); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("bad source = %v", err)
	}
	if err := validateSourceForTarget("127.0.0.1", net.ParseIP("127.0.0.2")); err != nil {
		t.Fatalf("matching source = %v", err)
	}
	if sourceIP(Options{Source: ""}) != nil || sourceIP(Options{Source: "bad"}) != nil {
		t.Fatal("sourceIP should be nil for empty/invalid")
	}
}

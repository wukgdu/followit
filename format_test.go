package followit

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFormatTrace(t *testing.T) {
	ip := func(s string) net.IP { return normalizeIP(net.ParseIP(s)) }
	r := &TraceResult{
		Target:   "example.com",
		Addr:     ip("93.184.216.34"),
		Protocol: ProtocolICMP,
		MaxHops:  30,
		Queries:  3,
		Hops: []Hop{
			{
				TTL: 1,
				Probes: []Probe{
					{Addr: ip("192.168.1.1"), RTT: 412 * time.Microsecond, Status: StatusHop},
					{Addr: ip("192.168.1.1"), RTT: 380 * time.Microsecond, Status: StatusHop},
					{Addr: ip("192.168.1.1"), RTT: 402 * time.Microsecond, Status: StatusHop},
				},
			},
			{
				TTL: 2,
				Probes: []Probe{
					{Status: StatusTimeout},
					{Addr: ip("10.0.0.1"), Hostname: "router.example", RTT: 1500 * time.Microsecond, Status: StatusHop},
					{Addr: ip("10.0.0.2"), RTT: 2500 * time.Microsecond, Status: StatusUnreachable},
				},
			},
			{
				TTL: 3,
				Probes: []Probe{
					{Addr: ip("93.184.216.34"), RTT: 8123 * time.Microsecond, Status: StatusDestination},
					{Status: StatusError, Err: errors.New("canceled")},
					{Status: StatusTimeout},
				},
			},
		},
	}
	var buf bytes.Buffer
	FormatTrace(&buf, r)
	out := buf.String()
	for _, want := range []string{
		"followit trace  example.com (93.184.216.34)  protocol: icmp  max-hops: 30  probes: 3",
		" 1  192.168.1.1  0.412 ms  0.380 ms  0.402 ms",
		" 2  *  router.example (10.0.0.1)  1.500 ms  10.0.0.2  2.500 ms",
		" 3  93.184.216.34  8.123 ms  !E  *",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("FormatTrace missing %q\nfull:\n%s", want, out)
		}
	}
	var hopBuf bytes.Buffer
	FormatTraceHop(&hopBuf, r.Hops[1])
	if got, want := hopBuf.String(), " 2  *  router.example (10.0.0.1)  1.500 ms  10.0.0.2  2.500 ms\n"; got != want {
		t.Fatalf("FormatTraceHop = %q, want %q", got, want)
	}
}

func TestFormatTraceFallbacksAndNil(t *testing.T) {
	var buf bytes.Buffer
	FormatTrace(&buf, nil)
	if buf.Len() != 0 {
		t.Fatal("nil result should produce no output")
	}
	r := &TraceResult{
		Target:   "t",
		Protocol: ProtocolUDP,
		Hops: []Hop{
			{TTL: 4, Probes: []Probe{{Status: StatusDestination}}},
		},
	}
	buf.Reset()
	FormatTrace(&buf, r)
	out := buf.String()
	if !strings.Contains(out, "followit trace  t  protocol: udp  max-hops: 4  probes: 1") || !strings.Contains(out, " 4  target") {
		t.Fatalf("fallback output = %q", out)
	}
	// Empty hops fallback values.
	r2 := &TraceResult{Target: "x", Protocol: ProtocolTCP}
	buf.Reset()
	FormatTrace(&buf, r2)
	if !strings.Contains(buf.String(), "followit trace  x  protocol: tcp  max-hops: 30  probes: 1") {
		t.Fatalf("empty fallback = %q", buf.String())
	}
	if probeDisplayLabel(Probe{Hostname: "only.host"}) != "only.host" ||
		probeDisplayLabel(Probe{Status: StatusTimeout}) != "???" {
		t.Fatal("probeDisplayLabel fallback mismatch")
	}
	if formatRTT(1500*time.Microsecond) != "1.500 ms" {
		t.Fatalf("formatRTT = %q", formatRTT(1500*time.Microsecond))
	}
}

func TestFormatMTR(t *testing.T) {
	r := &MTRReport{
		Target:   "example.com",
		Addr:     normalizeIP(net.ParseIP("93.184.216.34")),
		Protocol: ProtocolICMP,
		Cycles:   10,
		Hops: []HopStats{
			{
				TTL: 1, Hosts: []string{"192.168.1.1"}, Hostnames: map[string]string{},
				Sent: 10, Recv: 10, LossPct: 0, Last: time.Millisecond, Avg: 2 * time.Millisecond,
				Best: time.Millisecond, Worst: 3 * time.Millisecond, StDev: 500 * time.Microsecond,
			},
			{
				TTL: 2, Hosts: []string{"10.0.0.1", "10.0.0.2"}, Hostnames: map[string]string{"10.0.0.1": "r1.example"},
				Sent: 10, Recv: 0, LossPct: 100,
			},
			{TTL: 3, Hosts: []string{}, Hostnames: map[string]string{}, Sent: 10, Recv: 0, LossPct: 100},
		},
	}
	out := FormatMTRString(r)
	for _, want := range []string{
		"followit mtr  example.com (93.184.216.34)  protocol: icmp  cycles: 10",
		"TTL", "Host", "Loss%", "Snt", "Last", "Avg", "Best", "Wrst", "StDev",
		" 1  192.168.1.1", "  0.0%", "10", "1.000", "2.000", "3.000", "0.500",
		" 2  r1.example, 10.0.0.2", "100.0%",
		" 3  ???",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("FormatMTRString missing %q\nfull:\n%s", want, out)
		}
	}
	var buf bytes.Buffer
	FormatMTR(&buf, r)
	if buf.String() != out {
		t.Fatal("FormatMTR differs from FormatMTRString")
	}
	buf.Reset()
	FormatMTR(&buf, nil)
	if buf.Len() != 0 {
		t.Fatal("FormatMTR nil should write nothing")
	}
	if FormatMTRString(nil) != "" {
		t.Fatal("FormatMTRString nil should be empty")
	}
	// Long host lists are truncated to 48 runes.
	long := strings.Repeat("a", 100)
	h := HopStats{TTL: 1, Hosts: []string{long}, LossPct: 0}
	if got := mtrHostLabel(h); got != long {
		t.Fatalf("mtrHostLabel unexpectedly altered short-enough input")
	}
	rLong := &MTRReport{Target: "t", Protocol: ProtocolTCP, Hops: []HopStats{h}}
	if out := FormatMTRString(rLong); !strings.Contains(out, "aaa...") || strings.Contains(out, long) {
		t.Fatalf("long host not truncated:\n%s", out)
	}
	if got := truncateRunes("abcdef", 3); got != "abc" {
		t.Fatalf("truncateRunes == max = %q", got)
	}
	if got := truncateRunes("abcdef", 2); got != "ab" {
		t.Fatalf("truncateRunes tiny = %q", got)
	}
	if got := truncateRunes("abc", 0); got != "abc" {
		t.Fatalf("truncateRunes zero = %q", got)
	}
}

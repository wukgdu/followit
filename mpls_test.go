package followit

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/mtr"
	"github.com/wukgdu/followit/internal/probe"
)

func TestMPLSTraceExposedByDefault(t *testing.T) {
	opt := normalizedOpt(t, Options{MaxHops: 1, Queries: 1})
	target := normalizeIP(net.ParseIP("8.8.8.8"))
	router := normalizeIP(net.ParseIP("192.0.2.1"))
	stack := []engine.MPLSStackEntry{{Label: 100048, TC: 2, S: true, TTL: 4}}
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		return probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true, MPLS: stack}
	}}

	res := traceOneTarget(context.Background(), "t", target, engine.FamilyV4, opt, fake, make(chan struct{}, 1), nil, nil, time.Now())
	got := res.Hops[0].Probes[0].MPLS
	want := []MPLSStackEntry{{Label: 100048, TC: 2, S: true, TTL: 4}}
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("trace labels = %+v, want %+v", got, want)
	}
	stack[0].Label = 1
	if res.Hops[0].Probes[0].MPLS[0].Label != 100048 {
		t.Fatal("public MPLS aliases internal result slice")
	}
}

func TestFormatTraceMPLS(t *testing.T) {
	ip := func(s string) net.IP { return normalizeIP(net.ParseIP(s)) }
	stackA := []MPLSStackEntry{{Label: 100048, TC: 2, S: false, TTL: 1}, {Label: 100016, TC: 0, S: true, TTL: 2}}
	stackB := []MPLSStackEntry{{Label: 42, TC: 7, S: true, TTL: 9}}
	r := &TraceResult{
		Target: "example.com", Addr: ip("8.8.8.8"), Protocol: ProtocolICMP, MaxHops: 3, Queries: 2,
		Hops: []Hop{
			{TTL: 1, Probes: []Probe{
				{Addr: ip("192.0.2.1"), RTT: time.Millisecond, Status: StatusHop, MPLS: stackA},
				{Addr: ip("192.0.2.1"), RTT: 2 * time.Millisecond, Status: StatusHop, MPLS: stackA},
			}},
			{TTL: 2, Probes: []Probe{
				{Addr: ip("198.51.100.1"), RTT: 3 * time.Millisecond, Status: StatusHop, MPLS: stackA},
				{Addr: ip("198.51.100.2"), RTT: 4 * time.Millisecond, Status: StatusHop, MPLS: stackB},
			}},
		},
	}
	var buf bytes.Buffer
	FormatTrace(&buf, r)
	out := buf.String()
	if !strings.Contains(out, " 1  192.0.2.1  1.000 ms  2.000 ms\n   [MPLS: 192.0.2.1 Label=100048 TC=2 S=0 TTL=1, Label=100016 TC=0 S=1 TTL=2]\n") {
		t.Fatalf("single-stack MPLS output:\n%s", out)
	}
	if !strings.Contains(out, "   [MPLS: 198.51.100.1 Label=100048 TC=2 S=0 TTL=1, Label=100016 TC=0 S=1 TTL=2]\n") ||
		!strings.Contains(out, "   [MPLS: 198.51.100.2 Label=42 TC=7 S=1 TTL=9]\n") {
		t.Fatalf("multi-stack MPLS output:\n%s", out)
	}
	// No labels => no MPLS lines.
	plain := &TraceResult{Target: "t", Hops: []Hop{{TTL: 1, Probes: []Probe{{Status: StatusTimeout}}}}}
	buf.Reset()
	FormatTrace(&buf, plain)
	if strings.Contains(buf.String(), "MPLS") {
		t.Fatalf("unexpected MPLS line: %q", buf.String())
	}
}

func TestFormatMTRMPLS(t *testing.T) {
	r := &MTRReport{
		Target: "8.8.8.8", Addr: normalizeIP(net.ParseIP("8.8.8.8")), Protocol: ProtocolICMP, Cycles: 2,
		Hops: []HopStats{
			{TTL: 1, Hosts: []string{"192.0.2.1"}, Sent: 2, Recv: 2,
				MPLS: map[string][]MPLSStackEntry{
					"192.0.2.1": {{Label: 100048, TC: 2, S: true, TTL: 4}},
				}},
			{TTL: 2, Hosts: []string{"203.0.113.9"}, Sent: 2, Recv: 2},
		},
	}
	out := FormatMTRString(r)
	if !strings.Contains(out, "     [MPLS: 192.0.2.1 Label=100048 TC=2 S=1 TTL=4]\n") {
		t.Fatalf("MTR MPLS output:\n%s", out)
	}
	if strings.Contains(out, "MPLS 203.0.113.9") {
		t.Fatalf("unexpected MPLS for hop without labels:\n%s", out)
	}
}

func TestConvertMTRReportMPLSAndDeepCopy(t *testing.T) {
	rep := mtr.Report{
		Cycles: 1,
		Hops: []mtr.HopStats{{
			TTL: 1, Hosts: []string{"192.0.2.1"}, Hostnames: map[string]string{},
			MPLS: map[string][]engine.MPLSStackEntry{
				"192.0.2.1": {{Label: 100048, TC: 2, S: true, TTL: 4}},
			},
		}},
	}
	pub := convertMTRReport(rep, "t", nil, ProtocolICMP, nil)
	got := pub.Hops[0].MPLS["192.0.2.1"]
	if len(got) != 1 || got[0].Label != 100048 || got[0].TC != 2 || !got[0].S || got[0].TTL != 4 {
		t.Fatalf("converted MPLS = %+v", got)
	}
	// Conversion must deep-copy the internal slices.
	got[0].Label = 1
	if rep.Hops[0].MPLS["192.0.2.1"][0].Label != 100048 {
		t.Fatal("public MPLS aliases internal report")
	}
}

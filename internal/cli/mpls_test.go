package cli

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wukgdu/followit"
)

func usageString(fn func(io.Writer)) string {
	var b bytes.Buffer
	fn(&b)
	return b.String()
}

func TestShowMPLSFlag(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		show bool
	}{
		{"trace default", []string{"8.8.8.8"}, false},
		{"trace enabled", []string{"--show-mpls", "8.8.8.8"}, true},
	} {
		cfg, help, err := parseTraceArgs(tc.args)
		if err != nil || help {
			t.Fatalf("%s: help=%v err=%v", tc.name, help, err)
		}
		if cfg.showMPLS != tc.show {
			t.Fatalf("%s: showMPLS=%v, want %v", tc.name, cfg.showMPLS, tc.show)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		show bool
	}{
		{"mtr default", []string{"--report", "8.8.8.8"}, false},
		{"mtr enabled", []string{"--report", "--show-mpls", "8.8.8.8"}, true},
	} {
		var buf bytes.Buffer
		cfg, help, err := parseMTRArgs(tc.args, strings.NewReader(""), &buf)
		if err != nil || help {
			t.Fatalf("%s: help=%v err=%v", tc.name, help, err)
		}
		if cfg.showMPLS != tc.show {
			t.Fatalf("%s: showMPLS=%v, want %v", tc.name, cfg.showMPLS, tc.show)
		}
	}

	traceUsage, mtrUsage, pingUsage := usageString(usageTrace), usageString(usageMTR), usageString(usagePing)
	if !strings.Contains(traceUsage, "--show-mpls") || !strings.Contains(mtrUsage, "--show-mpls") {
		t.Fatalf("trace/MTR usage missing --show-mpls")
	}
	if strings.Contains(pingUsage, "--show-mpls") {
		t.Fatalf("ping usage should not list --show-mpls")
	}
	if _, _, err := parsePingArgs([]string{"--show-mpls", "8.8.8.8"}); err == nil {
		t.Fatal("ping accepted --show-mpls")
	}
}

func TestCLIMPLSDisplayToggleOnlyAffectsOutput(t *testing.T) {
	stack := []followit.MPLSStackEntry{{Label: 100048, TC: 2, S: true, TTL: 4}}
	res := &followit.TraceResult{
		Target: "t", Addr: net.ParseIP("8.8.8.8"), Protocol: followit.ProtocolICMP,
		Hops: []followit.Hop{{TTL: 1, Probes: []followit.Probe{{
			Status: followit.StatusHop, Addr: net.ParseIP("192.0.2.1"), RTT: time.Millisecond, MPLS: stack,
		}}}},
	}
	shown := traceResultForDisplay(res, true)
	if shown != res || len(shown.Hops[0].Probes[0].MPLS) != 1 {
		t.Fatalf("show=true should keep result and MPLS: %+v", shown)
	}
	hidden := traceResultForDisplay(res, false)
	if hidden == res || hidden.Hops[0].Probes[0].MPLS != nil {
		t.Fatalf("show=false should return a copy without MPLS: %+v", hidden)
	}
	if len(res.Hops[0].Probes[0].MPLS) != 1 {
		t.Fatal("display filtering mutated library result")
	}
	hopHidden := traceHopForDisplay(res.Hops[0], false)
	if hopHidden.Probes[0].MPLS != nil || len(res.Hops[0].Probes[0].MPLS) != 1 {
		t.Fatalf("hop display filtering wrong: hidden=%+v original=%+v", hopHidden, res.Hops[0])
	}

	var plain, shownOut bytes.Buffer
	formatForDisplay := func(show bool) string {
		var buf bytes.Buffer
		followit.FormatTrace(&buf, traceResultForDisplay(res, show))
		return buf.String()
	}
	plain.WriteString(formatForDisplay(false))
	shownOut.WriteString(formatForDisplay(true))
	if strings.Contains(plain.String(), "MPLS") {
		t.Fatalf("show=false output still contains MPLS:\n%s", plain.String())
	}
	if !strings.Contains(shownOut.String(), "[MPLS: 192.0.2.1 Label=100048 TC=2 S=1 TTL=4]") {
		t.Fatalf("show=true output missing MPLS:\n%s", shownOut.String())
	}

	report := &followit.MTRReport{
		Target: "8.8.8.8", Addr: net.ParseIP("8.8.8.8"), Protocol: followit.ProtocolICMP,
		Hops: []followit.HopStats{{
			TTL: 1, Hosts: []string{"192.0.2.1"}, Sent: 1, Recv: 1,
			MPLS: map[string][]followit.MPLSStackEntry{"192.0.2.1": stack},
		}},
	}
	hiddenReport := mtrReportForDisplay(report, false)
	if hiddenReport == report || hiddenReport.Hops[0].MPLS != nil || len(report.Hops[0].MPLS) != 1 {
		t.Fatalf("MTR display filtering wrong: hidden=%+v original=%+v", hiddenReport.Hops[0], report.Hops[0])
	}
	if kept := mtrReportForDisplay(report, true); kept != report || len(kept.Hops[0].MPLS) != 1 {
		t.Fatalf("MTR show=true should keep report: %+v", kept.Hops[0])
	}
}

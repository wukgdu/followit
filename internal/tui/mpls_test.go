package tui

import (
	"net"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wukgdu/followit"
)

func TestTUITogglesMPLSAtRuntime(t *testing.T) {
	stack := []followit.MPLSStackEntry{{Label: 100048, TC: 2, S: true, TTL: 3}}
	ip := net.ParseIP("192.0.2.1")

	// Trace TUI: m toggles MPLS selected-hop detail on and off.
	traceEvents := make(chan followit.Event, 1)
	tm := newTraceModel("example.com", followit.Options{MaxHops: 1, Queries: 1}, traceEvents)
	tm.Update(keyMsg('m', 0, "m")) // enable
	tm.Update(traceEventMsg{ev: followit.Event{Type: followit.EventProbe, TTL: 1, Query: 0,
		Probe: &followit.Probe{Status: followit.StatusHop, Addr: ip, RTT: time.Millisecond, MPLS: stack}}})
	if view := tm.viewString(); !strings.Contains(view, "[MPLS: 192.0.2.1 Label=100048 TC=2 S=1 TTL=3]") {
		t.Fatalf("trace TUI m did not enable MPLS:\n%s", view)
	}
	tm.Update(keyMsg('m', 0, "m"))
	if view := tm.viewString(); strings.Contains(view, "MPLS:") {
		t.Fatalf("trace TUI second m did not hide MPLS:\n%s", view)
	}
	if !strings.Contains(tm.viewString(), "m MPLS") {
		t.Fatalf("trace TUI footer missing m MPLS hint:\n%s", tm.viewString())
	}

	// MTR TUI: m toggles MPLS selected-hop detail and respects initial --show-mpls.
	mm, _, _, _, _ := newTestModel(false)
	mm.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	mm.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: &followit.MTRReport{
		Target: "8.8.8.8", Addr: net.ParseIP("8.8.8.8"), Protocol: followit.ProtocolICMP, Cycles: 1,
		Hops: []followit.HopStats{{
			TTL: 1, Hosts: []string{"192.0.2.1"}, Sent: 1, Recv: 1,
			MPLS: map[string][]followit.MPLSStackEntry{"192.0.2.1": stack},
		}},
	}}})
	if view := mm.viewString(); strings.Contains(view, "MPLS:") {
		t.Fatalf("MTR TUI unexpectedly showed MPLS before toggle:\n%s", view)
	}
	mm.Update(keyMsg('m', 0, "m"))
	if view := mm.viewString(); !strings.Contains(view, "[MPLS: 192.0.2.1 Label=100048 TC=2 S=1 TTL=3]") {
		t.Fatalf("MTR TUI m did not enable MPLS:\n%s", view)
	}
	mm.Update(keyMsg('m', 0, "m"))
	if view := mm.viewString(); strings.Contains(view, "MPLS:") {
		t.Fatalf("MTR TUI second m did not hide MPLS:\n%s", view)
	}
	if !strings.Contains(mm.viewString(), "m MPLS") {
		t.Fatalf("MTR TUI footer missing m MPLS hint:\n%s", mm.viewString())
	}
}

func TestTUIDetailShowsMPLS(t *testing.T) {
	row := traceHopRow{ttl: 1, cells: []traceCell{{state: traceCellDone, probe: followit.Probe{
		Status: followit.StatusHop,
		Addr:   []byte{192, 0, 2, 1},
		RTT:    1000000,
		MPLS:   []followit.MPLSStackEntry{{Label: 100048, TC: 2, S: true, TTL: 3}},
	}}}}
	lines := traceDetailLines(row, false, 120, true)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "TTL 1 probes: #1 192.0.2.1 1.000 ms") ||
		!strings.Contains(joined, "\n[MPLS: 192.0.2.1 Label=100048 TC=2 S=1 TTL=3]") {
		t.Fatalf("trace detail missing MPLS line: %v", lines)
	}
	if strings.Contains(joined, "1.000 ms [MPLS") {
		t.Fatalf("trace detail MPLS should be on its own line: %v", lines)
	}
	if hidden := traceDetailLines(row, false, 120, false); strings.Contains(strings.Join(hidden, "\n"), "MPLS") {
		t.Fatalf("trace detail should hide MPLS: %v", hidden)
	}
	mtrLines := hopDetailLines(followit.HopStats{
		TTL: 1, Hosts: []string{"192.0.2.1"},
		MPLS: map[string][]followit.MPLSStackEntry{"192.0.2.1": {{Label: 42, TC: 0, S: true, TTL: 9}}},
	}, false, 120, true)
	if !strings.Contains(strings.Join(mtrLines, "\n"), "[MPLS: 192.0.2.1 Label=42 TC=0 S=1 TTL=9]") {
		t.Fatalf("MTR detail missing MPLS: %v", mtrLines)
	}
	if hidden := hopDetailLines(followit.HopStats{
		TTL: 1, Hosts: []string{"192.0.2.1"},
		MPLS: map[string][]followit.MPLSStackEntry{"192.0.2.1": {{Label: 42, TC: 0, S: true, TTL: 9}}},
	}, false, 120, false); strings.Contains(strings.Join(hidden, "\n"), "MPLS") {
		t.Fatalf("MTR detail should hide MPLS: %v", hidden)
	}
}

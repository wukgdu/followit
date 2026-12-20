package tui

import (
	"strings"
	"testing"

	"github.com/wukgdu/followit"
)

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

package mtr

import (
	"net"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

func TestHopAccumulatorMPLSDeepCopy(t *testing.T) {
	acc := NewHopAccumulator(2)
	router := net.ParseIP("192.0.2.1")
	stack := []engine.MPLSStackEntry{{Label: 100048, TC: 0, S: false, TTL: 1}, {Label: 100016, TC: 1, S: true, TTL: 2}}
	acc.Add(probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true, MPLS: stack})
	st := acc.Snapshot()
	if len(st.MPLS) != 1 || len(st.MPLS["192.0.2.1"]) != 2 {
		t.Fatalf("snapshot MPLS = %+v", st.MPLS)
	}
	stack[0].Label = 1
	st.MPLS["192.0.2.1"][1].Label = 2
	st2 := acc.Snapshot()
	if st2.MPLS["192.0.2.1"][0].Label != 100048 || st2.MPLS["192.0.2.1"][1].Label != 100016 {
		t.Fatalf("snapshot MPLS aliased: %+v", st2.MPLS)
	}
	// A later probe replaces the responder's stack.
	acc.Add(probe.Result{Outcome: probe.OutcomeHop, Addr: router, RTT: time.Millisecond, Sent: true,
		MPLS: []engine.MPLSStackEntry{{Label: 42, TC: 3, S: true, TTL: 5}}})
	st3 := acc.Snapshot()
	if len(st3.MPLS["192.0.2.1"]) != 1 || st3.MPLS["192.0.2.1"][0].Label != 42 {
		t.Fatalf("updated MPLS = %+v", st3.MPLS)
	}
}

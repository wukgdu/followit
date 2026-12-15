package mtr

import (
	"math"
	"net"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/probe"
)

func TestHopAccumulatorBasicStats(t *testing.T) {
	acc := NewHopAccumulator(3)
	// Unsent results are ignored entirely.
	acc.Add(probe.Result{Outcome: probe.OutcomeError, Sent: false, Err: net.ErrClosed})
	if st := acc.Snapshot(); st.Sent != 0 || st.Recv != 0 || st.LossPct != 0 || st.Hosts == nil {
		t.Fatalf("zero snapshot = %+v", st)
	}
	ip1 := net.ParseIP("10.0.0.1")
	ip2 := net.ParseIP("10.0.0.2")
	acc.Add(probe.Result{Outcome: probe.OutcomeHop, Addr: ip1, RTT: 10 * time.Millisecond, Sent: true})
	acc.Add(probe.Result{Outcome: probe.OutcomeHop, Addr: ip2, RTT: 20 * time.Millisecond, Sent: true})
	acc.Add(probe.Result{Outcome: probe.OutcomeHop, Addr: ip1, RTT: 30 * time.Millisecond, Sent: true})
	acc.Add(probe.Result{Outcome: probe.OutcomeTimeout, Sent: true})
	st := acc.Snapshot()
	if st.TTL != 3 || st.Sent != 4 || st.Recv != 3 {
		t.Fatalf("counts = %+v", st)
	}
	if st.LossPct != 25 {
		t.Fatalf("loss = %v", st.LossPct)
	}
	if len(st.Hosts) != 2 || st.Hosts[0] != "10.0.0.1" || st.Hosts[1] != "10.0.0.2" {
		t.Fatalf("hosts = %v", st.Hosts)
	}
	if st.Last != 30*time.Millisecond || st.Best != 10*time.Millisecond || st.Worst != 30*time.Millisecond {
		t.Fatalf("last/best/worst = %v/%v/%v", st.Last, st.Best, st.Worst)
	}
	if st.Avg != 20*time.Millisecond {
		t.Fatalf("avg = %v", st.Avg)
	}
	wantStd := time.Duration(math.Sqrt(200.0/3.0) * float64(time.Millisecond))
	if diff := st.StDev - wantStd; diff < -time.Microsecond || diff > time.Microsecond {
		t.Fatalf("stdev = %v, want ~%v", st.StDev, wantStd)
	}
	// Returned slices/maps are independent copies.
	st.Hosts[0] = "mutated"
	st.Hostnames["x"] = "y"
	st2 := acc.Snapshot()
	if st2.Hosts[0] != "10.0.0.1" || len(st2.Hostnames) != 0 {
		t.Fatalf("snapshot alias leaked: %+v", st2)
	}
}

func TestHopAccumulatorResponseKindsAndZeroRTT(t *testing.T) {
	acc := NewHopAccumulator(1)
	ip := net.ParseIP("192.0.2.1")
	// Error and timeout probes count as Sent but not Recv. Response outcomes
	// without an address are also not counted as received.
	acc.Add(probe.Result{Outcome: probe.OutcomeError, Err: net.ErrClosed, Sent: true})
	acc.Add(probe.Result{Outcome: probe.OutcomeTimeout, Sent: true})
	acc.Add(probe.Result{Outcome: probe.OutcomeHop, Sent: true})
	acc.Add(probe.Result{Outcome: probe.OutcomeDestination, Addr: ip, RTT: 0, Sent: true})
	st := acc.Snapshot()
	if st.Sent != 4 || st.Recv != 1 || st.LossPct != 75 {
		t.Fatalf("counts = %+v", st)
	}
	if st.Best != 0 || st.Worst != 0 || st.Avg != 0 || st.StDev != 0 || st.Last != 0 {
		t.Fatalf("zero RTT stats = %+v", st)
	}
	// Best uses an explicit validity flag, so a zero RTT remains best even
	// after a later non-zero sample.
	acc.Add(probe.Result{Outcome: probe.OutcomeUnreachable, Addr: ip, RTT: 5 * time.Millisecond, Sent: true})
	st = acc.Snapshot()
	if st.Recv != 2 || st.Best != 0 || st.Worst != 5*time.Millisecond || st.Last != 5*time.Millisecond {
		t.Fatalf("best validity = %+v", st)
	}
	// Negative RTT is clamped to zero.
	acc.Add(probe.Result{Outcome: probe.OutcomeHop, Addr: ip, RTT: -time.Second, Sent: true})
	st = acc.Snapshot()
	if st.Recv != 3 || st.Last != 0 || st.Best != 0 || st.Worst != 5*time.Millisecond {
		t.Fatalf("negative RTT handling = %+v", st)
	}
}

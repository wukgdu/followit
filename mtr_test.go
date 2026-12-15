package followit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/mtr"
	"github.com/wukgdu/followit/internal/probe"
)

func TestConvertMTRReportDeepCopyAndHostnames(t *testing.T) {
	rep := mtr.Report{
		Cycles:   2,
		Started:  time.Unix(10, 0),
		Finished: time.Unix(20, 0),
		Hops: []mtr.HopStats{
			{
				TTL:       1,
				Hosts:     []string{"192.0.2.1"},
				Hostnames: map[string]string{"192.0.2.1": "internal"},
				Sent:      2, Recv: 2, LossPct: 0, Last: time.Millisecond, Avg: time.Millisecond,
				Best: time.Millisecond, Worst: time.Millisecond,
			},
			{TTL: 2, Hosts: nil, Hostnames: nil, Sent: 2, Recv: 0, LossPct: 100},
		},
	}
	nr := newTestNames(context.Background(), func(ctx context.Context, addr string) ([]string, error) {
		return []string{"router.example."}, nil
	}, time.Second)
	defer nr.Close()
	nr.names["192.0.2.1"] = "router.example"
	pub := convertMTRReport(rep, "example.net", normalizeIP([]byte{192, 0, 2, 9}), ProtocolUDP, nr)
	if pub.Target != "example.net" || pub.Addr.String() != "192.0.2.9" || pub.Protocol != ProtocolUDP ||
		pub.Cycles != 2 || pub.Started != rep.Started || pub.Finished != rep.Finished || len(pub.Hops) != 2 {
		t.Fatalf("converted report = %+v", pub)
	}
	if pub.Hops[0].Hostnames["192.0.2.1"] != "router.example" || len(pub.Hops[0].Hosts) != 1 || pub.Hops[0].Sent != 2 {
		t.Fatalf("hop0 = %+v", pub.Hops[0])
	}
	if pub.Hops[1].Hosts == nil || len(pub.Hops[1].Hosts) != 0 || pub.Hops[1].Hostnames == nil {
		t.Fatalf("hop1 empty collections = %+v", pub.Hops[1])
	}
	// Mutating the public copy must not touch the internal report.
	pub.Hops[0].Hosts[0] = "mutated"
	pub.Hops[0].Hostnames["192.0.2.1"] = "mutated"
	if rep.Hops[0].Hosts[0] != "192.0.2.1" || rep.Hops[0].Hostnames["192.0.2.1"] != "internal" {
		t.Fatal("conversion aliased internal slices/maps")
	}
	// Nil resolver still produces independent copies and empty hostname map.
	pub2 := convertMTRReport(rep, "t", nil, ProtocolICMP, nil)
	if pub2.Hops[0].Hostnames["192.0.2.1"] != "internal" {
		t.Fatalf("hostnames not copied: %+v", pub2.Hops[0])
	}
	// nil Hostnames source entries are skipped.
	rep2 := mtr.Report{Hops: []mtr.HopStats{{TTL: 1, Hosts: []string{"1.1.1.1"}, Hostnames: map[string]string{"1.1.1.1": ""}}}}
	pub3 := convertMTRReport(rep2, "t", nil, ProtocolICMP, nil)
	if len(pub3.Hops[0].Hostnames) != 0 {
		t.Fatalf("empty hostname should be skipped: %+v", pub3.Hops[0].Hostnames)
	}
}

func TestCollectHostsAndErrorReport(t *testing.T) {
	rep := mtr.Report{Hops: []mtr.HopStats{
		{TTL: 1, Hosts: []string{"1.1.1.1", "2.2.2.2"}},
		{TTL: 2, Hosts: []string{"2.2.2.2", "3.3.3.3"}},
	}}
	hosts := collectHosts(rep)
	if len(hosts) != 3 || hosts[0] != "1.1.1.1" || hosts[1] != "2.2.2.2" || hosts[2] != "3.3.3.3" {
		t.Fatalf("collectHosts = %v", hosts)
	}
	if got := collectHosts(mtr.Report{}); len(got) != 0 {
		t.Fatalf("empty collectHosts = %v", got)
	}
	boom := errors.New("no address")
	started := time.Unix(100, 0)
	r := mtrErrorReport("bad", started, boom, ProtocolTCP)
	if r.Target != "bad" || r.Protocol != ProtocolTCP || !errors.Is(r.Err, boom) || r.Started != started || r.Finished.Before(started) || r.Hops == nil {
		t.Fatalf("mtrErrorReport = %+v", r)
	}
}

func TestMakeMTRProbeSemaphoreAndCancellation(t *testing.T) {
	target := normalizeIP([]byte{192, 0, 2, 7})
	gate := make(chan struct{})
	var active, maxActive atomic.Int32
	started := make(chan struct{}, 2)
	var recordedAddr atomic.Bool
	nr := newTestNames(context.Background(), func(ctx context.Context, addr string) ([]string, error) {
		return []string{"host.example."}, nil
	}, time.Second)
	defer nr.Close()
	fake := &fakeProber{fn: func(ctx context.Context, ttl int) probe.Result {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		active.Add(-1)
		if target.Equal(netIPFromBytes()) {
			recordedAddr.Store(true)
		}
		return probe.Result{Outcome: probe.OutcomeHop, Addr: target, RTT: time.Millisecond, Sent: true}
	}}
	sem := make(chan struct{}, 1)
	fn := makeMTRProbe(fake, sem, target, engine.FamilyV4, nr)
	var wg sync.WaitGroup
	results := make([]probe.Result, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = fn(context.Background(), 1)
		}(i)
	}
	<-started
	time.Sleep(20 * time.Millisecond)
	if maxActive.Load() > 1 {
		t.Fatalf("semaphore not enforced: max active = %d", maxActive.Load())
	}
	close(gate)
	wg.Wait()
	if maxActive.Load() > 1 {
		t.Fatalf("max active = %d", maxActive.Load())
	}
	for _, res := range results {
		if res.Outcome != probe.OutcomeHop || !res.Sent || res.Addr == nil {
			t.Fatalf("result = %+v", res)
		}
	}
	// Triggered lookup is asynchronous; wait for the name to land.
	nr.WaitFor(context.Background(), []string{target.String()})
	if nr.NameString(target.String()) != "host.example" {
		t.Fatalf("rDNS not triggered by probe wrapper")
	}
	// Canceled context: semaphore acquisition fails without invoking prober.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := fn(ctx, 1)
	if res.Outcome != probe.OutcomeError || !errors.Is(res.Err, context.Canceled) || res.Sent {
		t.Fatalf("canceled makeMTRProbe result = %+v", res)
	}
}

func netIPFromBytes() []byte { return []byte{192, 0, 2, 7} }

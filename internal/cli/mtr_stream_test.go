package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/wukgdu/followit"
)

func testMTRStreamReport(name string) *followit.MTRReport {
	return &followit.MTRReport{
		Target: name, Protocol: followit.ProtocolICMP, Cycles: 1,
		Hops: []followit.HopStats{{TTL: 1, Hosts: []string{"192.0.2.1"}, Sent: 1, Recv: 1}},
	}
}

func TestWriteMTRStreamPrintsNewCycleOneAfterPathGrowth(t *testing.T) {
	ch := make(chan *followit.MTRSnapshot, 4)
	ch <- &followit.MTRSnapshot{Cycle: 1, Report: testMTRStreamReport("old-path")}
	// Path growth resets cycle numbering to 1; this new cycle must still print.
	ch <- &followit.MTRSnapshot{Cycle: 1, Report: testMTRStreamReport("new-path")}
	// Final Done snapshot duplicates the last cycle and must be suppressed.
	ch <- &followit.MTRSnapshot{Cycle: 1, Report: testMTRStreamReport("duplicate-final"), Done: true}
	close(ch)

	var out bytes.Buffer
	if err := writeMTRStream(&out, ch, false); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "followit mtr  old-path") || !strings.Contains(got, "followit mtr  new-path") {
		t.Fatalf("stream missing a cycle report:\n%s", got)
	}
	if strings.Contains(got, "duplicate-final") {
		t.Fatalf("stream printed duplicate Done report:\n%s", got)
	}
	if n := strings.Count(got, "followit mtr  "); n != 2 {
		t.Fatalf("stream printed %d reports, want 2:\n%s", n, got)
	}
}

func TestWriteMTRStreamRediscoveringStatus(t *testing.T) {
	ch := make(chan *followit.MTRSnapshot, 3)
	ch <- &followit.MTRSnapshot{Cycle: 1, Report: testMTRStreamReport("before")}
	ch <- &followit.MTRSnapshot{Cycle: 1, Rediscovering: true}
	ch <- &followit.MTRSnapshot{Cycle: 1, Report: testMTRStreamReport("after")}
	close(ch)
	var out bytes.Buffer
	if err := writeMTRStream(&out, ch, false); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "Rediscovering path after destination loss...") ||
		!strings.Contains(got, "followit mtr  before") || !strings.Contains(got, "followit mtr  after") {
		t.Fatalf("rediscovering stream output:\n%s", got)
	}
	if n := strings.Count(got, "followit mtr  "); n != 2 {
		t.Fatalf("reports after rediscovering = %d, want 2:\n%s", n, got)
	}
}

func TestWriteMTRStreamDoneOnlyAndErrors(t *testing.T) {
	ch := make(chan *followit.MTRSnapshot, 1)
	ch <- &followit.MTRSnapshot{Cycle: 1, Report: testMTRStreamReport("done-only"), Done: true}
	close(ch)
	var out bytes.Buffer
	if err := writeMTRStream(&out, ch, false); err != nil || !strings.Contains(out.String(), "followit mtr  done-only") {
		t.Fatalf("Done-only stream output=%q err=%v", out.String(), err)
	}

	boom := errors.New("boom")
	errCh := make(chan *followit.MTRSnapshot, 1)
	errCh <- &followit.MTRSnapshot{Done: true, Err: boom}
	close(errCh)
	if err := writeMTRStream(&bytes.Buffer{}, errCh, false); !errors.Is(err, boom) {
		t.Fatalf("Done error = %v, want boom", err)
	}
	cancelCh := make(chan *followit.MTRSnapshot, 1)
	cancelCh <- &followit.MTRSnapshot{Done: true, Err: context.Canceled}
	close(cancelCh)
	if err := writeMTRStream(&bytes.Buffer{}, cancelCh, false); err != nil {
		t.Fatalf("canceled Done returned error: %v", err)
	}
}

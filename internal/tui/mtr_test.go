package tui

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wukgdu/followit"
)

func keyMsg(code rune, mod tea.KeyMod, text string) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: code, Mod: mod, Text: text}
}

func isQuitCmd(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	msg := cmd()
	_, ok := msg.(tea.QuitMsg)
	return ok
}

func sampleReport() *followit.MTRReport {
	addr := append([]byte(nil), 8, 8, 8, 8)
	return &followit.MTRReport{
		Target:   "dns.google",
		Addr:     addr,
		Protocol: followit.ProtocolICMP,
		Cycles:   2,
		Hops: []followit.HopStats{
			{
				TTL: 1, Hosts: []string{"192.0.2.1"},
				Hostnames: map[string]string{"192.0.2.1": "router.example"},
				Sent:      2, Recv: 2, LossPct: 0, Avg: 1000000, Best: 1000000, Worst: 1000000, Last: 1000000,
			},
		},
	}
}

func ecmpReport() *followit.MTRReport {
	addr := append([]byte(nil), 8, 8, 8, 8)
	return &followit.MTRReport{
		Target:   "dns.google",
		Addr:     addr,
		Protocol: followit.ProtocolICMP,
		Cycles:   1,
		Hops: []followit.HopStats{
			{
				TTL: 1, Hosts: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"},
				Hostnames: map[string]string{"10.0.0.1": "r1.example", "10.0.0.2": "r2.example"},
				Sent:      3, Recv: 3,
			},
			{
				TTL: 2, Hosts: []string{"10.0.1.1"},
				Hostnames: map[string]string{},
				Sent:      3, Recv: 3,
			},
			{
				TTL: 3, Hosts: []string{}, Hostnames: map[string]string{},
				Sent: 3, Recv: 0, LossPct: 100,
			},
		},
	}
}

func newTestModel(rdns bool) (*model, chan *followit.MTRSnapshot, *int32, *int32, *int32) {
	snaps := make(chan *followit.MTRSnapshot, 4)
	m := newModel("dns.google", rdns, snaps)
	var pauses, resumes, resets int32
	m.onPause = func() { atomic.AddInt32(&pauses, 1) }
	m.onResume = func() { atomic.AddInt32(&resumes, 1) }
	m.onReset = func() { atomic.AddInt32(&resets, 1) }
	return m, snaps, &pauses, &resumes, &resets
}

func TestModelSnapshotsKeysAndHostnameToggle(t *testing.T) {
	m, snaps, pauses, resumes, resets := newTestModel(true)
	if !strings.Contains(m.titleLine(), "dns.google") || !strings.Contains(m.titleLine(), "state: running") {
		t.Fatalf("initial title = %q", m.titleLine())
	}
	if !strings.Contains(m.viewString(), "Waiting for first cycle") {
		t.Fatalf("initial view = %q", m.viewString())
	}
	cmd := waitForSnapshot(snaps, m.stop)
	snaps <- &followit.MTRSnapshot{Target: "dns.google", Cycle: 1, Report: sampleReport()}
	msg := cmd()
	snapMsg, ok := msg.(snapshotMsg)
	if !ok || snapMsg.snap == nil {
		t.Fatalf("waitForSnapshot msg = %#v", msg)
	}
	nextModel, nextCmd := m.Update(snapMsg)
	if nextModel != m || nextCmd == nil {
		t.Fatal("snapshot update should schedule next wait")
	}
	if m.cycle != 1 || m.report == nil || !strings.Contains(m.titleLine(), "cycles: 1") {
		t.Fatalf("state after snapshot: cycle=%d title=%q", m.cycle, m.titleLine())
	}
	view := m.viewString()
	if !strings.Contains(view, "router.example") || !strings.Contains(view, "Loss%") || !strings.Contains(view, "8.8.8.8") {
		t.Fatalf("view missing table content:\n%s", view)
	}
	// n toggles between hostname and IP when rDNS is enabled.
	m.Update(keyMsg('n', 0, "n"))
	if m.showHostname {
		t.Fatal("n did not disable hostnames")
	}
	if strings.Contains(m.viewString(), "router.example") {
		t.Fatalf("hostname still shown after toggle:\n%s", m.viewString())
	}
	if !strings.Contains(m.viewString(), "192.0.2.1") {
		t.Fatalf("IP hidden after toggle:\n%s", m.viewString())
	}
	m.Update(keyMsg('n', 0, "n"))
	if !m.showHostname || !strings.Contains(m.viewString(), "router.example") {
		t.Fatal("second n did not restore hostnames")
	}
	// p pauses, space resumes.
	m.Update(keyMsg('p', 0, "p"))
	if !m.paused || atomic.LoadInt32(pauses) != 1 || !strings.Contains(m.titleLine(), "state: paused") {
		t.Fatalf("pause failed: paused=%v pauses=%d", m.paused, atomic.LoadInt32(pauses))
	}
	m.Update(keyMsg(tea.KeySpace, 0, " "))
	if m.paused || atomic.LoadInt32(resumes) != 1 {
		t.Fatalf("space resume failed: paused=%v resumes=%d", m.paused, atomic.LoadInt32(resumes))
	}
	// r clears stats and fires reset; paused state is preserved.
	m.Update(keyMsg('p', 0, "p"))
	m.Update(keyMsg('r', 0, "r"))
	if m.report != nil || m.cycle != 0 || m.selected != 0 || atomic.LoadInt32(resets) != 1 || !m.paused {
		t.Fatalf("reset failed: report=%v cycle=%d selected=%d resets=%d paused=%v", m.report, m.cycle, m.selected, atomic.LoadInt32(resets), m.paused)
	}
	if !strings.Contains(m.viewString(), "Paused before first cycle") {
		t.Fatalf("paused reset view = %q", m.viewString())
	}
	// q shuts down and returns tea.Quit.
	_, quitCmd := m.Update(keyMsg('q', 0, "q"))
	if !isQuitCmd(quitCmd) {
		t.Fatal("q did not return tea.Quit")
	}
	select {
	case <-m.stop:
	default:
		t.Fatal("q did not close stop channel")
	}
}

func TestModelCtrlCAndDisabledRDNS(t *testing.T) {
	m, _, _, _, _ := newTestModel(false)
	if m.showHostname || !strings.Contains(m.viewString(), "rDNS off") {
		t.Fatalf("rdns-off initial state wrong: show=%v view=%q", m.showHostname, m.viewString())
	}
	m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: sampleReport()}})
	if strings.Contains(m.viewString(), "router.example") {
		t.Fatal("hostname shown while rDNS disabled")
	}
	m.Update(keyMsg('n', 0, "n"))
	if m.showHostname {
		t.Fatal("n toggled hostname while rDNS disabled")
	}
	// ctrl+c path.
	_, cmd := m.Update(keyMsg('c', tea.ModCtrl, ""))
	if !isQuitCmd(cmd) {
		t.Fatal("ctrl+c did not quit")
	}

	m2, _, _, _, _ := newTestModel(true)
	_, cmd2 := m2.Update(keyMsg('c', tea.ModCtrl, ""))
	if !isQuitCmd(cmd2) {
		t.Fatal("ctrl+c did not quit for rdns model")
	}
}

func TestModelDoneErrorsAndStreamClosed(t *testing.T) {
	m, _, _, _, _ := newTestModel(false)
	// Normal completion stays open so the user can inspect the final table.
	_, cmd := m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 2, Report: sampleReport(), Done: true}})
	if cmd != nil || !m.done || m.finalErr != nil || !strings.Contains(m.viewString(), "Completed cycles") {
		t.Fatalf("normal done: cmd=%v done=%v finalErr=%v view=%q", cmd, m.done, m.finalErr, m.viewString())
	}
	// Context cancellation counts as normal termination.
	m2, _, _, _, _ := newTestModel(false)
	_, cmd = m2.Update(snapshotMsg{snap: &followit.MTRSnapshot{Done: true, Err: context.Canceled}})
	if cmd != nil || m2.finalErr != nil || !strings.Contains(m2.viewString(), "Session ended") {
		t.Fatal("context canceled done handling wrong")
	}
	// DeadlineExceeded is also treated as cancellation.
	m2b, _, _, _, _ := newTestModel(false)
	_, cmd = m2b.Update(snapshotMsg{snap: &followit.MTRSnapshot{Done: true, Err: context.DeadlineExceeded}})
	if cmd != nil || m2b.finalErr != nil {
		t.Fatal("deadline done handling wrong")
	}
	// Real errors quit the program and are exposed via finalErr.
	m3, _, _, _, _ := newTestModel(false)
	boom := errors.New("stream broke")
	_, cmd = m3.Update(snapshotMsg{snap: &followit.MTRSnapshot{Done: true, Err: boom}})
	if !isQuitCmd(cmd) || !errors.Is(m3.finalErr, boom) {
		t.Fatalf("error done: quit=%v finalErr=%v", isQuitCmd(cmd), m3.finalErr)
	}
	// Rediscovery status snapshots update the TUI status without replacing stats.
	mr, _, _, _, _ := newTestModel(true)
	mr.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	mr.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: sampleReport()}})
	reportBefore := mr.report
	mr.Update(snapshotMsg{snap: &followit.MTRSnapshot{Rediscovering: true}})
	if !mr.rediscovering || mr.report != reportBefore || !strings.Contains(mr.viewString(), "Rediscovering path") {
		t.Fatalf("rediscovering status not shown: rediscovering=%v report=%p view=%q", mr.rediscovering, mr.report, mr.viewString())
	}
	mr.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: sampleReport()}})
	if mr.rediscovering || strings.Contains(mr.viewString(), "Rediscovering path") {
		t.Fatalf("rediscovering status not cleared: %q", mr.viewString())
	}
	// After the session is done, pause/reset controls are disabled because the
	// monitor control channel is already closed.
	md, _, _, _, resets := newTestModel(true)
	md.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	md.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 2, Report: sampleReport(), Done: true}})
	doneReportBefore := md.report
	cycleBefore := md.cycle
	md.Update(keyMsg('p', 0, "p"))
	md.Update(keyMsg(tea.KeySpace, 0, " "))
	md.Update(keyMsg('r', 0, "r"))
	if md.paused || md.report != doneReportBefore || md.cycle != cycleBefore || atomic.LoadInt32(resets) != 0 {
		t.Fatalf("done model accepted pause/reset: paused=%v report=%p cycle=%d resets=%d",
			md.paused, md.report, md.cycle, atomic.LoadInt32(resets))
	}
	if !strings.Contains(md.titleLine(), "state: done") || strings.Contains(md.titleLine(), "state: paused") {
		t.Fatalf("done title changed: %q", md.titleLine())
	}
	// Nil snapshot is ignored but consumption continues with the next snapshot.
	m4, snaps4, _, _, _ := newTestModel(false)
	snaps4 <- &followit.MTRSnapshot{Cycle: 4, Report: sampleReport()}
	nm, c := m4.Update(snapshotMsg{snap: nil})
	if nm != m4 || c == nil {
		t.Fatal("nil snapshot should keep waiting for the next snapshot")
	}
	if _, ok := c().(snapshotMsg); !ok {
		t.Fatal("nil snapshot did not schedule the next snapshot")
	}
	if nm, c := m4.Update(streamClosedMsg{}); nm != m4 || c != nil {
		t.Fatal("streamClosedMsg should be ignored")
	}
	// Closed snapshot channel reports streamClosedMsg.
	closed := make(chan *followit.MTRSnapshot)
	close(closed)
	if _, ok := waitForSnapshot(closed, make(chan struct{}))().(streamClosedMsg); !ok {
		t.Fatal("closed channel did not produce streamClosedMsg")
	}
	// Stop channel unblocks waitForSnapshot.
	blocked := make(chan *followit.MTRSnapshot)
	stop := make(chan struct{})
	close(stop)
	if _, ok := waitForSnapshot(blocked, stop)().(streamClosedMsg); !ok {
		t.Fatal("stop did not unblock waitForSnapshot")
	}
	if m.Init() == nil {
		t.Fatal("Init should return a command")
	}
}

func TestModelViewSizingAndTruncation(t *testing.T) {
	m, _, _, _, _ := newTestModel(false)
	m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 3, Report: sampleReport()}})
	// Normal window size.
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	view := m.View()
	if !view.AltScreen || view.Content == "" {
		t.Fatalf("View = %+v", view)
	}
	// Tiny sizes must never panic and should respect bounds.
	for _, sz := range [][2]int{{0, 0}, {1, 1}, {5, 2}, {10, 3}, {20, 5}, {-3, -4}} {
		m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		s := m.viewString()
		lines := strings.Split(s, "\n")
		if sz[0] > 0 {
			for _, line := range lines {
				if len([]rune(line)) > sz[0] {
					t.Fatalf("line exceeds width %d: %q", sz[0], line)
				}
			}
		}
		if sz[1] > 0 && len(lines) > sz[1] {
			t.Fatalf("view has %d lines, exceeds height %d", len(lines), sz[1])
		}
		_ = m.View()
	}
	// Height 2 keeps title and footer.
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 2})
	lines := strings.Split(m.viewString(), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "followit mtr") || !strings.Contains(lines[1], "quit") {
		t.Fatalf("height=2 lines = %q", lines)
	}
	if got := truncateLine("hello", 0); got != "hello" {
		t.Fatalf("width 0 truncate = %q", got)
	}
	if got := truncateLine("hello", 1); got != "…" {
		t.Fatalf("width 1 truncate = %q", got)
	}
	if got := truncateLine("hello", 3); got != "he…" {
		t.Fatalf("width 3 truncate = %q", got)
	}
	if got := truncateLine("héllo", 5); got != "héllo" {
		t.Fatalf("runes not counted: %q", got)
	}
	if reportTable(nil, false, 0, -1) != "" || followit.FormatMTRString(nil) != "" {
		t.Fatal("reportTable nil should be empty")
	}
	if got := reportTable(sampleReport(), false, 0, -1); strings.Contains(got, "followit mtr") || strings.Contains(got, "dns.google") {
		t.Fatalf("reportTable should not include a title line: %q", got)
	}
}

func TestModelReportWithoutTitleLine(t *testing.T) {
	r := &followit.MTRReport{Target: "t", Protocol: followit.ProtocolICMP}
	if got := reportTable(r, true, 0, -1); got != "" && strings.Contains(got, "\n\n") {
		t.Fatalf("unexpected table for empty report: %q", got)
	}
}

func TestWriteFinalView(t *testing.T) {
	var out bytes.Buffer
	writeFinalView(&out, nil)
	if out.Len() != 0 {
		t.Fatalf("nil model wrote output: %q", out.String())
	}
	m, _, _, _, _ := newTestModel(true)
	writeFinalView(nil, m)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 2, Report: sampleReport(), Done: true}})
	wantView := m.viewString()
	out.Reset()
	writeFinalView(&out, m)
	if got := out.String(); got != wantView+"\n" {
		t.Fatalf("final view mismatch:\ngot:\n%s\nwant:\n%s\n", got, wantView+"\n")
	}
	for _, want := range []string{"followit mtr", "Loss%", "router.example", "Completed cycles", "q/ctrl+c quit"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("final view missing %q:\n%s", want, out.String())
		}
	}
	// After completion reset is ignored, so the final view keeps the completed table.
	m.Update(keyMsg('r', 0, "r"))
	out.Reset()
	writeFinalView(&out, m)
	if got := out.String(); !strings.Contains(got, "Completed cycles") ||
		!strings.Contains(got, "Loss%") || strings.Contains(got, "Waiting for first cycle") {
		t.Fatalf("reset after done should be ignored: %q", got)
	}
	if strings.Count(out.String(), "followit mtr  ") != 1 {
		t.Fatalf("final view should contain exactly one title: %q", out.String())
	}

	// Before completion reset still returns to the waiting screen.
	m2, _, _, _, _ := newTestModel(true)
	m2.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m2.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: sampleReport()}})
	m2.Update(keyMsg('r', 0, "r"))
	out.Reset()
	writeFinalView(&out, m2)
	if got := out.String(); !strings.Contains(got, "Waiting for first cycle") || strings.Contains(got, "Loss%") {
		t.Fatalf("reset before done view = %q", got)
	}
}

func TestModelECMPSelectionAndDetail(t *testing.T) {
	m, _, _, _, _ := newTestModel(true)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: ecmpReport()}})
	view := m.viewString()
	if !strings.Contains(view, "r1.example +2") {
		t.Fatalf("multi-host summary missing:\n%s", view)
	}
	if !strings.Contains(view, "TTL 1 hosts: r1.example (10.0.0.1), r2.example (10.0.0.2), 10.0.0.3") {
		t.Fatalf("full selected host list missing:\n%s", view)
	}
	if !strings.Contains(view, "> 1") || strings.Contains(view, "> 2") {
		t.Fatalf("selection marker wrong:\n%s", view)
	}
	if !strings.Contains(view, "↑/↓/j/k select") {
		t.Fatalf("selection keys missing from footer:\n%s", view)
	}
	// n toggles the summary and detail between hostnames and IPs.
	m.Update(keyMsg('n', 0, "n"))
	view = m.viewString()
	if !strings.Contains(view, "10.0.0.1 +2") ||
		!strings.Contains(view, "TTL 1 hosts: 10.0.0.1, 10.0.0.2, 10.0.0.3") {
		t.Fatalf("IP view wrong:\n%s", view)
	}
	if strings.Contains(view, "r1.example") || strings.Contains(view, "r2.example") {
		t.Fatalf("hostname shown after toggle:\n%s", view)
	}
	// Down arrow and j move to the next TTL; selection clamps at the ends.
	m.Update(keyMsg(tea.KeyDown, 0, ""))
	if m.selected != 1 {
		t.Fatalf("down arrow selected = %d, want 1", m.selected)
	}
	view = m.viewString()
	if !strings.Contains(view, "> 2") || !strings.Contains(view, "TTL 2 hosts: 10.0.1.1") ||
		strings.Contains(view, "TTL 1 hosts:") {
		t.Fatalf("TTL 2 detail wrong:\n%s", view)
	}
	m.Update(keyMsg('j', 0, "j"))
	if m.selected != 2 {
		t.Fatalf("j selected = %d, want 2", m.selected)
	}
	if view = m.viewString(); !strings.Contains(view, "TTL 3 hosts: (none)") {
		t.Fatalf("TTL 3 detail wrong:\n%s", view)
	}
	m.Update(keyMsg(tea.KeyDown, 0, ""))
	if m.selected != 2 {
		t.Fatalf("selection did not clamp at end: %d", m.selected)
	}
	// k and up arrow move back; selection clamps at the start.
	m.Update(keyMsg('k', 0, "k"))
	if m.selected != 1 {
		t.Fatalf("k selected = %d, want 1", m.selected)
	}
	m.Update(keyMsg(tea.KeyUp, 0, ""))
	if m.selected != 0 {
		t.Fatalf("up arrow selected = %d, want 0", m.selected)
	}
	m.Update(keyMsg(tea.KeyUp, 0, ""))
	if m.selected != 0 {
		t.Fatalf("selection did not clamp at start: %d", m.selected)
	}
	// A shorter snapshot clamps the selection to the last remaining hop.
	m.selected = 2
	m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 2, Report: sampleReport()}})
	if m.selected != 0 {
		t.Fatalf("selection after shorter report = %d, want 0", m.selected)
	}
}

func TestTableViewportFollowsSelection(t *testing.T) {
	report := &followit.MTRReport{
		Target:   "example.com",
		Addr:     []byte{8, 8, 8, 8},
		Protocol: followit.ProtocolICMP,
		Cycles:   1,
		Hops:     make([]followit.HopStats, 20),
	}
	for i := range report.Hops {
		report.Hops[i] = followit.HopStats{
			TTL: i + 1,
			Hosts: []string{
				net.IPv4(192, 0, 2, byte(i+1)).String(),
			},
			Hostnames: map[string]string{},
			Sent:      1, Recv: 1,
		}
	}
	m, _, _, _, _ := newTestModel(false)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 12})
	m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: report}})

	view := m.viewString()
	lines := strings.Split(view, "\n")
	if len(lines) > 12 {
		t.Fatalf("view lines = %d, exceeds height 12:\n%s", len(lines), view)
	}
	if !strings.Contains(view, "followit mtr") || !strings.Contains(view, "quit") ||
		!strings.Contains(view, "TTL") || !strings.Contains(view, "> 1  ") ||
		!strings.Contains(view, "TTL 1 hosts: 192.0.2.1") {
		t.Fatalf("initial viewport missing fixed/selected content:\n%s", view)
	}
	if !strings.Contains(view, "192.0.2.8") || strings.Contains(view, "192.0.2.9") {
		t.Fatalf("initial viewport rows wrong:\n%s", view)
	}

	// Moving to TTL 15 scrolls the window so that row stays visible.
	for i := 0; i < 14; i++ {
		m.Update(keyMsg('j', 0, "j"))
	}
	view = m.viewString()
	if m.selected != 14 {
		t.Fatalf("selected = %d, want 14", m.selected)
	}
	if !strings.Contains(view, ">15") || !strings.Contains(view, "TTL 15 hosts: 192.0.2.15") ||
		!strings.Contains(view, "192.0.2.11") || !strings.Contains(view, "192.0.2.18") {
		t.Fatalf("TTL 15 viewport missing selected/context rows:\n%s", view)
	}
	if strings.Contains(view, "192.0.2.10") || strings.Contains(view, "192.0.2.19") {
		t.Fatalf("TTL 15 viewport includes out-of-window rows:\n%s", view)
	}
	if !strings.Contains(view, "TTL") || !strings.Contains(view, "followit mtr") ||
		!strings.Contains(view, "quit") {
		t.Fatalf("TTL 15 viewport lost fixed content:\n%s", view)
	}

	// Moving to the last hop anchors the viewport at the bottom.
	for i := 0; i < 5; i++ {
		m.Update(keyMsg(tea.KeyDown, 0, ""))
	}
	view = m.viewString()
	if m.selected != 19 {
		t.Fatalf("selected = %d, want 19", m.selected)
	}
	if !strings.Contains(view, ">20") || !strings.Contains(view, "TTL 20 hosts: 192.0.2.20") ||
		!strings.Contains(view, "192.0.2.13") || !strings.Contains(view, "192.0.2.20") {
		t.Fatalf("last-hop viewport wrong:\n%s", view)
	}
	if strings.Contains(view, "192.0.2.12") {
		t.Fatalf("last-hop viewport includes row above window:\n%s", view)
	}
	if got := strings.Count(view, "192.0.2.20"); got < 2 {
		t.Fatalf("selected last-hop row/detail not both visible: %q", view)
	}
	if len(strings.Split(view, "\n")) > 12 {
		t.Fatalf("scrolled view exceeds height:\n%s", view)
	}
}

func TestWindowTableLinesBounds(t *testing.T) {
	body := []string{"HEADER", "r0", "r1", "r2", "r3"}
	if got := windowTableLines(nil, 0, 2); got != nil {
		t.Fatalf("nil body = %v", got)
	}
	if got := windowTableLines(body, 0, 0); got != nil {
		t.Fatalf("zero max lines = %v", got)
	}
	if got := windowTableLines(body, 0, 99); strings.Join(got, ",") != strings.Join(body, ",") {
		t.Fatalf("unconstrained viewport = %v", got)
	}
	if got := windowTableLines(body, 3, 1); len(got) != 1 || got[0] != "HEADER" {
		t.Fatalf("single-line viewport should keep header = %v", got)
	}
	if got := windowTableLines(body, 3, 2); len(got) != 2 || got[0] != "HEADER" || got[1] != "r2" {
		t.Fatalf("header+selected viewport = %v", got)
	}
	if got := windowTableLines(body, 4, 3); len(got) != 3 || got[0] != "HEADER" || got[1] != "r2" || got[2] != "r3" {
		t.Fatalf("centered bottom viewport = %v", got)
	}
	if got := windowTableLines(body, 1, 3); len(got) != 3 || got[0] != "HEADER" || got[1] != "r0" || got[2] != "r1" {
		t.Fatalf("top viewport = %v", got)
	}
	if got := windowTableLines(body, 999, 3); len(got) != 3 || got[0] != "HEADER" || got[1] != "r2" || got[2] != "r3" {
		t.Fatalf("out-of-range selection viewport = %v", got)
	}
}

func TestNarrowViewAndDisplayWidth(t *testing.T) {
	if got := displayWidth("你好a"); got != 5 {
		t.Fatalf("displayWidth(你好a) = %d, want 5", got)
	}
	if got := displayWidth("e\u0301"); got != 1 {
		t.Fatalf("combining mark width = %d, want 1", got)
	}
	if got := truncateLine("你好世界", 5); got != "你好…" || displayWidth(got) != 5 {
		t.Fatalf("wide truncate = %q width=%d", got, displayWidth(got))
	}
	wrapped := wrapWords("你好世界", 4, "")
	if len(wrapped) != 2 || wrapped[0] != "你好" || wrapped[1] != "世界" {
		t.Fatalf("wide wrap = %q", wrapped)
	}
	for _, line := range wrapped {
		if displayWidth(line) > 4 {
			t.Fatalf("wrapped line exceeds width: %q", line)
		}
	}
	lines := fitViewLines("TITLE", "FOOTER", []string{"HDR", "r1", "r2"}, []string{"d1", "d2", "d3"}, []string{"s1"}, 2, 4)
	if len(lines) != 4 || lines[0] != "TITLE" || lines[1] != "HDR" || lines[3] != "FOOTER" {
		t.Fatalf("height 4 no room for detail should preserve table header: %q", lines)
	}
	lines = fitViewLines("TITLE", "FOOTER", []string{"HDR", "r1"}, []string{"d1", "d2"}, nil, 2, 3)
	if len(lines) != 3 || lines[1] != "HDR" {
		t.Fatalf("height 3 should keep table header: %q", lines)
	}
	if got := hostSummary(followit.HopStats{Hosts: []string{"192.0.2.1"}}, false, 8); displayWidth(got) > 8 {
		t.Fatalf("host summary display width exceeds 8: %q", got)
	}
	m, _, _, _, _ := newTestModel(true)
	r := sampleReport()
	r.Hops[0].Hostnames["192.0.2.1"] = "中文路由器示例.example"
	m.Update(tea.WindowSizeMsg{Width: 60, Height: 20})
	m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: r}})
	for _, line := range strings.Split(m.viewString(), "\n") {
		if displayWidth(line) > 60 {
			t.Fatalf("wide view line exceeds display width 60 (width=%d): %q", displayWidth(line), line)
		}
	}
}

func TestReportTableDynamicWidthAndDetailWrap(t *testing.T) {
	m, _, _, _, _ := newTestModel(false)
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 40})
	m.Update(snapshotMsg{snap: &followit.MTRSnapshot{Cycle: 1, Report: ecmpReport()}})
	view := m.viewString()
	for _, line := range strings.Split(view, "\n") {
		if len([]rune(line)) > 80 {
			t.Fatalf("line exceeds width 80: %q", line)
		}
	}
	if !strings.Contains(view, "10.0.0.1 +2") ||
		!strings.Contains(view, "Loss%") || !strings.Contains(view, "StDev") {
		t.Fatalf("narrow table missing host summary or stats columns:\n%s", view)
	}
	// Narrow hostname labels keep the "+N" responder count.
	if got := hostSummary(ecmpReport().Hops[0], true, 11); !strings.HasSuffix(got, " +2") || len([]rune(got)) != 11 {
		t.Fatalf("narrow hostname summary = %q", got)
	}

	// A long responder list wraps below the table without dropping any host.
	r := ecmpReport()
	r.Hops[0].Hosts = []string{
		"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4",
		"10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8",
	}
	r.Hops[0].Hostnames = map[string]string{}
	lines := hopDetailLines(r.Hops[0], false, 40, true)
	if len(lines) < 2 {
		t.Fatalf("expected detail to wrap, got %q", lines)
	}
	joined := strings.Join(lines, "\n")
	for _, ip := range r.Hops[0].Hosts {
		if !strings.Contains(joined, ip) {
			t.Fatalf("wrapped detail lost %s:\n%s", ip, joined)
		}
	}
	for _, line := range lines {
		if len([]rune(line)) > 40 {
			t.Fatalf("detail line exceeds width 40: %q", line)
		}
	}

	// Word wrapping stays within bounds even for tiny widths and long tokens.
	text := "TTL 2 hosts: alpha (10.0.0.1), beta (10.0.0.2), longhostname.example"
	want := strings.Join(strings.Fields(text), "")
	for _, width := range []int{1, 2, 3, 5, 9, 16, 80} {
		wrapped := wrapWords(text, width, "  ")
		for _, line := range wrapped {
			if len([]rune(line)) > width {
				t.Fatalf("width %d line exceeds bounds: %q", width, line)
			}
		}
		got := strings.Join(strings.Fields(strings.Join(wrapped, " ")), "")
		if got != want {
			t.Fatalf("width %d lost text:\ngot  %q\nwant %q", width, got, want)
		}
	}
}

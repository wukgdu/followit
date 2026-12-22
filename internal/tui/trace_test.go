package tui

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wukgdu/followit"
)

func TestTraceModelUpdatesProbesOutOfOrderAndHostnameToggle(t *testing.T) {
	events := make(chan followit.Event, 8)
	opt := followit.Options{
		Protocol:    followit.ProtocolICMP,
		FirstHop:    1,
		MaxHops:     6,
		Queries:     3,
		ResolveRDNS: true,
	}
	m := newTraceModel("example.com", opt, events)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	initial := m.viewString()
	if !strings.Contains(initial, "> 1  ...  ...  ...") || strings.Contains(initial, "\n  2  ") {
		t.Fatalf("initial trace view should only show the first pending row:\n%s", initial)
	}

	// A higher TTL probe can arrive before lower TTL rows complete and grows the table.
	probe := &followit.Probe{
		Status:   followit.StatusHop,
		Addr:     net.ParseIP("192.0.2.3"),
		Hostname: "r3.example",
		RTT:      3 * time.Millisecond,
	}
	m.Update(traceEventMsg{ev: followit.Event{
		Type:   followit.EventProbe,
		Target: "example.com",
		TTL:    3,
		Query:  1,
		Probe:  probe,
	}})
	view := m.viewString()
	if !strings.Contains(view, "> 1  ...  ...  ...") || !strings.Contains(view, "\n  2  ...  ...  ...") {
		t.Fatalf("TTL 1/2 pending rows wrong:\n%s", view)
	}
	if !strings.Contains(view, "  3  ...  r3.example (192.0.2.3)  3.000 ms  ...") {
		t.Fatalf("early TTL 3 probe not placed in its query cell:\n%s", view)
	}
	if strings.Contains(view, "\n  4  ") {
		t.Fatalf("undiscovered TTL 4 row should not be shown yet:\n%s", view)
	}
	if !strings.Contains(view, "TTL 1 probes: #1 waiting, #2 waiting, #3 waiting") {
		t.Fatalf("TTL 1 detail wrong:\n%s", view)
	}

	// n toggles hostnames to IPs in rows and detail.
	m.Update(keyMsg('n', 0, "n"))
	view = m.viewString()
	if !strings.Contains(view, "  3  ...  192.0.2.3  3.000 ms  ...") || strings.Contains(view, "r3.example") {
		t.Fatalf("IP view wrong:\n%s", view)
	}

	m.Update(keyMsg(tea.KeyDown, 0, ""))
	m.Update(keyMsg('j', 0, "j"))
	if m.selected != 2 {
		t.Fatalf("selected = %d, want 2", m.selected)
	}
	view = m.viewString()
	if !strings.Contains(view, "> 3  ...  192.0.2.3  3.000 ms  ...") ||
		!strings.Contains(view, "TTL 3 probes: #1 waiting, #2 192.0.2.3 3.000 ms, #3 waiting") {
		t.Fatalf("TTL 3 selected view wrong:\n%s", view)
	}
	m.Update(keyMsg(tea.KeyUp, 0, ""))
	m.Update(keyMsg('k', 0, "k"))
	if m.selected != 0 {
		t.Fatalf("selected = %d, want 0", m.selected)
	}
}

func TestTraceModelTitleIncludesResolvedAddress(t *testing.T) {
	events := make(chan followit.Event, 2)
	m := newTraceModel("example.com", followit.Options{Protocol: followit.ProtocolICMP, MaxHops: 2, Queries: 3}, events)
	if got := m.titleLine(); got != "followit trace  example.com  protocol: icmp  max-hops: 2  probes: 3  state: running" {
		t.Fatalf("initial title = %q", got)
	}
	m.Update(traceEventMsg{ev: followit.Event{
		Type:   followit.EventTargetResolved,
		Target: "example.com",
		Addr:   net.ParseIP("93.184.216.34"),
	}})
	if got, want := m.titleLine(), "followit trace  example.com (93.184.216.34)  protocol: icmp  max-hops: 2  probes: 3  state: running"; got != want {
		t.Fatalf("resolved title = %q, want %q", got, want)
	}
	// Result address is also used as a fallback if resolution was only present
	// on EventTargetDone.
	m2 := newTraceModel("example.com", followit.Options{Protocol: followit.ProtocolICMP, MaxHops: 1, Queries: 1}, events)
	m2.Update(traceEventMsg{ev: followit.Event{
		Type:   followit.EventTargetDone,
		Target: "example.com",
		Result: &followit.TraceResult{Target: "example.com", Addr: net.ParseIP("203.0.113.5")},
	}})
	if got, want := m2.titleLine(), "followit trace  example.com (203.0.113.5)  protocol: icmp  max-hops: 1  probes: 1  state: done"; got != want {
		t.Fatalf("fallback done title = %q, want %q", got, want)
	}
}

func TestTraceModelReconcileSkippedCompletionAndQuit(t *testing.T) {
	events := make(chan followit.Event, 8)
	m := newTraceModel("example.com", followit.Options{
		Protocol: followit.ProtocolICMP, FirstHop: 1, MaxHops: 5, Queries: 2,
	}, events)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	router := net.ParseIP("192.0.2.1")
	target := net.ParseIP("198.51.100.1")
	// A higher-TTL probe can arrive early and temporarily grow the table.
	m.Update(traceEventMsg{ev: followit.Event{
		Type:   followit.EventProbe,
		Target: "example.com",
		TTL:    5,
		Query:  0,
		Probe:  &followit.Probe{Status: followit.StatusTimeout},
	}})
	if view := m.viewString(); !strings.Contains(view, "\n  5  *  ...") {
		t.Fatalf("early TTL 5 row missing:\n%s", view)
	}
	result := &followit.TraceResult{
		Target:   "example.com",
		Addr:     target,
		Protocol: followit.ProtocolICMP,
		MaxHops:  5,
		Queries:  2,
		Hops: []followit.Hop{
			{TTL: 1, Probes: []followit.Probe{
				{Status: followit.StatusHop, Addr: router, RTT: time.Millisecond},
				{Status: followit.StatusHop, Addr: router, RTT: 2 * time.Millisecond},
			}},
			{TTL: 2, Probes: []followit.Probe{
				{Status: followit.StatusDestination, Addr: target, RTT: 3 * time.Millisecond},
				{Status: followit.StatusTimeout},
			}},
		},
	}
	_, cmd := m.Update(traceEventMsg{ev: followit.Event{
		Type:   followit.EventTargetDone,
		Target: "example.com",
		Result: result,
	}})
	if cmd == nil || !m.done || m.doneErr != nil || m.finalErr != nil {
		t.Fatalf("target done state: cmd=%v done=%v doneErr=%v finalErr=%v", cmd, m.done, m.doneErr, m.finalErr)
	}
	view := m.viewString()
	if !strings.Contains(view, "> 1  192.0.2.1  1.000 ms  2.000 ms") ||
		!strings.Contains(view, "  2  198.51.100.1  3.000 ms  *") {
		t.Fatalf("reconciled completed rows wrong:\n%s", view)
	}
	if strings.Contains(view, "\n  3  ") || strings.Contains(view, "\n  5  ") {
		t.Fatalf("rows past destination should be removed:\n%s", view)
	}
	if !strings.Contains(view, "done") || !strings.Contains(view, "Trace complete. Press q to quit.") {
		t.Fatalf("completed view missing done state:\n%s", view)
	}
	if nm, next := m.Update(traceEventMsg{ev: followit.Event{Type: followit.EventDone}}); nm != m || next != nil {
		t.Fatal("EventDone should stop waiting without scheduling another command")
	}
	_, quit := m.Update(keyMsg('q', 0, "q"))
	if !isQuitCmd(quit) {
		t.Fatal("q did not quit trace TUI")
	}
	select {
	case <-m.stop:
	default:
		t.Fatal("q did not close trace stop channel")
	}
}

func TestTraceModelTargetErrorsAndRDNSOff(t *testing.T) {
	events := make(chan followit.Event, 4)
	m := newTraceModel("example.com", followit.Options{Protocol: followit.ProtocolICMP, MaxHops: 2, Queries: 1}, events)
	if !strings.Contains(m.viewString(), "rDNS off") {
		t.Fatalf("rDNS off footer missing:\n%s", m.viewString())
	}
	m.Update(keyMsg('n', 0, "n"))
	if m.showHostname {
		t.Fatal("n toggled hostname while rDNS disabled")
	}
	// Cancellation is treated as normal termination.
	_, cmd := m.Update(traceEventMsg{ev: followit.Event{
		Type: followit.EventTargetDone,
		Err:  context.Canceled,
	}})
	if cmd == nil || m.finalErr != nil || !m.done || !strings.Contains(m.viewString(), "Session ended: context canceled") {
		t.Fatalf("canceled target done wrong: cmd=%v finalErr=%v done=%v view=%q", cmd, m.finalErr, m.done, m.viewString())
	}
	// Real target errors quit and are exposed via finalErr.
	m2 := newTraceModel("example.com", followit.Options{Protocol: followit.ProtocolICMP, MaxHops: 2, Queries: 1}, events)
	boom := errors.New("resolution failed")
	_, cmd = m2.Update(traceEventMsg{ev: followit.Event{
		Type: followit.EventTargetDone,
		Err:  boom,
	}})
	if !isQuitCmd(cmd) || !errors.Is(m2.finalErr, boom) {
		t.Fatalf("target error: quit=%v finalErr=%v", isQuitCmd(cmd), m2.finalErr)
	}
	select {
	case <-m2.stop:
	default:
		t.Fatal("target error did not close stop channel")
	}
	// ctrl+c quits.
	m3 := newTraceModel("example.com", followit.Options{Protocol: followit.ProtocolICMP, MaxHops: 2, Queries: 1}, events)
	_, cmd = m3.Update(keyMsg('c', tea.ModCtrl, ""))
	if !isQuitCmd(cmd) {
		t.Fatal("ctrl+c did not quit trace TUI")
	}
}

func TestTraceTableViewportFollowsSelection(t *testing.T) {
	events := make(chan followit.Event, 4)
	m := newTraceModel("example.com", followit.Options{
		Protocol: followit.ProtocolICMP, FirstHop: 1, MaxHops: 30, Queries: 3,
	}, events)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 10})
	// A TTL 30 timeout discovers the high end and grows the viewport to 30 rows.
	m.Update(traceEventMsg{ev: followit.Event{
		Type:   followit.EventProbe,
		Target: "example.com",
		TTL:    30,
		Query:  0,
		Probe:  &followit.Probe{Status: followit.StatusTimeout},
	}})
	view := m.viewString()
	lines := strings.Split(view, "\n")
	if len(lines) > 10 {
		t.Fatalf("trace view lines = %d, exceeds height 10:\n%s", len(lines), view)
	}
	if !strings.Contains(view, "followit trace") || !strings.Contains(view, "quit") ||
		!strings.Contains(view, "TTL") || !strings.Contains(view, "> 1  ") ||
		!strings.Contains(view, "TTL 1 probes: #1 waiting, #2 waiting, #3 waiting") {
		t.Fatalf("initial trace viewport missing fixed/selected content:\n%s", view)
	}
	if !strings.Contains(view, "\n  6  ...  ...  ...") || strings.Contains(view, "\n  7  ...  ...  ...") {
		t.Fatalf("initial trace viewport rows wrong:\n%s", view)
	}

	for i := 0; i < 15; i++ {
		m.Update(keyMsg('j', 0, "j"))
	}
	view = m.viewString()
	if m.selected != 15 {
		t.Fatalf("selected = %d, want 15", m.selected)
	}
	if !strings.Contains(view, ">16  ...  ...  ...") ||
		!strings.Contains(view, "\n 13  ...  ...  ...") ||
		!strings.Contains(view, "\n 18  ...  ...  ...") {
		t.Fatalf("TTL 16 trace viewport missing selected/context rows:\n%s", view)
	}
	if strings.Contains(view, "\n 12  ...  ...  ...") || strings.Contains(view, "\n 19  ...  ...  ...") {
		t.Fatalf("TTL 16 trace viewport includes out-of-window rows:\n%s", view)
	}
	if !strings.Contains(view, "TTL 16 probes: #1 waiting, #2 waiting, #3 waiting") ||
		!strings.Contains(view, "followit trace") || !strings.Contains(view, "quit") {
		t.Fatalf("TTL 16 trace viewport lost fixed/detail content:\n%s", view)
	}

	// Window resize is respected and tiny heights never panic.
	for _, sz := range [][2]int{{80, 6}, {60, 4}, {40, 2}, {20, 1}, {0, 0}} {
		m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		out := m.viewString()
		if sz[0] > 0 {
			for _, line := range strings.Split(out, "\n") {
				if len([]rune(line)) > sz[0] {
					t.Fatalf("width %d line exceeds bounds: %q", sz[0], line)
				}
			}
		}
		if sz[1] > 0 && len(strings.Split(out, "\n")) > sz[1] {
			t.Fatalf("height %d view exceeds bounds:\n%s", sz[1], out)
		}
		_ = m.View()
	}
}

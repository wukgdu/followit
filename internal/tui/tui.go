// Package tui implements the Bubble Tea v2 single-target MTR terminal UI. It
// only consumes the public followit API (MTRMonitor, MTRReport and
// FormatMTRString) and never touches raw sockets or internal engine packages.
package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/wukgdu/followit"
)

type snapshotMsg struct {
	snap *followit.MTRSnapshot
}

type streamClosedMsg struct{}

type model struct {
	target       string
	rdnsEnabled  bool
	showHostname bool

	snaps <-chan *followit.MTRSnapshot
	stop  chan struct{}
	once  sync.Once

	onPause  func()
	onResume func()
	onReset  func()

	report   *followit.MTRReport
	cycle    int
	paused   bool
	done     bool
	doneErr  error
	finalErr error
	width    int
	height   int
}

func newModel(target string, rdnsEnabled bool, snaps <-chan *followit.MTRSnapshot) *model {
	return &model{
		target:       target,
		rdnsEnabled:  rdnsEnabled,
		showHostname: rdnsEnabled,
		snaps:        snaps,
		stop:         make(chan struct{}),
	}
}

func (m *model) shutdown() {
	m.once.Do(func() { close(m.stop) })
}

func waitForSnapshot(snaps <-chan *followit.MTRSnapshot, stop <-chan struct{}) tea.Cmd {
	return func() tea.Msg {
		select {
		case snap, ok := <-snaps:
			if !ok {
				return streamClosedMsg{}
			}
			return snapshotMsg{snap: snap}
		case <-stop:
			return streamClosedMsg{}
		}
	}
}

func (m *model) Init() tea.Cmd {
	return waitForSnapshot(m.snaps, m.stop)
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			m.shutdown()
			return m, tea.Quit
		case "p", "space":
			m.togglePause()
		case "r":
			m.reset()
		case "n":
			if m.rdnsEnabled {
				m.showHostname = !m.showHostname
			}
		}
		return m, nil
	case snapshotMsg:
		return m.handleSnapshot(msg.snap)
	case streamClosedMsg:
		return m, nil
	}
	return m, nil
}

func (m *model) togglePause() {
	if m.paused {
		m.paused = false
		if m.onResume != nil {
			m.onResume()
		}
		return
	}
	m.paused = true
	if m.onPause != nil {
		m.onPause()
	}
}

func (m *model) reset() {
	m.report = nil
	m.cycle = 0
	m.done = false
	m.doneErr = nil
	if m.onReset != nil {
		m.onReset()
	}
}

func (m *model) handleSnapshot(snap *followit.MTRSnapshot) (tea.Model, tea.Cmd) {
	if snap == nil {
		return m, nil
	}
	if snap.Report != nil {
		m.report = snap.Report
	}
	if snap.Cycle > 0 {
		m.cycle = snap.Cycle
	}
	if snap.Done {
		m.done = true
		m.doneErr = snap.Err
		if snap.Err != nil && !errors.Is(snap.Err, context.Canceled) && !errors.Is(snap.Err, context.DeadlineExceeded) {
			m.finalErr = snap.Err
			m.shutdown()
			return m, tea.Quit
		}
		return m, nil
	}
	return m, waitForSnapshot(m.snaps, m.stop)
}

func (m *model) View() tea.View {
	v := tea.NewView(m.viewString())
	v.AltScreen = true
	return v
}

func (m *model) titleLine() string {
	addr := ""
	if m.report != nil && m.report.Addr != nil {
		addr = fmt.Sprintf(" (%s)", m.report.Addr.String())
	}
	proto := "icmp"
	if m.report != nil {
		proto = m.report.Protocol.String()
	}
	state := "running"
	if m.done {
		state = "done"
	}
	if m.paused {
		state = "paused"
	}
	return fmt.Sprintf("followit mtr  %s%s  protocol: %s  cycle: %d  %s",
		m.target, addr, proto, m.cycle, state)
}

func copyReportForDisplay(r *followit.MTRReport, showHostnames bool) *followit.MTRReport {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Hops = make([]followit.HopStats, len(r.Hops))
	for i, h := range r.Hops {
		hc := h
		hc.Hosts = append([]string(nil), h.Hosts...)
		hc.Hostnames = make(map[string]string)
		if showHostnames {
			for k, v := range h.Hostnames {
				hc.Hostnames[k] = v
			}
		}
		cp.Hops[i] = hc
	}
	return &cp
}

func reportTable(r *followit.MTRReport, showHostnames bool) string {
	cp := copyReportForDisplay(r, showHostnames)
	text := followit.FormatMTRString(cp)
	// FormatMTRString starts with a "Target: ..." line; the TUI has its own
	// title line, so drop only that first line.
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		return text[idx+1:]
	}
	return text
}

func truncateLine(line string, width int) string {
	if width <= 0 {
		return line
	}
	if utf8.RuneCountInString(line) <= width {
		return line
	}
	if width == 1 {
		return "…"
	}
	runes := []rune(line)
	return string(runes[:width-1]) + "…"
}

func (m *model) viewString() string {
	lines := []string{m.titleLine()}
	lines = append(lines, "")
	if m.report == nil {
		if m.paused {
			lines = append(lines, "Paused before first cycle. Press p or space to resume.")
		} else {
			lines = append(lines, "Waiting for first cycle...")
		}
	} else {
		table := reportTable(m.report, m.rdnsEnabled && m.showHostname)
		for _, line := range strings.Split(strings.TrimRight(table, "\n"), "\n") {
			lines = append(lines, line)
		}
	}
	if m.doneErr != nil {
		lines = append(lines, "", "Session ended: "+m.doneErr.Error())
	} else if m.done {
		lines = append(lines, "", "Completed cycles. Press q to quit.")
	}
	lines = append(lines, "")
	footer := "q/ctrl+c quit  p/space pause/resume  r reset  n toggle hostname/IP"
	if !m.rdnsEnabled {
		footer = "q/ctrl+c quit  p/space pause/resume  r reset  (rDNS off)"
	}
	lines = append(lines, footer)

	if m.height > 0 && len(lines) > m.height {
		// Keep title and footer visible when the table is taller than the
		// terminal window.
		keep := m.height
		if keep < 1 {
			keep = 1
		}
		if keep == 1 {
			lines = lines[len(lines)-1:]
		} else {
			title := lines[0]
			foot := lines[len(lines)-1]
			middle := lines[1 : len(lines)-1]
			if len(middle) > keep-2 {
				middle = middle[:keep-2]
			}
			lines = append([]string{title}, middle...)
			lines = append(lines, foot)
		}
	}
	for i := range lines {
		lines[i] = truncateLine(lines[i], m.width)
	}
	return strings.Join(lines, "\n")
}

// Run starts an interactive single-target MTR TUI. Engine initialization and
// target resolution errors are returned synchronously before the terminal is
// entered; terminal modes are restored by Bubble Tea on every exit path.
func Run(ctx context.Context, target string, opt followit.MTROptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	mon, err := followit.NewMTRMonitor(ctx, target, opt)
	if err != nil {
		return err
	}
	m := newModel(target, opt.ResolveRDNS, mon.Snapshots())
	m.onPause = mon.Pause
	m.onResume = mon.Resume
	m.onReset = mon.Reset
	defer func() {
		m.shutdown()
		mon.Close()
	}()
	prog := tea.NewProgram(m, tea.WithContext(ctx), tea.WithoutSignalHandler())
	finalModel, runErr := prog.Run()
	if fm, ok := finalModel.(*model); ok && fm != nil && fm.finalErr != nil {
		return fm.finalErr
	}
	if runErr != nil {
		if ctx.Err() != nil || errors.Is(runErr, tea.ErrProgramKilled) && ctx.Err() != nil {
			return nil
		}
		if errors.Is(runErr, tea.ErrInterrupted) {
			return nil
		}
		return runErr
	}
	return nil
}

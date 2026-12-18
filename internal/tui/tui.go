// Package tui implements the Bubble Tea v2 single-target MTR and trace
// terminal UIs. It only consumes the public followit API (MTRMonitor,
// MTRReport, TraceStreamReliable) and never touches raw sockets or internal
// engine packages.
package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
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
	selected int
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
		case "up", "k":
			m.moveSelection(-1)
		case "down", "j":
			m.moveSelection(1)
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
	m.selected = 0
	m.done = false
	m.doneErr = nil
	if m.onReset != nil {
		m.onReset()
	}
}

func (m *model) clampSelection() int {
	if m.report == nil || len(m.report.Hops) == 0 {
		m.selected = 0
		return 0
	}
	if m.selected < 0 {
		m.selected = 0
	}
	if m.selected >= len(m.report.Hops) {
		m.selected = len(m.report.Hops) - 1
	}
	return m.selected
}

func (m *model) moveSelection(delta int) {
	if m.report == nil || len(m.report.Hops) == 0 {
		m.selected = 0
		return
	}
	m.selected += delta
	m.clampSelection()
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
	m.clampSelection()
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

const (
	mtrTableHostMaxWidth = 48
	// mtrTableFixedWidth is the total width of all table columns and
	// separators except the host column in reportTable.
	mtrTableFixedWidth = 69
)

func hostSummary(h followit.HopStats, showHostnames bool, width int) string {
	if len(h.Hosts) == 0 {
		return truncateCell("???", width)
	}
	primary := h.Hosts[0]
	if showHostnames {
		if name := h.Hostnames[primary]; name != "" {
			primary = name
		}
	}
	extra := len(h.Hosts) - 1
	if extra <= 0 {
		return truncateCell(primary, width)
	}
	suffix := fmt.Sprintf(" +%d", extra)
	if width <= 0 {
		return primary + suffix
	}
	if suffixWidth := utf8.RuneCountInString(suffix); width > suffixWidth {
		// Shrink the primary label first so the responder count stays visible.
		return truncateCell(primary, width-suffixWidth) + suffix
	}
	return truncateCell(primary+suffix, width)
}

func hostDetailLabel(h followit.HopStats, ip string, showHostnames bool) string {
	if showHostnames {
		if name := h.Hostnames[ip]; name != "" && name != ip {
			return fmt.Sprintf("%s (%s)", name, ip)
		}
	}
	return ip
}

func truncateCell(s string, width int) string {
	if width <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= width {
		return s
	}
	if width == 1 {
		return "…"
	}
	return string(runes[:width-1]) + "…"
}

func padRight(s string, width int) string {
	dots := width - utf8.RuneCountInString(s)
	if dots < 0 {
		dots = 0
	}
	return s + strings.Repeat(" ", dots)
}

func reportTable(r *followit.MTRReport, showHostnames bool, width, selected int) string {
	if r == nil {
		return ""
	}
	hostWidth := mtrTableHostMaxWidth
	if width > 0 {
		avail := width - mtrTableFixedWidth
		if avail < 1 {
			avail = 1
		}
		if avail < hostWidth {
			hostWidth = avail
		}
	}
	labels := make([]string, len(r.Hops))
	for i, h := range r.Hops {
		labels[i] = hostSummary(h, showHostnames, hostWidth)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%3s  %s  %6s  %4s  %8s  %8s  %8s  %8s  %8s\n",
		"TTL", padRight(truncateCell("Host", hostWidth), hostWidth),
		"Loss%", "Snt", "Last", "Avg", "Best", "Wrst", "StDev")
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	for i, h := range r.Hops {
		ttl := fmt.Sprintf("%3d", h.TTL)
		if i == selected {
			ttl = fmt.Sprintf(">%2d", h.TTL)
		}
		fmt.Fprintf(&b, "%3s  %s  %5.1f%%  %4d  %8.3f  %8.3f  %8.3f  %8.3f  %8.3f\n",
			ttl, padRight(labels[i], hostWidth), h.LossPct, h.Sent,
			ms(h.Last), ms(h.Avg), ms(h.Best), ms(h.Worst), ms(h.StDev))
	}
	return b.String()
}

func hopDetailLines(h followit.HopStats, showHostnames bool, width int) []string {
	text := fmt.Sprintf("TTL %d hosts: (none)", h.TTL)
	if len(h.Hosts) > 0 {
		entries := make([]string, len(h.Hosts))
		for i, ip := range h.Hosts {
			entries[i] = hostDetailLabel(h, ip, showHostnames)
		}
		text = fmt.Sprintf("TTL %d hosts: %s", h.TTL, strings.Join(entries, ", "))
	}
	return wrapWords(text, width, "  ")
}

// wrapWords wraps text to width runes, breaking at whitespace when possible
// and hard-splitting words that are longer than a full line. Continuation
// lines are indented with indent when it fits.
func wrapWords(text string, width int, indent string) []string {
	if width <= 0 {
		return []string{text}
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{""}
	}
	indentRunes := []rune(indent)
	if len(indentRunes) >= width {
		indentRunes = nil
	}
	var lines []string
	var line []rune
	startLine := func() {
		line = line[:0]
		if len(lines) > 0 {
			line = append(line, indentRunes...)
		}
	}
	hasContent := func() bool {
		prefix := 0
		if len(lines) > 0 {
			prefix = len(indentRunes)
		}
		return len(line) > prefix
	}
	startLine()
	for _, word := range words {
		rest := []rune(word)
		for len(rest) > 0 {
			room := width - len(line)
			if hasContent() {
				room--
			}
			if room <= 0 {
				lines = append(lines, string(line))
				startLine()
				continue
			}
			if len(rest) <= room {
				if hasContent() {
					line = append(line, ' ')
				}
				line = append(line, rest...)
				rest = nil
				continue
			}
			if hasContent() {
				// Try the word on a fresh line instead of splitting it here.
				lines = append(lines, string(line))
				startLine()
				continue
			}
			line = append(line, rest[:room]...)
			rest = rest[room:]
			lines = append(lines, string(line))
			startLine()
		}
	}
	if hasContent() {
		lines = append(lines, string(line))
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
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

func windowTableLines(body []string, selectedLine, maxLines int) []string {
	if len(body) == 0 || maxLines <= 0 {
		return nil
	}
	if len(body) <= maxLines {
		return body
	}
	if maxLines == 1 {
		if selectedLine < 0 || selectedLine >= len(body) {
			selectedLine = 0
		}
		return []string{body[selectedLine]}
	}
	selectedRow := selectedLine - 1
	rows := len(body) - 1
	if selectedRow < 0 {
		selectedRow = 0
	}
	if selectedRow >= rows {
		selectedRow = rows - 1
	}
	rowSlots := maxLines - 1
	start := selectedRow - rowSlots/2
	if start < 0 {
		start = 0
	}
	if start+rowSlots > rows {
		start = rows - rowSlots
	}
	if start < 0 {
		start = 0
	}
	end := start + rowSlots
	if end > rows {
		end = rows
	}
	window := make([]string, 0, 1+end-start)
	window = append(window, body[0])
	window = append(window, body[1+start:1+end]...)
	return window
}

func fitViewLines(title, footer string, body, detail, status []string, selectedLine, height int) []string {
	if height <= 1 {
		return []string{footer}
	}
	slots := height - 2
	if slots <= 0 {
		return []string{title, footer}
	}
	tail := make([]string, 0, len(detail)+len(status))
	tail = append(tail, detail...)
	tail = append(tail, status...)
	middle := make([]string, 0, slots)
	if len(tail) >= slots {
		middle = append(middle, tail[:slots]...)
	} else {
		tableSlots := slots - len(tail)
		if tableSlots > 0 && len(body) > 0 {
			middle = append(middle, windowTableLines(body, selectedLine, tableSlots)...)
		}
		middle = append(middle, tail...)
	}
	lines := make([]string, 0, height)
	lines = append(lines, title)
	lines = append(lines, middle...)
	lines = append(lines, footer)
	return lines
}

func (m *model) viewString() string {
	title := m.titleLine()
	showHostnames := m.rdnsEnabled && m.showHostname
	selected := 0
	var body []string
	if m.report == nil {
		if m.paused {
			body = []string{"Paused before first cycle. Press p or space to resume."}
		} else {
			body = []string{"Waiting for first cycle..."}
		}
	} else {
		selected = m.clampSelection()
		table := reportTable(m.report, showHostnames, m.width, selected)
		body = strings.Split(strings.TrimRight(table, "\n"), "\n")
	}
	var detail []string
	if m.report != nil && len(m.report.Hops) > 0 {
		detail = hopDetailLines(m.report.Hops[selected], showHostnames, m.width)
	}
	var status []string
	if m.doneErr != nil {
		status = []string{"Session ended: " + m.doneErr.Error()}
	} else if m.done {
		status = []string{"Completed cycles. Press q to quit."}
	}
	footer := "↑/↓/j/k select  q/ctrl+c quit  p/space pause/resume  r reset  n toggle hostname/IP"
	if !m.rdnsEnabled {
		footer = "↑/↓/j/k select  q/ctrl+c quit  p/space pause/resume  r reset  (rDNS off)"
	}

	lines := []string{title}
	for _, section := range [][]string{body, detail, status} {
		if len(section) == 0 {
			continue
		}
		lines = append(lines, "")
		lines = append(lines, section...)
	}
	lines = append(lines, "", footer)

	if m.height > 0 && len(lines) > m.height {
		lines = fitViewLines(title, footer, body, detail, status, selected+1, m.height)
	}
	for i := range lines {
		lines[i] = truncateLine(lines[i], m.width)
	}
	return strings.Join(lines, "\n")
}

func writeFinalViewString(w io.Writer, view string) {
	if w == nil || view == "" {
		return
	}
	fmt.Fprintln(w, view)
}

func writeFinalView(w io.Writer, m *model) {
	if m == nil {
		return
	}
	writeFinalViewString(w, m.viewString())
}

// Run starts an interactive single-target MTR TUI. Engine initialization and
// target resolution errors are returned synchronously before the terminal is
// entered; terminal modes are restored by Bubble Tea on every exit path, and
// the final TUI view (viewString) is reprinted to stdout after leaving the
// alternate screen so it remains visible in terminal scrollback.
func Run(ctx context.Context, target string, opt followit.MTROptions) error {
	return RunWithOutput(ctx, target, opt, os.Stdout)
}

// RunWithOutput is Run with the final TUI view written to out after the
// alternate screen is left. Passing nil discards the final view.
func RunWithOutput(ctx context.Context, target string, opt followit.MTROptions, out io.Writer) error {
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
	final := m
	if fm, ok := finalModel.(*model); ok && fm != nil {
		final = fm
	}
	writeFinalView(out, final)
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

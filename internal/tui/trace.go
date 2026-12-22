package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wukgdu/followit"
)

type traceEventMsg struct {
	ev followit.Event
}

type traceClosedMsg struct{}

type traceCellState uint8

const (
	traceCellPending traceCellState = iota
	traceCellDone
)

type traceCell struct {
	state traceCellState
	probe followit.Probe
}

type traceHopRow struct {
	ttl   int
	cells []traceCell
}

type traceModel struct {
	target       string
	addr         net.IP
	opt          followit.Options
	rdnsEnabled  bool
	showHostname bool
	showMPLS     bool

	firstHop       int
	maxHops        int
	queries        int
	maxSeenTTL     int
	destinationTTL int
	rows           []traceHopRow
	selected       int

	events <-chan followit.Event
	stop   chan struct{}
	once   sync.Once

	done     bool
	doneErr  error
	finalErr error
	width    int
	height   int
}

func traceDisplayOptions(opt followit.Options) (first, maxHops, queries int) {
	first = opt.FirstHop
	if first <= 0 {
		first = 1
	}
	maxHops = opt.MaxHops
	if maxHops <= 0 || maxHops > 255 {
		maxHops = 30
	}
	if first > maxHops {
		first = maxHops
	}
	queries = opt.Queries
	if queries <= 0 {
		queries = 3
	}
	return first, maxHops, queries
}

func newTraceModel(target string, opt followit.Options, events <-chan followit.Event) *traceModel {
	first, maxHops, queries := traceDisplayOptions(opt)
	rows := make([]traceHopRow, maxHops-first+1)
	for i := range rows {
		rows[i] = traceHopRow{
			ttl:   first + i,
			cells: make([]traceCell, queries),
		}
	}
	return &traceModel{
		target:       target,
		opt:          opt,
		rdnsEnabled:  opt.ResolveRDNS,
		showHostname: opt.ResolveRDNS,
		firstHop:     first,
		maxHops:      maxHops,
		queries:      queries,
		maxSeenTTL:   first,
		rows:         rows,
		events:       events,
		stop:         make(chan struct{}),
	}
}

func (m *traceModel) shutdown() {
	m.once.Do(func() { close(m.stop) })
}

func waitForTraceEvent(events <-chan followit.Event, stop <-chan struct{}) tea.Cmd {
	return func() tea.Msg {
		select {
		case ev, ok := <-events:
			if !ok {
				return traceClosedMsg{}
			}
			return traceEventMsg{ev: ev}
		case <-stop:
			return traceClosedMsg{}
		}
	}
}

func (m *traceModel) Init() tea.Cmd {
	return waitForTraceEvent(m.events, m.stop)
}

func (m *traceModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
		case "n":
			if m.rdnsEnabled {
				m.showHostname = !m.showHostname
			}
		case "m":
			m.showMPLS = !m.showMPLS
		case "up", "k":
			m.moveSelection(-1)
		case "down", "j":
			m.moveSelection(1)
		}
		return m, nil
	case traceEventMsg:
		return m.handleTraceEvent(msg.ev)
	case traceClosedMsg:
		return m, nil
	}
	return m, nil
}

func (m *traceModel) visibleCount() int {
	if len(m.rows) == 0 {
		return 0
	}
	maxTTL := m.maxSeenTTL
	if m.destinationTTL > 0 && (maxTTL <= 0 || m.destinationTTL < maxTTL) {
		maxTTL = m.destinationTTL
	}
	if maxTTL < m.firstHop {
		maxTTL = m.firstHop
	}
	n := maxTTL - m.firstHop + 1
	if n < 1 {
		n = 1
	}
	if n > len(m.rows) {
		n = len(m.rows)
	}
	return n
}

func (m *traceModel) clampSelection() int {
	n := m.visibleCount()
	if n <= 0 {
		m.selected = 0
		return 0
	}
	if m.selected < 0 {
		m.selected = 0
	}
	if m.selected >= n {
		m.selected = n - 1
	}
	return m.selected
}

func (m *traceModel) moveSelection(delta int) {
	n := m.visibleCount()
	if n <= 0 {
		m.selected = 0
		return
	}
	m.selected += delta
	m.clampSelection()
}

func (m *traceModel) rowForTTL(ttl int) *traceHopRow {
	idx := ttl - m.firstHop
	if idx < 0 || idx >= len(m.rows) {
		return nil
	}
	return &m.rows[idx]
}

func (m *traceModel) noteProbeTTL(ttl int, p followit.Probe) {
	if ttl > m.maxSeenTTL {
		m.maxSeenTTL = ttl
	}
	if p.Status == followit.StatusDestination {
		if m.destinationTTL == 0 || ttl < m.destinationTTL {
			m.destinationTTL = ttl
		}
	}
}

func (m *traceModel) updateProbe(ttl, query int, p *followit.Probe) {
	if p == nil {
		return
	}
	row := m.rowForTTL(ttl)
	if row == nil || query < 0 || query >= len(row.cells) {
		return
	}
	row.cells[query] = traceCell{state: traceCellDone, probe: *p}
	m.noteProbeTTL(ttl, *p)
	m.clampSelection()
}

func (m *traceModel) reconcile(res *followit.TraceResult) {
	if res == nil {
		return
	}
	for _, hop := range res.Hops {
		row := m.rowForTTL(hop.TTL)
		if row == nil {
			continue
		}
		for q := range row.cells {
			var p followit.Probe
			if q < len(hop.Probes) {
				p = hop.Probes[q]
			} else {
				p = followit.Probe{Status: followit.StatusTimeout}
			}
			row.cells[q] = traceCell{state: traceCellDone, probe: p}
			m.noteProbeTTL(hop.TTL, p)
		}
	}
	if len(res.Hops) > 0 {
		if lastTTL := res.Hops[len(res.Hops)-1].TTL; m.maxSeenTTL > lastTTL {
			m.maxSeenTTL = lastTTL
		}
	}
	m.clampSelection()
}

func (m *traceModel) handleTraceEvent(ev followit.Event) (tea.Model, tea.Cmd) {
	switch ev.Type {
	case followit.EventProbe:
		m.updateProbe(ev.TTL, ev.Query, ev.Probe)
		return m, waitForTraceEvent(m.events, m.stop)
	case followit.EventHop:
		return m, waitForTraceEvent(m.events, m.stop)
	case followit.EventTargetResolved:
		if ev.Addr != nil {
			m.addr = append(net.IP(nil), ev.Addr...)
		}
		return m, waitForTraceEvent(m.events, m.stop)
	case followit.EventTargetDone:
		if m.addr == nil && ev.Result != nil && ev.Result.Addr != nil {
			m.addr = append(net.IP(nil), ev.Result.Addr...)
		}
		if ev.Result != nil {
			m.reconcile(ev.Result)
		}
		m.done = true
		m.doneErr = ev.Err
		if ev.Err != nil && !errors.Is(ev.Err, context.Canceled) && !errors.Is(ev.Err, context.DeadlineExceeded) {
			m.finalErr = ev.Err
			m.shutdown()
			return m, tea.Quit
		}
		return m, waitForTraceEvent(m.events, m.stop)
	case followit.EventDone:
		return m, nil
	default:
		return m, waitForTraceEvent(m.events, m.stop)
	}
}

func (m *traceModel) View() tea.View {
	v := tea.NewView(m.viewString())
	v.AltScreen = true
	return v
}

func (m *traceModel) titleLine() string {
	state := "running"
	if m.done {
		state = "done"
	}
	addr := ""
	if m.addr != nil {
		addr = fmt.Sprintf(" (%s)", m.addr.String())
	}
	return fmt.Sprintf("followit trace  %s%s  protocol: %s  max-hops: %d  probes: %d  state: %s",
		m.target, addr, m.opt.Protocol.String(), m.maxHops, m.queries, state)
}

func traceProbeLabel(p followit.Probe, showHostnames bool) string {
	ip := ""
	if p.Addr != nil {
		ip = p.Addr.String()
	}
	if showHostnames && p.Hostname != "" {
		if ip != "" {
			return fmt.Sprintf("%s (%s)", p.Hostname, ip)
		}
		return p.Hostname
	}
	if ip != "" {
		return ip
	}
	if p.Hostname != "" {
		return p.Hostname
	}
	if p.Status == followit.StatusDestination {
		return "target"
	}
	return "???"
}

func traceProbeRTT(d time.Duration) string {
	return fmt.Sprintf("%.3f ms", float64(d)/float64(time.Millisecond))
}

// Use ASCII for the pending placeholder: the Unicode ellipsis has ambiguous
// display width on some Windows cmd/conhost configurations, which can leave
// stale glyphs in Bubble Tea's incremental rendering when a cell changes.
const tracePendingMarker = "..."

func renderTraceHopRow(row traceHopRow, selected, showHostnames bool) string {
	ttl := fmt.Sprintf("%3d", row.ttl)
	if selected {
		ttl = fmt.Sprintf(">%2d", row.ttl)
	}
	tokens := make([]string, 0, len(row.cells)*2)
	lastLabel := ""
	haveLabel := false
	for _, cell := range row.cells {
		if cell.state == traceCellPending {
			tokens = append(tokens, tracePendingMarker)
			haveLabel = false
			continue
		}
		p := cell.probe
		switch p.Status {
		case followit.StatusTimeout:
			tokens = append(tokens, "*")
			haveLabel = false
		case followit.StatusError:
			tokens = append(tokens, "!E")
			haveLabel = false
		default:
			label := traceProbeLabel(p, showHostnames)
			if !haveLabel || label != lastLabel {
				tokens = append(tokens, label)
				lastLabel = label
				haveLabel = true
			}
			tokens = append(tokens, traceProbeRTT(p.RTT))
		}
	}
	return fmt.Sprintf("%3s  %s", ttl, strings.Join(tokens, "  "))
}

func traceDetailLines(row traceHopRow, showHostnames bool, width int, showMPLS bool) []string {
	entries := make([]string, 0, len(row.cells))
	for q, cell := range row.cells {
		if cell.state == traceCellPending {
			entries = append(entries, fmt.Sprintf("#%d waiting", q+1))
			continue
		}
		p := cell.probe
		switch p.Status {
		case followit.StatusTimeout:
			entries = append(entries, fmt.Sprintf("#%d timeout", q+1))
		case followit.StatusError:
			if p.Err != nil {
				entries = append(entries, fmt.Sprintf("#%d error: %v", q+1, p.Err))
			} else {
				entries = append(entries, fmt.Sprintf("#%d error", q+1))
			}
		default:
			entries = append(entries, fmt.Sprintf("#%d %s %s",
				q+1, traceProbeLabel(p, showHostnames), traceProbeRTT(p.RTT)))
		}
	}
	text := fmt.Sprintf("TTL %d probes: (none)", row.ttl)
	if len(entries) > 0 {
		text = fmt.Sprintf("TTL %d probes: %s", row.ttl, strings.Join(entries, ", "))
	}
	lines := wrapWords(text, width, "  ")
	if showMPLS {
		seen := make(map[string]struct{})
		for _, cell := range row.cells {
			if cell.state != traceCellDone || len(cell.probe.MPLS) == 0 {
				continue
			}
			addr := "unknown"
			if cell.probe.Addr != nil {
				addr = cell.probe.Addr.String()
			}
			stack := formatMPLSStack(cell.probe.MPLS)
			key := addr + "\x00" + stack
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			lines = append(lines, wrapWords(fmt.Sprintf("[MPLS: %s %s]", addr, stack), width, "  ")...)
		}
	}
	return lines
}

func (m *traceModel) viewString() string {
	title := m.titleLine()
	showHostnames := m.rdnsEnabled && m.showHostname
	selected := m.clampSelection()
	visible := m.visibleCount()
	body := make([]string, 0, 1+visible)
	body = append(body, fmt.Sprintf("%3s  %s", "TTL", "Probes"))
	for i := 0; i < visible; i++ {
		body = append(body, renderTraceHopRow(m.rows[i], i == selected, showHostnames))
	}
	var detail []string
	if visible > 0 {
		detail = traceDetailLines(m.rows[selected], showHostnames, m.width, m.showMPLS)
	}
	var status []string
	if m.doneErr != nil {
		status = []string{"Session ended: " + m.doneErr.Error()}
	} else if m.done {
		status = []string{"Trace complete. Press q to quit."}
	}
	footer := "↑/↓/j/k select  q/ctrl+c quit  m MPLS  n toggle hostname/IP"
	if !m.rdnsEnabled {
		footer = "↑/↓/j/k select  q/ctrl+c quit  m MPLS  (rDNS off)"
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

// RunTrace starts an interactive single-target trace TUI. Probe results update
// their TTL/query cells as they arrive while rows remain ordered by TTL. The
// final view is written to out after leaving the alternate screen.
func RunTrace(ctx context.Context, target string, opt followit.Options, out io.Writer, showMPLS bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	events, err := followit.TraceStreamReliable(runCtx, []string{target}, opt)
	if err != nil {
		cancel()
		return err
	}
	m := newTraceModel(target, opt, events)
	m.showMPLS = showMPLS
	prog := tea.NewProgram(m, tea.WithContext(ctx), tea.WithoutSignalHandler())
	finalModel, runErr := prog.Run()
	final := m
	if fm, ok := finalModel.(*traceModel); ok && fm != nil {
		final = fm
	}
	writeFinalViewString(out, final.viewString())
	m.shutdown()
	cancel()
	for range events {
	}
	if final.finalErr != nil {
		return final.finalErr
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(runErr, tea.ErrInterrupted) {
			return nil
		}
		return runErr
	}
	return nil
}

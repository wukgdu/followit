package tui

import (
	"fmt"
	"io"
	"strings"
	"unicode"
)

func runeDisplayWidth(r rune) int {
	if r == 0 || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isWideRune(r rune) bool {
	if r < 0x1100 {
		return false
	}
	return r <= 0x115F ||
		r == 0x2329 || r == 0x232A ||
		(r >= 0x2E80 && r <= 0xA4CF && r != 0x303F) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x1F300 && r <= 0x1FAFF) ||
		(r >= 0x20000 && r <= 0x3FFFD)
}

func displayWidth(s string) int {
	width := 0
	for _, r := range s {
		width += runeDisplayWidth(r)
	}
	return width
}

func runesDisplayWidth(rs []rune) int {
	width := 0
	for _, r := range rs {
		width += runeDisplayWidth(r)
	}
	return width
}

// truncateDisplay returns the longest prefix of s whose display width does not
// exceed width, always preserving complete runes.
func truncateDisplay(s string, width int) string {
	if width <= 0 {
		return ""
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		rw := runeDisplayWidth(r)
		if rw > 0 && used+rw > width {
			break
		}
		b.WriteRune(r)
		used += rw
	}
	return b.String()
}

// wrapWords wraps text to width display cells, breaking at whitespace when
// possible and hard-splitting words that are longer than a full line.
// Continuation lines are indented with indent when it fits.
func wrapWords(text string, width int, indent string) []string {
	if width <= 0 {
		return []string{text}
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{""}
	}
	indentRunes := []rune(indent)
	indentWidth := runesDisplayWidth(indentRunes)
	if indentWidth >= width {
		indentRunes = nil
		indentWidth = 0
	}
	var lines []string
	var line []rune
	lineWidth := 0
	hasWord := false
	startLine := func() {
		line = line[:0]
		lineWidth = 0
		hasWord = false
		if len(lines) > 0 {
			line = append(line, indentRunes...)
			lineWidth = indentWidth
		}
	}
	flush := func() {
		lines = append(lines, string(line))
		startLine()
	}
	startLine()
	for _, word := range words {
		rest := []rune(word)
		for len(rest) > 0 {
			room := width - lineWidth
			if hasWord {
				room--
			}
			restWidth := runesDisplayWidth(rest)
			if restWidth <= room {
				if hasWord {
					line = append(line, ' ')
					lineWidth++
				}
				line = append(line, rest...)
				lineWidth += restWidth
				hasWord = true
				rest = nil
				continue
			}
			if hasWord {
				// Try the word on a fresh line instead of splitting it here.
				flush()
				continue
			}
			if room <= 0 {
				flush()
				continue
			}
			take := 0
			used := 0
			for take < len(rest) {
				rw := runeDisplayWidth(rest[take])
				if rw > 0 && used+rw > room {
					if take == 0 {
						// A single wide rune cannot fit in the remaining cells;
						// place it on its own line to make progress.
						take = 1
						used = rw
					}
					break
				}
				used += rw
				take++
			}
			line = append(line, rest[:take]...)
			lineWidth += used
			rest = rest[take:]
			if len(rest) > 0 {
				flush()
			} else {
				hasWord = true
			}
		}
	}
	if hasWord {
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
	if displayWidth(line) <= width {
		return line
	}
	if width == 1 {
		return "…"
	}
	return truncateDisplay(line, width-1) + "…"
}

func windowTableLines(body []string, selectedLine, maxLines int) []string {
	if len(body) == 0 || maxLines <= 0 {
		return nil
	}
	if len(body) <= maxLines {
		return body
	}
	if maxLines == 1 {
		// Keep the column header visible when there is only one table line.
		return []string{body[0]}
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
	hasBody := len(body) > 0
	tableSlots := 0
	tailSlots := 0
	if hasBody {
		tableSlots = slots
		if len(tail) > 0 {
			// Always keep at least one table line (the header) rather than
			// dropping the entire table when detail/status wrap.
			tableSlots = slots - len(tail)
			if tableSlots < 1 {
				tableSlots = 1
			}
			tailSlots = slots - tableSlots
			if tailSlots > len(tail) {
				tailSlots = len(tail)
			}
		}
	} else {
		tailSlots = slots
		if tailSlots > len(tail) {
			tailSlots = len(tail)
		}
	}
	if tableSlots > 0 {
		middle = append(middle, windowTableLines(body, selectedLine, tableSlots)...)
	}
	if tailSlots > 0 {
		middle = append(middle, tail[:tailSlots]...)
	}
	lines := make([]string, 0, height)
	lines = append(lines, title)
	lines = append(lines, middle...)
	lines = append(lines, footer)
	return lines
}

func writeFinalViewString(w io.Writer, view string) {
	if w == nil || view == "" {
		return
	}
	fmt.Fprintln(w, view)
}

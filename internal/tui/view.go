package tui

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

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

func writeFinalViewString(w io.Writer, view string) {
	if w == nil || view == "" {
		return
	}
	fmt.Fprintln(w, view)
}

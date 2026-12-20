package tui

import (
	"strings"

	"github.com/wukgdu/followit"
)

func formatMPLSStack(entries []followit.MPLSStackEntry) string {
	if len(entries) == 0 {
		return ""
	}
	parts := make([]string, len(entries))
	for i, e := range entries {
		parts[i] = e.String()
	}
	return strings.Join(parts, ", ")
}

package followit

import (
	"fmt"
	"strings"

	"github.com/wukgdu/followit/internal/engine"
)

// MPLSStackEntry is one MPLS label stack entry decoded from an ICMP extension
// object (RFC 4950).
type MPLSStackEntry struct {
	Label uint32 // 20-bit label value
	TC    uint8  // 3-bit Traffic Class (formerly EXP)
	S     bool   // bottom-of-stack bit
	TTL   uint8  // 8-bit MPLS TTL
}

// String formats one entry as Label=<n> TC=<n> S=<0|1> TTL=<n>.
func (e MPLSStackEntry) String() string {
	s := 0
	if e.S {
		s = 1
	}
	return fmt.Sprintf("Label=%d TC=%d S=%d TTL=%d", e.Label, e.TC, s, e.TTL)
}

func convertMPLS(entries []engine.MPLSStackEntry) []MPLSStackEntry {
	if len(entries) == 0 {
		return nil
	}
	out := make([]MPLSStackEntry, len(entries))
	for i, e := range entries {
		out[i] = MPLSStackEntry{Label: e.Label, TC: e.TC, S: e.S, TTL: e.TTL}
	}
	return out
}

func convertMPLSMap(entries map[string][]engine.MPLSStackEntry) map[string][]MPLSStackEntry {
	if len(entries) == 0 {
		return nil
	}
	out := make(map[string][]MPLSStackEntry, len(entries))
	for ip, stack := range entries {
		if len(stack) == 0 {
			continue
		}
		out[ip] = convertMPLS(stack)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func formatMPLSStack(entries []MPLSStackEntry) string {
	if len(entries) == 0 {
		return ""
	}
	parts := make([]string, len(entries))
	for i, e := range entries {
		parts[i] = e.String()
	}
	return strings.Join(parts, ", ")
}

package followit

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

func formatRTT(d time.Duration) string {
	return fmt.Sprintf("%.3f ms", float64(d)/float64(time.Millisecond))
}

func probeDisplayLabel(p Probe) string {
	ip := ""
	if p.Addr != nil {
		ip = p.Addr.String()
	}
	if p.Hostname != "" {
		if ip != "" {
			return fmt.Sprintf("%s (%s)", p.Hostname, ip)
		}
		return p.Hostname
	}
	if ip != "" {
		return ip
	}
	if p.Status == StatusDestination {
		return "target"
	}
	return "???"
}

// FormatTrace writes a classic traceroute-style text rendering of r to w.
// Consecutive responses from the same host share their label; timeouts appear
// as "*", probe errors as "!E".
func FormatTrace(w io.Writer, r *TraceResult) {
	if r == nil {
		return
	}
	maxHops := r.MaxHops
	if maxHops <= 0 {
		if len(r.Hops) > 0 {
			maxHops = r.Hops[len(r.Hops)-1].TTL
		}
		if maxHops <= 0 {
			maxHops = 30
		}
	}
	queries := r.Queries
	if queries <= 0 {
		if len(r.Hops) > 0 && len(r.Hops[0].Probes) > 0 {
			queries = len(r.Hops[0].Probes)
		} else {
			queries = 1
		}
	}
	if r.Addr != nil {
		fmt.Fprintf(w, "followit trace  %s (%s)  protocol: %s  max-hops: %d  probes: %d\n",
			r.Target, r.Addr.String(), r.Protocol.String(), maxHops, queries)
	} else {
		fmt.Fprintf(w, "followit trace  %s  protocol: %s  max-hops: %d  probes: %d\n",
			r.Target, r.Protocol.String(), maxHops, queries)
	}
	for _, hop := range r.Hops {
		FormatTraceHop(w, hop)
	}
}

// FormatTraceHop writes one classic traceroute line for hop to w using the
// same formatting rules as FormatTrace: consecutive responses from the same
// host share their label, timeouts appear as "*", and probe errors as "!E".
func FormatTraceHop(w io.Writer, hop Hop) {
	tokens := make([]string, 0, 1+len(hop.Probes))
	lastLabel := ""
	haveLabel := false
	for _, p := range hop.Probes {
		switch p.Status {
		case StatusTimeout:
			tokens = append(tokens, "*")
			haveLabel = false
		case StatusError:
			tokens = append(tokens, "!E")
			haveLabel = false
		default:
			label := probeDisplayLabel(p)
			if !haveLabel || label != lastLabel {
				tokens = append(tokens, label)
				lastLabel = label
				haveLabel = true
			}
			tokens = append(tokens, formatRTT(p.RTT))
		}
	}
	fmt.Fprintf(w, "%2d  %s\n", hop.TTL, strings.Join(tokens, "  "))
	writeTraceMPLS(w, hop.Probes)
}

func writeTraceMPLS(w io.Writer, probes []Probe) {
	type group struct {
		addr  string
		stack string
	}
	var groups []group
	seen := make(map[string]struct{})
	for _, p := range probes {
		if len(p.MPLS) == 0 {
			continue
		}
		addr := "unknown"
		if p.Addr != nil {
			addr = p.Addr.String()
		}
		stack := formatMPLSStack(p.MPLS)
		key := addr + "\x00" + stack
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		groups = append(groups, group{addr: addr, stack: stack})
	}
	for _, g := range groups {
		fmt.Fprintf(w, "   [MPLS: %s %s]\n", g.addr, g.stack)
	}
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

func mtrHostLabel(h HopStats) string {
	if len(h.Hosts) == 0 {
		return "???"
	}
	parts := make([]string, 0, len(h.Hosts))
	for _, ip := range h.Hosts {
		name := h.Hostnames[ip]
		if name != "" {
			parts = append(parts, name)
		} else {
			parts = append(parts, ip)
		}
	}
	return strings.Join(parts, ", ")
}

// FormatMTRString renders an MTR report as an aligned text table with the
// columns TTL, Host, Loss%, Snt, Last, Avg, Best, Wrst and StDev (times in ms).
func FormatMTRString(r *MTRReport) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	addr := ""
	if r.Addr != nil {
		addr = fmt.Sprintf(" (%s)", r.Addr.String())
	}
	fmt.Fprintf(&b, "followit mtr  %s%s  protocol: %s  cycles: %d\n",
		r.Target, addr, r.Protocol.String(), r.Cycles)
	labels := make([]string, len(r.Hops))
	hostWidth := len("Host")
	for i, h := range r.Hops {
		labels[i] = truncateRunes(mtrHostLabel(h), 48)
		if w := utf8.RuneCountInString(labels[i]); w > hostWidth {
			hostWidth = w
		}
	}
	if hostWidth > 48 {
		hostWidth = 48
	}
	// Build padded header without relying on numeric formatting for TTL.
	headerTTL := "TTL"
	headerHost := "Host"
	padRight := func(s string, width int) string {
		dots := width - utf8.RuneCountInString(s)
		if dots < 0 {
			dots = 0
		}
		return s + strings.Repeat(" ", dots)
	}
	fmt.Fprintf(&b, "%3s  %s  %6s  %4s  %8s  %8s  %8s  %8s  %8s\n",
		headerTTL, padRight(headerHost, hostWidth), "Loss%", "Snt", "Last", "Avg", "Best", "Wrst", "StDev")
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	for i, h := range r.Hops {
		fmt.Fprintf(&b, "%3d  %s  %5.1f%%  %4d  %8.3f  %8.3f  %8.3f  %8.3f  %8.3f\n",
			h.TTL, padRight(labels[i], hostWidth), h.LossPct, h.Sent,
			ms(h.Last), ms(h.Avg), ms(h.Best), ms(h.Worst), ms(h.StDev))
		if len(h.MPLS) > 0 {
			hosts := make([]string, 0, len(h.MPLS))
			for ip := range h.MPLS {
				hosts = append(hosts, ip)
			}
			sort.Strings(hosts)
			for _, ip := range hosts {
				if stack := formatMPLSStack(h.MPLS[ip]); stack != "" {
					fmt.Fprintf(&b, "     [MPLS: %s %s]\n", ip, stack)
				}
			}
		}
	}
	return b.String()
}

// FormatMTR writes FormatMTRString(r) to w.
func FormatMTR(w io.Writer, r *MTRReport) {
	if r == nil {
		return
	}
	_, _ = io.WriteString(w, FormatMTRString(r))
}

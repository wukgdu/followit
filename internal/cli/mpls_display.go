package cli

import "github.com/wukgdu/followit"

func traceHopForDisplay(hop followit.Hop, showMPLS bool) followit.Hop {
	if showMPLS {
		return hop
	}
	hasMPLS := false
	for i := range hop.Probes {
		if len(hop.Probes[i].MPLS) > 0 {
			hasMPLS = true
			break
		}
	}
	if !hasMPLS {
		return hop
	}
	cp := hop
	cp.Probes = append([]followit.Probe(nil), hop.Probes...)
	for i := range cp.Probes {
		cp.Probes[i].MPLS = nil
	}
	return cp
}

func traceResultForDisplay(r *followit.TraceResult, showMPLS bool) *followit.TraceResult {
	if r == nil || showMPLS {
		return r
	}
	hasMPLS := false
	for i := range r.Hops {
		for j := range r.Hops[i].Probes {
			if len(r.Hops[i].Probes[j].MPLS) > 0 {
				hasMPLS = true
				break
			}
		}
		if hasMPLS {
			break
		}
	}
	if !hasMPLS {
		return r
	}
	cp := *r
	cp.Hops = make([]followit.Hop, len(r.Hops))
	for i, hop := range r.Hops {
		cp.Hops[i] = traceHopForDisplay(hop, false)
	}
	return &cp
}

func mtrReportForDisplay(r *followit.MTRReport, showMPLS bool) *followit.MTRReport {
	if r == nil || showMPLS {
		return r
	}
	hasMPLS := false
	for i := range r.Hops {
		if len(r.Hops[i].MPLS) > 0 {
			hasMPLS = true
			break
		}
	}
	if !hasMPLS {
		return r
	}
	cp := *r
	cp.Hops = append([]followit.HopStats(nil), r.Hops...)
	for i := range cp.Hops {
		cp.Hops[i].MPLS = nil
	}
	return &cp
}

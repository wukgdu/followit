package followit

import (
	"encoding/json"
	"errors"
	"io"
	"sort"
	"time"
)

// ExportDocument is the top-level JSON export envelope shared by all modes.
type ExportDocument struct {
	Schema      int           `json:"schema"`       // current = 1
	Tool        string        `json:"tool"`         // "followit"
	Version     string        `json:"version"`      // followit.Version
	GeneratedAt time.Time     `json:"generated_at"` // RFC3339Nano
	Mode        string        `json:"mode"`         // trace|mtr|ping|pmtu|ecmp
	Options     ExportOptions `json:"options"`
	Results     any           `json:"results"`
}

// ExportOptions is the normalized option snapshot embedded in an
// ExportDocument. Mode-specific fields are pointers: nil means the field is
// not applicable to that mode and is omitted; a non-nil pointer is always
// emitted, including zero/false values.
type ExportOptions struct {
	Protocol    string  `json:"protocol"`
	IPVersion   string  `json:"ip_version"`
	FirstHop    int     `json:"first_hop"`
	MaxHops     int     `json:"max_hops"`
	Queries     int     `json:"queries"`
	TimeoutMS   float64 `json:"timeout_ms"`
	Parallel    int     `json:"parallel"`
	Port        int     `json:"port"`
	PayloadSize int     `json:"payload_size"`
	Sequential  bool    `json:"sequential"`
	ResolveRDNS bool    `json:"resolve_rdns"`
	ShowMPLS    bool    `json:"show_mpls"`
	Source      string  `json:"source,omitempty"`

	// Mode-specific fields (pointer + omitempty).
	Cycles               *int     `json:"cycles,omitempty"`
	IntervalMS           *float64 `json:"interval_ms,omitempty"`
	RediscoveryThreshold *int     `json:"rediscovery_threshold,omitempty"`
	Count                *int     `json:"count,omitempty"`
	MaxInFlight          *int     `json:"max_in_flight,omitempty"`
	Retries              *int     `json:"retries,omitempty"`
	MinSize              *int     `json:"min_size,omitempty"`
	MaxSize              *int     `json:"max_size,omitempty"`
	PerHop               *bool    `json:"per_hop,omitempty"`
	Bottleneck           *bool    `json:"bottleneck,omitempty"`
	Flows                *int     `json:"flows,omitempty"`
	FixedChecksum        *bool    `json:"fixed_checksum,omitempty"`
}

// MPLSEntryDTO is one MPLS label stack entry in the JSON schema.
type MPLSEntryDTO struct {
	Label uint32 `json:"label"`
	TC    uint8  `json:"tc"`
	S     bool   `json:"s"`
	TTL   uint8  `json:"ttl"`
}

// ProbeDTO is the JSON representation of one probe result.
type ProbeDTO struct {
	Addr     string         `json:"addr"`
	Hostname *string        `json:"hostname"`
	RTTMS    float64        `json:"rtt_ms"`
	Status   string         `json:"status"`
	TTL      int            `json:"ttl"`
	MPLS     []MPLSEntryDTO `json:"mpls"`
	Err      *string        `json:"err"`
}

// HopDTO is the JSON representation of one trace hop.
type HopDTO struct {
	TTL    int        `json:"ttl"`
	Probes []ProbeDTO `json:"probes"`
}

// TraceResultDTO is the JSON representation of one trace target result.
type TraceResultDTO struct {
	Target   string    `json:"target"`
	Addr     string    `json:"addr"`
	Protocol string    `json:"protocol"`
	MaxHops  int       `json:"max_hops"`
	Queries  int       `json:"queries"`
	Hops     []HopDTO  `json:"hops"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Err      *string   `json:"err"`
}

// HopStatsDTO is the JSON representation of one MTR hop.
type HopStatsDTO struct {
	TTL       int                       `json:"ttl"`
	Hosts     []string                  `json:"hosts"`
	Hostnames map[string]string         `json:"hostnames"`
	MPLS      map[string][]MPLSEntryDTO `json:"mpls"`
	Sent      int                       `json:"sent"`
	Recv      int                       `json:"recv"`
	LossPct   float64                   `json:"loss_pct"`
	LastMS    float64                   `json:"last_ms"`
	AvgMS     float64                   `json:"avg_ms"`
	BestMS    float64                   `json:"best_ms"`
	WorstMS   float64                   `json:"worst_ms"`
	StDevMS   float64                   `json:"stdev_ms"`
}

// MTRReportDTO is the JSON representation of one MTR target report.
type MTRReportDTO struct {
	Target   string        `json:"target"`
	Addr     string        `json:"addr"`
	Protocol string        `json:"protocol"`
	Cycles   int           `json:"cycles"`
	Hops     []HopStatsDTO `json:"hops"`
	Started  time.Time     `json:"started"`
	Finished time.Time     `json:"finished"`
	Err      *string       `json:"err"`
}

// PingResultDTO is the JSON representation of a ping summary.
type PingResultDTO struct {
	Target      string    `json:"target"`
	Addr        string    `json:"addr"`
	PayloadSize int       `json:"payload_size"`
	Sent        int       `json:"sent"`
	Received    int       `json:"received"`
	LossPct     float64   `json:"loss_pct"`
	MinMS       float64   `json:"min_ms"`
	AvgMS       float64   `json:"avg_ms"`
	MaxMS       float64   `json:"max_ms"`
	Started     time.Time `json:"started"`
	Finished    time.Time `json:"finished"`
	Err         *string   `json:"err"`
}

// PMTUHopDTO is the JSON representation of one per-hop PMTU observation.
type PMTUHopDTO struct {
	TTL      int     `json:"ttl"`
	Addr     string  `json:"addr"`
	Hostname *string `json:"hostname"`
	MTU      int     `json:"mtu"`
}

// PMTUResultDTO is the JSON representation of a PMTU result.
type PMTUResultDTO struct {
	Target             string       `json:"target"`
	Addr               string       `json:"addr"`
	Protocol           string       `json:"protocol"`
	MTU                int          `json:"mtu"`
	PayloadMTU         int          `json:"payload_mtu"`
	ReportedMTU        int          `json:"reported_mtu"`
	BottleneckTTL      int          `json:"bottleneck_ttl"`
	BottleneckAddr     string       `json:"bottleneck_addr"`
	BottleneckHostname *string      `json:"bottleneck_hostname"`
	Hops               []PMTUHopDTO `json:"hops"`
	BlackholeSuspected bool         `json:"blackhole_suspected"`
	BlackholeTTL       int          `json:"blackhole_ttl,omitempty"`
	Started            time.Time    `json:"started"`
	Finished           time.Time    `json:"finished"`
	Err                *string      `json:"err"`
}

// PMTUEventDTO is the JSON representation of a PMTU stream event.
type PMTUEventDTO struct {
	Type        string         `json:"type"`
	Target      string         `json:"target"`
	Size        int            `json:"size,omitempty"`
	Kind        string         `json:"kind,omitempty"`
	ReportedMTU int            `json:"reported_mtu,omitempty"`
	Phase       string         `json:"phase,omitempty"`
	Result      *PMTUResultDTO `json:"result,omitempty"`
	Err         *string        `json:"err,omitempty"`
}

// StreamEnvelope is one JSON Lines (JSONL / NDJSON) line: a lightweight event envelope without
// the full report options.
type StreamEnvelope struct {
	Schema      int       `json:"schema"`
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	Mode        string    `json:"mode"`
	GeneratedAt time.Time `json:"generated_at"`
	Seq         int       `json:"seq"`
	Event       any       `json:"event"`
}

// TraceEventDTO is the JSON representation of a trace stream event.
type TraceEventDTO struct {
	Type   string          `json:"type"`
	Target string          `json:"target,omitempty"`
	TTL    int             `json:"ttl,omitempty"`
	Query  *int            `json:"query,omitempty"`
	Addr   string          `json:"addr,omitempty"`
	Probe  *ProbeDTO       `json:"probe,omitempty"`
	Hop    *HopDTO         `json:"hop,omitempty"`
	Result *TraceResultDTO `json:"result,omitempty"`
	Err    *string         `json:"err,omitempty"`
}

// MTREventDTO is the JSON representation of an MTR stream snapshot event.
type MTREventDTO struct {
	Type          string        `json:"type"`
	Target        string        `json:"target"`
	Cycle         int           `json:"cycle"`
	Report        *MTRReportDTO `json:"report"`
	Rediscovering bool          `json:"rediscovering"`
	Done          bool          `json:"done"`
	Err           *string       `json:"err,omitempty"`
}

// NDJSONEncoder writes one JSON Lines (JSONL / NDJSON) event envelope per line. It is stateful and
// holds the per-stream sequence number and clock; it is not safe for concurrent
// use by multiple goroutines.
type NDJSONEncoder struct {
	w       io.Writer
	mode    string
	version string
	now     func() time.Time
	seq     int
}

// NewNDJSONEncoder creates a JSONL / NDJSON encoder for mode ("trace", "mtr", ...). The
// version is followit.Version and timestamps use time.Now.
func NewNDJSONEncoder(w io.Writer, mode string) *NDJSONEncoder {
	return newNDJSONEncoder(w, mode, Version, time.Now)
}

func newNDJSONEncoder(w io.Writer, mode, version string, now func() time.Time) *NDJSONEncoder {
	if now == nil {
		now = time.Now
	}
	return &NDJSONEncoder{w: w, mode: mode, version: version, now: now}
}

func (e *NDJSONEncoder) encode(event any) error {
	if e == nil || e.w == nil {
		return errors.New("followit: nil NDJSON encoder or writer")
	}
	env := StreamEnvelope{
		Schema:      1,
		Tool:        "followit",
		Version:     e.version,
		Mode:        e.mode,
		GeneratedAt: e.now(),
		Seq:         e.seq,
		Event:       event,
	}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	n, err := e.w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	e.seq++
	return nil
}

// EncodeTraceEvent writes one trace stream Event as a JSONL / NDJSON line.
func (e *NDJSONEncoder) EncodeTraceEvent(ev Event) error {
	dto := TraceEventDTO{Target: ev.Target}
	switch ev.Type {
	case EventProbe:
		dto.Type = "probe"
		dto.TTL = ev.TTL
		query := ev.Query
		dto.Query = &query
		if ev.Probe != nil {
			p := convertProbeDTO(*ev.Probe)
			dto.Probe = &p
		}
		dto.Err = errorPtr(ev.Err)
	case EventHop:
		dto.Type = "hop"
		dto.TTL = ev.TTL
		if ev.Hop != nil {
			h := convertHopDTO(*ev.Hop)
			dto.Hop = &h
		}
		dto.Err = errorPtr(ev.Err)
	case EventTargetResolved:
		dto.Type = "target_resolved"
		if ev.Addr != nil {
			dto.Addr = ev.Addr.String()
		}
		dto.Err = errorPtr(ev.Err)
	case EventTargetDone:
		dto.Type = "target_done"
		if ev.Result != nil {
			r := convertTraceResultDTO(ev.Result)
			dto.Result = &r
		}
		dto.Err = errorPtr(ev.Err)
	case EventDone:
		dto.Type = "done"
	default:
		dto.Type = "unknown"
		dto.Err = errorPtr(ev.Err)
	}
	return e.encode(dto)
}

// EncodeMTRSnapshot writes one MTR stream snapshot as a JSONL / NDJSON line.
func (e *NDJSONEncoder) EncodeMTRSnapshot(snap *MTRSnapshot) error {
	if snap == nil {
		return errors.New("followit: nil MTR snapshot")
	}
	dto := MTREventDTO{
		Target: snap.Target,
		Cycle:  snap.Cycle,
		Done:   snap.Done,
		Err:    errorPtr(snap.Err),
	}
	switch {
	case snap.Rediscovering:
		dto.Type = "rediscovering"
		dto.Rediscovering = true
		dto.Report = nil
	case snap.Done:
		dto.Type = "done"
		if snap.Report != nil {
			r := convertMTRReportDTO(snap.Report)
			dto.Report = &r
		}
	default:
		dto.Type = "cycle"
		if snap.Report != nil {
			r := convertMTRReportDTO(snap.Report)
			dto.Report = &r
		}
	}
	return e.encode(dto)
}

// EncodePMTUEvent writes one PMTU stream event as a JSONL / NDJSON line.
func (e *NDJSONEncoder) EncodePMTUEvent(ev PMTUEvent) error {
	dto := PMTUEventDTO{
		Target:      ev.Target,
		Size:        ev.Size,
		Kind:        ev.Kind,
		ReportedMTU: ev.ReportedMTU,
		Phase:       ev.Phase,
		Err:         errorPtr(ev.Err),
	}
	switch ev.Type {
	case PMTUEventProbe:
		dto.Type = "probe"
	case PMTUEventPhase:
		dto.Type = "phase"
	case PMTUEventDone:
		dto.Type = "done"
		if ev.Result != nil {
			r := convertPMTUResultDTO(ev.Result)
			dto.Result = &r
		}
	default:
		dto.Type = "unknown"
	}
	return e.encode(dto)
}

// WriteTraceJSON writes a schema-1 trace export document to w.
func WriteTraceJSON(w io.Writer, results []*TraceResult, opt Options) error {
	norm, err := normalizeTraceOptions(opt)
	if err != nil {
		return err
	}
	return writeTraceJSONAt(w, results, norm, time.Now())
}

func writeTraceJSONAt(w io.Writer, results []*TraceResult, opt Options, generatedAt time.Time) error {
	dtos := make([]TraceResultDTO, 0, len(results))
	for _, r := range results {
		dtos = append(dtos, convertTraceResultDTO(r))
	}
	doc := ExportDocument{
		Schema:      1,
		Tool:        "followit",
		Version:     Version,
		GeneratedAt: generatedAt,
		Mode:        "trace",
		Options:     traceExportOptions(opt),
		Results:     dtos,
	}
	return writeJSONDocument(w, doc)
}

// WriteMTRJSON writes a schema-1 MTR export document to w.
func WriteMTRJSON(w io.Writer, reports []*MTRReport, opt MTROptions) error {
	norm, err := normalizeMTROptions(opt)
	if err != nil {
		return err
	}
	return writeMTRJSONAt(w, reports, norm, time.Now())
}

func writeMTRJSONAt(w io.Writer, reports []*MTRReport, opt MTROptions, generatedAt time.Time) error {
	dtos := make([]MTRReportDTO, 0, len(reports))
	for _, r := range reports {
		dtos = append(dtos, convertMTRReportDTO(r))
	}
	doc := ExportDocument{
		Schema:      1,
		Tool:        "followit",
		Version:     Version,
		GeneratedAt: generatedAt,
		Mode:        "mtr",
		Options:     mtrExportOptions(opt),
		Results:     dtos,
	}
	return writeJSONDocument(w, doc)
}

// WritePingJSON writes a schema-1 ping export document to w.
func WritePingJSON(w io.Writer, result *PingResult, opt PingOptions) error {
	norm, err := normalizePingOptions(opt)
	if err != nil {
		return err
	}
	return writePingJSONAt(w, result, norm, time.Now())
}

func writePingJSONAt(w io.Writer, result *PingResult, opt PingOptions, generatedAt time.Time) error {
	dtos := []PingResultDTO{convertPingResultDTO(result)}
	doc := ExportDocument{
		Schema:      1,
		Tool:        "followit",
		Version:     Version,
		GeneratedAt: generatedAt,
		Mode:        "ping",
		Options:     pingExportOptions(opt),
		Results:     dtos,
	}
	return writeJSONDocument(w, doc)
}

// WritePMTUJSON writes a schema-1 PMTU export document to w.
func WritePMTUJSON(w io.Writer, result *PMTUResult, opt PMTUOptions) error {
	norm, err := normalizePMTUOptions(opt)
	if err != nil {
		return err
	}
	return writePMTUJSONAt(w, result, norm, time.Now())
}

func writePMTUJSONAt(w io.Writer, result *PMTUResult, opt PMTUOptions, generatedAt time.Time) error {
	dtos := []PMTUResultDTO{convertPMTUResultDTO(result)}
	doc := ExportDocument{
		Schema:      1,
		Tool:        "followit",
		Version:     Version,
		GeneratedAt: generatedAt,
		Mode:        "pmtu",
		Options:     pmtuExportOptions(opt),
		Results:     dtos,
	}
	return writeJSONDocument(w, doc)
}

func writeJSONDocument(w io.Writer, doc ExportDocument) error {
	if w == nil {
		return errors.New("followit: nil JSON writer")
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	n, err := w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func traceExportOptions(opt Options) ExportOptions {
	return ExportOptions{
		Protocol:    opt.Protocol.String(),
		IPVersion:   opt.IPVersion.String(),
		FirstHop:    opt.FirstHop,
		MaxHops:     opt.MaxHops,
		Queries:     opt.Queries,
		TimeoutMS:   durationMS(opt.Timeout),
		Parallel:    opt.Parallel,
		Port:        opt.Port,
		PayloadSize: opt.PayloadSize,
		Sequential:  opt.Sequential,
		ResolveRDNS: opt.ResolveRDNS,
		ShowMPLS:    opt.ShowMPLS,
		Source:      opt.Source,
	}
}

func mtrExportOptions(opt MTROptions) ExportOptions {
	e := traceExportOptions(opt.Options)
	cycles := opt.Cycles
	interval := durationMS(opt.Interval)
	threshold := opt.RediscoveryThreshold
	e.Cycles = &cycles
	e.IntervalMS = &interval
	e.RediscoveryThreshold = &threshold
	return e
}

func pingExportOptions(opt PingOptions) ExportOptions {
	count := opt.Count
	interval := durationMS(opt.Interval)
	maxInFlight := opt.MaxInFlight
	return ExportOptions{
		Protocol:    ProtocolICMP.String(),
		IPVersion:   opt.IPVersion.String(),
		TimeoutMS:   durationMS(opt.Timeout),
		PayloadSize: opt.PayloadSize,
		Sequential:  opt.Sequential,
		Source:      opt.Source,
		Count:       &count,
		IntervalMS:  &interval,
		MaxInFlight: &maxInFlight,
	}
}

func pmtuExportOptions(opt PMTUOptions) ExportOptions {
	retries := opt.Retries
	minSize := opt.MinSize
	maxSize := opt.MaxSize
	perHop := opt.PerHop
	bottleneck := opt.Bottleneck
	e := ExportOptions{
		Protocol:    opt.Protocol.String(),
		IPVersion:   opt.IPVersion.String(),
		FirstHop:    opt.FirstHop,
		MaxHops:     opt.MaxHops,
		TimeoutMS:   durationMS(opt.Timeout),
		Port:        opt.Port,
		ResolveRDNS: opt.ResolveRDNS,
		Source:      opt.Source,
		Retries:     &retries,
		MinSize:     &minSize,
		MaxSize:     &maxSize,
		PerHop:      &perHop,
		Bottleneck:  &bottleneck,
	}
	return e
}

func durationMS(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func strPtr(s string) *string {
	v := s
	return &v
}

func errorPtr(err error) *string {
	if err == nil {
		return nil
	}
	return strPtr(err.Error())
}

func hostnamePtr(s string) *string {
	if s == "" {
		return nil
	}
	return strPtr(s)
}

func convertMPLSEntries(entries []MPLSStackEntry) []MPLSEntryDTO {
	out := make([]MPLSEntryDTO, 0, len(entries))
	for _, e := range entries {
		out = append(out, MPLSEntryDTO{Label: e.Label, TC: e.TC, S: e.S, TTL: e.TTL})
	}
	return out
}

func convertProbeDTO(p Probe) ProbeDTO {
	addr := ""
	if p.Addr != nil {
		addr = p.Addr.String()
	}
	return ProbeDTO{
		Addr:     addr,
		Hostname: hostnamePtr(p.Hostname),
		RTTMS:    durationMS(p.RTT),
		Status:   p.Status.String(),
		TTL:      p.TTL,
		MPLS:     convertMPLSEntries(p.MPLS),
		Err:      errorPtr(p.Err),
	}
}

func convertHopDTO(h Hop) HopDTO {
	probes := make([]ProbeDTO, 0, len(h.Probes))
	for _, p := range h.Probes {
		probes = append(probes, convertProbeDTO(p))
	}
	return HopDTO{TTL: h.TTL, Probes: probes}
}

func convertTraceResultDTO(r *TraceResult) TraceResultDTO {
	if r == nil {
		return TraceResultDTO{Hops: []HopDTO{}}
	}
	addr := ""
	if r.Addr != nil {
		addr = r.Addr.String()
	}
	hops := make([]HopDTO, 0, len(r.Hops))
	for _, h := range r.Hops {
		hops = append(hops, convertHopDTO(h))
	}
	return TraceResultDTO{
		Target:   r.Target,
		Addr:     addr,
		Protocol: r.Protocol.String(),
		MaxHops:  r.MaxHops,
		Queries:  r.Queries,
		Hops:     hops,
		Started:  r.Started,
		Finished: r.Finished,
		Err:      errorPtr(r.Err),
	}
}

func convertMPLSMapDTO(m map[string][]MPLSStackEntry) map[string][]MPLSEntryDTO {
	out := make(map[string][]MPLSEntryDTO, len(m))
	for k, entries := range m {
		out[k] = convertMPLSEntries(entries)
	}
	return out
}

func convertMTRReportDTO(r *MTRReport) MTRReportDTO {
	if r == nil {
		return MTRReportDTO{Hops: []HopStatsDTO{}}
	}
	addr := ""
	if r.Addr != nil {
		addr = r.Addr.String()
	}
	hops := make([]HopStatsDTO, 0, len(r.Hops))
	for _, h := range r.Hops {
		hosts := append([]string(nil), h.Hosts...)
		if hosts == nil {
			hosts = make([]string, 0)
		}
		sort.Strings(hosts)
		hostnames := make(map[string]string, len(h.Hostnames))
		for k, v := range h.Hostnames {
			if v != "" {
				hostnames[k] = v
			}
		}
		hops = append(hops, HopStatsDTO{
			TTL:       h.TTL,
			Hosts:     hosts,
			Hostnames: hostnames,
			MPLS:      convertMPLSMapDTO(h.MPLS),
			Sent:      h.Sent,
			Recv:      h.Recv,
			LossPct:   h.LossPct,
			LastMS:    durationMS(h.Last),
			AvgMS:     durationMS(h.Avg),
			BestMS:    durationMS(h.Best),
			WorstMS:   durationMS(h.Worst),
			StDevMS:   durationMS(h.StDev),
		})
	}
	return MTRReportDTO{
		Target:   r.Target,
		Addr:     addr,
		Protocol: r.Protocol.String(),
		Cycles:   r.Cycles,
		Hops:     hops,
		Started:  r.Started,
		Finished: r.Finished,
		Err:      errorPtr(r.Err),
	}
}

func convertPMTUResultDTO(r *PMTUResult) PMTUResultDTO {
	if r == nil {
		return PMTUResultDTO{Hops: []PMTUHopDTO{}}
	}
	addr := ""
	if r.Addr != nil {
		addr = r.Addr.String()
	}
	bottleneckAddr := ""
	if r.BottleneckAddr != nil {
		bottleneckAddr = r.BottleneckAddr.String()
	}
	hops := make([]PMTUHopDTO, 0, len(r.Hops))
	for _, h := range r.Hops {
		hAddr := ""
		if h.Addr != nil {
			hAddr = h.Addr.String()
		}
		hops = append(hops, PMTUHopDTO{
			TTL:      h.TTL,
			Addr:     hAddr,
			Hostname: hostnamePtr(h.Hostname),
			MTU:      h.MTU,
		})
	}
	return PMTUResultDTO{
		Target:             r.Target,
		Addr:               addr,
		Protocol:           r.Protocol.String(),
		MTU:                r.MTU,
		PayloadMTU:         r.PayloadMTU,
		ReportedMTU:        r.ReportedMTU,
		BottleneckTTL:      r.BottleneckTTL,
		BottleneckAddr:     bottleneckAddr,
		BottleneckHostname: hostnamePtr(r.BottleneckHostname),
		Hops:               hops,
		BlackholeSuspected: r.BlackholeSuspected,
		BlackholeTTL:       r.BlackholeTTL,
		Started:            r.Started,
		Finished:           r.Finished,
		Err:                errorPtr(r.Err),
	}
}

func convertPingResultDTO(r *PingResult) PingResultDTO {
	if r == nil {
		return PingResultDTO{}
	}
	addr := ""
	if r.Addr != nil {
		addr = r.Addr.String()
	}
	return PingResultDTO{
		Target:      r.Target,
		Addr:        addr,
		PayloadSize: r.PayloadSize,
		Sent:        r.Sent,
		Received:    r.Received,
		LossPct:     r.LossPct,
		MinMS:       durationMS(r.Min),
		AvgMS:       durationMS(r.Avg),
		MaxMS:       durationMS(r.Max),
		Started:     r.Started,
		Finished:    r.Finished,
		Err:         errorPtr(r.Err),
	}
}

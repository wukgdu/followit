package followit

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestWriteTraceJSONDeterministicAndSchema(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 22, 0, 0, 1, 0, time.UTC)
	gen := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	results := []*TraceResult{{
		Target:   "example.com",
		Addr:     net.ParseIP("192.0.2.1"),
		Protocol: ProtocolUDP,
		MaxHops:  5,
		Queries:  2,
		Started:  t0,
		Finished: t1,
		Err:      errors.New("target failed"),
		Hops: []Hop{{
			TTL: 1,
			Probes: []Probe{
				{Status: StatusTimeout},
				{
					Addr:     net.ParseIP("192.0.2.2"),
					Hostname: "r2.example",
					RTT:      1500 * time.Microsecond,
					TTL:      57,
					Status:   StatusHop,
					MPLS: []MPLSStackEntry{{
						Label: 100048, TC: 2, S: true, TTL: 4,
					}},
				},
			},
		}},
	}}
	opt := Options{
		Protocol: ProtocolUDP, IPVersion: IPv4, FirstHop: 1, MaxHops: 5,
		Queries: 2, Timeout: 2500 * time.Millisecond, Parallel: 8, Port: 53,
		PayloadSize: 16, Sequential: true, ResolveRDNS: true, ShowMPLS: true,
		Source: "127.0.0.1",
	}
	var buf bytes.Buffer
	if err := writeTraceJSONAt(&buf, results, opt, gen); err != nil {
		t.Fatal(err)
	}
	want := `{"schema":1,"tool":"followit","version":"0.6.1","generated_at":"2026-12-22T01:02:03Z","mode":"trace","options":{"protocol":"udp","ip_version":"ipv4","first_hop":1,"max_hops":5,"queries":2,"timeout_ms":2500,"parallel":8,"port":53,"payload_size":16,"sequential":true,"resolve_rdns":true,"show_mpls":true,"source":"127.0.0.1"},"results":[{"target":"example.com","addr":"192.0.2.1","protocol":"udp","max_hops":5,"queries":2,"hops":[{"ttl":1,"probes":[{"addr":"","hostname":null,"rtt_ms":0,"status":"timeout","ttl":0,"mpls":[],"err":null},{"addr":"192.0.2.2","hostname":"r2.example","rtt_ms":1.5,"status":"hop","ttl":57,"mpls":[{"label":100048,"tc":2,"s":true,"ttl":4}],"err":null}]}],"started":"2026-12-22T00:00:00Z","finished":"2026-12-22T00:00:01Z","err":"target failed"}]}` + "\n"
	if got := buf.String(); got != want {
		t.Fatalf("trace JSON mismatch:\ngot  %s\nwant %s", got, want)
	}
	var again bytes.Buffer
	if err := writeTraceJSONAt(&again, results, opt, gen); err != nil {
		t.Fatal(err)
	}
	if again.String() != want {
		t.Fatal("trace JSON output is not deterministic")
	}
}

func TestWriteMTRJSONCollectionsAndSorting(t *testing.T) {
	gen := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	report := &MTRReport{
		Target:   "example.com",
		Addr:     net.ParseIP("203.0.113.5"),
		Protocol: ProtocolICMP,
		Cycles:   2,
		Started:  gen,
		Finished: gen,
		Hops: []HopStats{
			{TTL: 1, Hosts: []string{"192.0.2.9", "192.0.2.2"}, Hostnames: map[string]string{}, MPLS: map[string][]MPLSStackEntry{}},
			{
				TTL:       2,
				Hosts:     []string{"198.51.100.2", "198.51.100.1"},
				Hostnames: map[string]string{"198.51.100.2": "b.example", "198.51.100.1": "a.example"},
				MPLS: map[string][]MPLSStackEntry{
					"198.51.100.2": {{Label: 2, TC: 1, S: true, TTL: 2}},
					"198.51.100.1": {{Label: 1, TC: 0, S: false, TTL: 1}},
				},
				Sent: 4, Recv: 3, LossPct: 25, Last: time.Millisecond, Avg: 2 * time.Millisecond,
				Best: time.Millisecond, Worst: 3 * time.Millisecond, StDev: 500 * time.Microsecond,
			},
		},
	}
	opt := MTROptions{Options: Options{
		Protocol: ProtocolICMP, IPVersion: IPv4, FirstHop: 1, MaxHops: 30,
		Queries: 1, Timeout: time.Second, Parallel: 32,
	}, Cycles: 2, Interval: time.Second, RediscoveryThreshold: 3}
	var buf bytes.Buffer
	if err := writeMTRJSONAt(&buf, []*MTRReport{report}, opt, gen); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`"mode":"mtr"`,
		`"hosts":["192.0.2.2","192.0.2.9"]`,
		`"hosts":["198.51.100.1","198.51.100.2"]`,
		`"hostnames":{}`,
		`"mpls":{}`,
		`"hostnames":{"198.51.100.1":"a.example","198.51.100.2":"b.example"}`,
		`"mpls":{"198.51.100.1":[{"label":1,"tc":0,"s":false,"ttl":1}],"198.51.100.2":[{"label":2,"tc":1,"s":true,"ttl":2}]}`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("MTR JSON missing %q:\n%s", want, out)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid MTR JSON: %v", err)
	}
	if doc["schema"].(float64) != 1 || doc["tool"] != "followit" {
		t.Fatalf("MTR envelope = %#v", doc)
	}
	if _, ok := doc["options"].(map[string]any)["rediscovery_threshold"]; !ok {
		t.Fatalf("MTR options missing rediscovery_threshold: %s", out)
	}
}

func TestWritePingJSONAndEmptyTraceResults(t *testing.T) {
	gen := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	var buf bytes.Buffer
	if err := writeTraceJSONAt(&buf, nil, Options{
		Protocol: ProtocolICMP, IPVersion: IPAny, FirstHop: 1, MaxHops: 30,
		Queries: 3, Timeout: 3 * time.Second, Parallel: 32, PayloadSize: 56,
	}, gen); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results":[]`) {
		t.Fatalf("empty trace results not []: %s", buf.String())
	}

	buf.Reset()
	result := &PingResult{
		Target: "example.com", Addr: net.ParseIP("203.0.113.9"),
		PayloadSize: 56, Sent: 3, Received: 2, LossPct: 33.3,
		Min: time.Millisecond, Avg: 2 * time.Millisecond, Max: 3 * time.Millisecond,
		Started: gen, Finished: gen,
	}
	opt := PingOptions{IPVersion: IPv4, PayloadSize: 56, Timeout: 3 * time.Second, Interval: time.Second, MaxInFlight: 32, Source: "127.0.0.1"}
	if err := writePingJSONAt(&buf, result, opt, gen); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`"mode":"ping"`,
		`"results":[{"target":"example.com","addr":"203.0.113.9","payload_size":56,"sent":3,"received":2,"loss_pct":33.3`,
		`"count":0`,
		`"interval_ms":1000`,
		`"max_in_flight":32`,
		`"source":"127.0.0.1"`,
		`"err":null`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ping JSON missing %q:\n%s", want, out)
		}
	}
}

func TestWriteJSONRejectsInvalidOptions(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTraceJSON(&buf, nil, Options{MaxHops: 999}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("WriteTraceJSON invalid err = %v", err)
	}
	if err := WriteMTRJSON(&buf, nil, MTROptions{Options: Options{MaxHops: 999}}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("WriteMTRJSON invalid err = %v", err)
	}
	if err := WritePingJSON(&buf, nil, PingOptions{Interval: time.Nanosecond}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("WritePingJSON invalid err = %v", err)
	}
}

func TestNDJSONEncoderTraceAndMTR(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC) }
	var buf bytes.Buffer
	enc := newNDJSONEncoder(&buf, "trace", "0.6.1", now)

	probe := &Probe{Status: StatusTimeout}
	if err := enc.EncodeTraceEvent(Event{Type: EventProbe, Target: "example.com", TTL: 1, Query: 0, Probe: probe}); err != nil {
		t.Fatal(err)
	}
	if err := enc.EncodeTraceEvent(Event{Type: EventTargetResolved, Target: "example.com", Addr: net.ParseIP("203.0.113.5")}); err != nil {
		t.Fatal(err)
	}
	if err := enc.EncodeTraceEvent(Event{Type: EventDone}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("trace NDJSON lines = %d: %q", len(lines), buf.String())
	}
	for i, line := range lines {
		var env StreamEnvelope
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		if env.Schema != 1 || env.Tool != "followit" || env.Version != "0.6.1" ||
			env.Mode != "trace" || env.Seq != i {
			t.Fatalf("line %d envelope = %+v", i, env)
		}
	}
	if !strings.Contains(lines[0], `"type":"probe"`) || !strings.Contains(lines[0], `"query":0`) ||
		!strings.Contains(lines[1], `"addr":"203.0.113.5"`) ||
		!strings.Contains(lines[2], `"type":"done"`) ||
		strings.Contains(lines[1], `"query"`) || strings.Contains(lines[2], `"err"`) {
		t.Fatalf("unexpected trace NDJSON payloads:\n%s", buf.String())
	}

	buf.Reset()
	enc = newNDJSONEncoder(&buf, "mtr", "0.6.1", now)
	if err := enc.EncodeMTRSnapshot(&MTRSnapshot{Target: "example.com", Cycle: 1, Rediscovering: true}); err != nil {
		t.Fatal(err)
	}
	if err := enc.EncodeMTRSnapshot(&MTRSnapshot{
		Target: "example.com", Cycle: 1,
		Report: &MTRReport{Target: "example.com", Protocol: ProtocolICMP, Cycles: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := enc.EncodeMTRSnapshot(&MTRSnapshot{
		Target: "example.com", Cycle: 1, Done: true,
		Report: &MTRReport{Target: "example.com", Protocol: ProtocolICMP, Cycles: 1},
	}); err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 ||
		!strings.Contains(lines[0], `"type":"rediscovering"`) || !strings.Contains(lines[0], `"report":null`) ||
		!strings.Contains(lines[1], `"type":"cycle"`) || !strings.Contains(lines[2], `"type":"done"`) {
		t.Fatalf("unexpected MTR NDJSON:\n%s", buf.String())
	}
	for i, line := range lines {
		var env StreamEnvelope
		if err := json.Unmarshal([]byte(line), &env); err != nil || env.Seq != i {
			t.Fatalf("MTR line %d invalid: %v %s", i, err, line)
		}
		var raw struct {
			Event map[string]json.RawMessage `json:"event"`
		}
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatal(err)
		}
		if _, ok := raw.Event["err"]; ok {
			t.Fatalf("MTR line %d emitted nil err: %s", i, line)
		}
	}
}

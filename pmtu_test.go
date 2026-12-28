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

func TestNormalizePMTUOptions(t *testing.T) {
	opt, err := normalizePMTUOptions(PMTUOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if opt.Protocol != ProtocolICMP || opt.IPVersion != IPAny || opt.Port != 33434 ||
		opt.Timeout != 2*time.Second || opt.Retries != 2 || opt.MinSize != 8 ||
		opt.MaxSize != 65507 || opt.FirstHop != 1 || opt.MaxHops != 30 {
		t.Fatalf("defaults = %+v", opt)
	}
	opt, err = normalizePMTUOptions(PMTUOptions{
		Protocol: ProtocolUDP, IPVersion: IPv6, Port: 53, Timeout: time.Second,
		Retries: 10, MinSize: 8, MaxSize: 65527, PerHop: true, FirstHop: 2, MaxHops: 8,
		Source: "::1", ResolveRDNS: true,
	})
	if err != nil || opt.Protocol != ProtocolUDP || opt.IPVersion != IPv6 || opt.Port != 53 ||
		opt.Retries != 10 || opt.MaxSize != 65527 || !opt.PerHop || opt.FirstHop != 2 || opt.MaxHops != 8 {
		t.Fatalf("explicit = %+v, %v", opt, err)
	}
	bottleneck, err := normalizePMTUOptions(PMTUOptions{Bottleneck: true})
	if err != nil || !bottleneck.Bottleneck || bottleneck.PerHop {
		t.Fatalf("bottleneck option = %+v, %v", bottleneck, err)
	}
	zeroRetries, err := normalizePMTUOptions(PMTUOptions{Retries: 0, RetriesSet: true})
	if err != nil || zeroRetries.Retries != 0 || !zeroRetries.RetriesSet {
		t.Fatalf("explicit zero retries = %+v, %v", zeroRetries, err)
	}
	for _, c := range []PMTUOptions{
		{Protocol: ProtocolTCP},
		{Protocol: Protocol(99)},
		{IPVersion: IPVersion(9)},
		{Port: -1},
		{Port: 70000},
		{Timeout: -time.Second},
		{Retries: -1},
		{Retries: 11},
		{MinSize: 7},
		{MaxSize: -1},
		{MaxSize: 65508},
		{IPVersion: IPv6, MaxSize: 65528},
		{MinSize: 100, MaxSize: 50},
		{FirstHop: 10, MaxHops: 5},
		{Source: "bad"},
		{Source: "::1", IPVersion: IPv4},
		{Source: "127.0.0.1", IPVersion: IPv6},
		{PerHop: true, Bottleneck: true},
	} {
		if _, err := normalizePMTUOptions(c); !errors.Is(err, ErrInvalidArg) {
			t.Fatalf("normalizePMTUOptions(%+v) err = %v, want ErrInvalidArg", c, err)
		}
	}
}

func TestWritePMTUJSONAndNDJSONEvent(t *testing.T) {
	gen := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	result := &PMTUResult{
		Target: "example.com", Addr: net.ParseIP("203.0.113.9"), Protocol: ProtocolUDP,
		MTU: 1492, PayloadMTU: 1464, ReportedMTU: 1500,
		BottleneckTTL: 2, BottleneckAddr: net.ParseIP("192.0.2.1"), BottleneckHostname: "r1.example",
		Hops: []PMTUHop{
			{TTL: 1, Addr: net.ParseIP("192.0.2.1"), Hostname: "r1.example", MTU: 1500},
			{TTL: 2, Addr: nil, MTU: 0},
		},
		BlackholeSuspected: true, BlackholeTTL: 3,
		Started: gen, Finished: gen, Err: errors.New("probe issue"),
	}
	opt := PMTUOptions{
		Protocol: ProtocolUDP, IPVersion: IPv4, Port: 33434, Timeout: 2 * time.Second,
		Retries: 2, MinSize: 8, MaxSize: 1500, PerHop: true, FirstHop: 1, MaxHops: 30,
	}
	var buf bytes.Buffer
	if err := writePMTUJSONAt(&buf, result, opt, gen); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`"mode":"pmtu"`,
		`"protocol":"udp"`,
		`"mtu":1492,"payload_mtu":1464,"reported_mtu":1500,"bottleneck_ttl":2,"bottleneck_addr":"192.0.2.1","bottleneck_hostname":"r1.example"`,
		`"hops":[{"ttl":1,"addr":"192.0.2.1","hostname":"r1.example","mtu":1500},{"ttl":2,"addr":"","hostname":null,"mtu":0}]`,
		`"blackhole_suspected":true,"blackhole_ttl":3`,
		`"err":"probe issue"`,
		`"retries":2,"min_size":8,"max_size":1500,"per_hop":true,"bottleneck":false`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("PMTU JSON missing %q:\n%s", want, out)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid PMTU JSON: %v", err)
	}

	now := func() time.Time { return gen }
	buf.Reset()
	enc := newNDJSONEncoder(&buf, "pmtu", "0.6.0", now)
	if err := enc.EncodePMTUEvent(PMTUEvent{Type: PMTUEventPhase, Target: "example.com", Phase: "binary_search"}); err != nil {
		t.Fatal(err)
	}
	if err := enc.EncodePMTUEvent(PMTUEvent{Type: PMTUEventProbe, Target: "example.com", Size: 1464, Kind: "reached"}); err != nil {
		t.Fatal(err)
	}
	if err := enc.EncodePMTUEvent(PMTUEvent{Type: PMTUEventDone, Target: "example.com", Result: result}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], `"type":"phase"`) ||
		!strings.Contains(lines[0], `"phase":"binary_search"`) ||
		!strings.Contains(lines[1], `"type":"probe"`) || !strings.Contains(lines[1], `"size":1464`) ||
		!strings.Contains(lines[2], `"type":"done"`) || !strings.Contains(lines[2], `"mtu":1492`) {
		t.Fatalf("unexpected PMTU NDJSON:\n%s", buf.String())
	}
	for i, line := range lines {
		var env StreamEnvelope
		if err := json.Unmarshal([]byte(line), &env); err != nil || env.Seq != i || env.Mode != "pmtu" {
			t.Fatalf("PMTU line %d invalid: %v %s", i, err, line)
		}
	}
	opt = PMTUOptions{Protocol: ProtocolUDP, IPVersion: IPv4, Port: 33434, Timeout: 2 * time.Second, Retries: 2, MinSize: 8, MaxSize: 1500, Bottleneck: true, FirstHop: 1, MaxHops: 30}
	var bout bytes.Buffer
	if err := writePMTUJSONAt(&bout, result, opt, gen); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bout.String(), `"per_hop":false,"bottleneck":true`) {
		t.Fatalf("bottleneck JSON options = %s", bout.String())
	}
	if err := WritePMTUJSON(&buf, nil, PMTUOptions{Protocol: ProtocolTCP}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("invalid WritePMTUJSON err = %v", err)
	}
}

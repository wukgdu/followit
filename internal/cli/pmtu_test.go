package cli

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wukgdu/followit"
)

func TestParsePMTUArgsDefaultsAndFlags(t *testing.T) {
	cfg, help, err := parsePMTUArgs([]string{"example.com"})
	if help || err != nil {
		t.Fatalf("parse pmtu: help=%v err=%v", help, err)
	}
	if cfg.target != "example.com" || cfg.opt.Protocol != followit.ProtocolUDP ||
		cfg.opt.Port != 33434 || cfg.opt.Timeout != 2*time.Second ||
		cfg.opt.Retries != 2 || cfg.opt.MinSize != 8 || cfg.opt.MaxSize != 0 ||
		cfg.opt.FirstHop != 1 || cfg.opt.MaxHops != 30 || cfg.opt.IPVersion != followit.IPAny {
		t.Fatalf("defaults = %+v", cfg)
	}
	cfg, _, err = parsePMTUArgs([]string{
		"-p", "icmp", "-6", "-P", "53", "-w", "500ms", "--retries", "10",
		"--min-size", "20", "--max-size", "1500", "--per-hop", "-f", "2", "-m", "8",
		"--source", "::1", "--rdns", "--json", "--stream", "--output", "out.ndjson", "::1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.opt.Protocol != followit.ProtocolICMP || cfg.opt.IPVersion != followit.IPv6 ||
		cfg.opt.Port != 53 || cfg.opt.Timeout != 500*time.Millisecond ||
		cfg.opt.Retries != 10 || cfg.opt.MinSize != 20 || cfg.opt.MaxSize != 1500 ||
		!cfg.opt.PerHop || cfg.opt.FirstHop != 2 || cfg.opt.MaxHops != 8 ||
		cfg.opt.Source != "::1" || !cfg.opt.ResolveRDNS || !cfg.jsonOutput || !cfg.stream ||
		cfg.output != "out.ndjson" {
		t.Fatalf("explicit cfg = %+v", cfg)
	}
	cfg, _, err = parsePMTUArgs([]string{"--retries", "0", "example.com"})
	if err != nil || cfg.opt.Retries != 0 || !cfg.opt.RetriesSet {
		t.Fatalf("zero retries cfg = %+v err=%v", cfg, err)
	}
	cfg, _, err = parsePMTUArgs([]string{"--bottleneck", "example.com"})
	if err != nil || !cfg.opt.Bottleneck || cfg.opt.PerHop {
		t.Fatalf("bottleneck cfg = %+v err=%v", cfg, err)
	}
	for _, args := range [][]string{
		{},
		{"a", "b"},
		{"--protocol", "tcp", "example.com"},
		{"-4", "-6", "example.com"},
		{"--port", "0", "example.com"},
		{"--timeout", "0s", "example.com"},
		{"--retries", "-1", "example.com"},
		{"--retries", "11", "example.com"},
		{"--min-size", "7", "example.com"},
		{"--max-size", "65508", "example.com"},
		{"--min-size", "100", "--max-size", "50", "example.com"},
		{"--per-hop", "--bottleneck", "example.com"},
		{"--first-hop", "0", "example.com"},
		{"--max-hops", "256", "example.com"},
		{"--first-hop", "20", "--max-hops", "10", "example.com"},
		{"--source", "bad", "example.com"},
		{"--source", "::1", "-4", "example.com"},
		{"example.com", "--rdns"},
	} {
		if _, help, err := parsePMTUArgs(args); help || err == nil || !errors.Is(err, followit.ErrInvalidArg) &&
			!strings.Contains(err.Error(), "missing target") && !strings.Contains(err.Error(), "single target") &&
			!strings.Contains(err.Error(), "flags must precede") {
			t.Fatalf("parsePMTUArgs(%v) help=%v err=%v, want usage error", args, help, err)
		}
	}
	if _, help, err := parsePMTUArgs([]string{"-h"}); !help || err != nil {
		t.Fatalf("pmtu -h = %v, %v", help, err)
	}
	if _, _, err := parsePMTUArgs([]string{"-6", "--max-size", "65527", "::1"}); err != nil {
		t.Fatalf("IPv6 max size rejected: %v", err)
	}
}

func TestWritePMTUText(t *testing.T) {
	r := &followit.PMTUResult{
		Target: "example.com", Addr: net.ParseIP("203.0.113.9"), Protocol: followit.ProtocolUDP,
		MTU: 1492, PayloadMTU: 1464, ReportedMTU: 1500,
		BottleneckTTL: 2, BottleneckAddr: net.ParseIP("192.0.2.1"), BottleneckHostname: "r1.example",
		Hops: []followit.PMTUHop{
			{TTL: 1, Addr: net.ParseIP("192.0.2.1"), Hostname: "r1.example", MTU: 1500},
			{TTL: 2, Addr: net.ParseIP("192.0.2.2"), MTU: 0},
		},
		BlackholeSuspected: true, BlackholeTTL: 3,
	}
	var buf bytes.Buffer
	writePMTUText(&buf, r, true)
	out := buf.String()
	for _, want := range []string{
		"followit pmtu  example.com (203.0.113.9)  protocol: udp  path-mtu: 1492  payload: 1464",
		"bottleneck: hop 2 (r1.example (192.0.2.1))  reported-mtu: 1500",
		"TTL  Addr  MTU",
		"  1  r1.example (192.0.2.1)  1500",
		"  2  192.0.2.2  0",
		"warning: PMTU blackhole suspected at hop 3",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("PMTU text missing %q:\n%s", want, out)
		}
	}
	buf.Reset()
	writePMTUText(&buf, r, false)
	if strings.Contains(buf.String(), "TTL  Addr  MTU") || !strings.Contains(buf.String(), "warning: PMTU blackhole") {
		t.Fatalf("non-per-hop text = %q", buf.String())
	}
}

func TestUsagePMTUAndHelp(t *testing.T) {
	var buf bytes.Buffer
	usageGeneral(&buf)
	for _, want := range []string{"followit pmtu", "--per-hop", "--bottleneck", "--retries", "--min-size", "--max-size", "--stream"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("general usage missing %q:\n%s", want, buf.String())
		}
	}
	buf.Reset()
	usagePMTU(&buf)
	for _, want := range []string{"followit pmtu", "--protocol", "--per-hop", "--bottleneck", "--json", "--stream", "--output", "--retries"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("usagePMTU missing %q:\n%s", want, buf.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if code := Run(nil, []string{"help", "pmtu"}, nil, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "followit pmtu") {
		t.Fatalf("help pmtu code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
}

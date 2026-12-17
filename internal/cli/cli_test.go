package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wukgdu/followit"
)

func TestRunMetaCommands(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout []string
		wantStderr []string
	}{
		{"no args", nil, 2, nil, []string{"Usage:"}},
		{"version", []string{"version"}, 0, []string{"followit 0.2.0"}, nil},
		{"version help", []string{"version", "-h"}, 0, []string{"Usage: followit version"}, nil},
		{"version alias help", []string{"version", "--help"}, 0, []string{"Usage: followit version"}, nil},
		{"version extra", []string{"version", "x"}, 2, nil, []string{"takes no arguments"}},
		{"help general", []string{"help"}, 0, []string{"Usage:", "followit trace", "followit mtr"}, nil},
		{"help trace", []string{"help", "trace"}, 0, []string{"followit trace", "-p, --protocol"}, nil},
		{"help mtr", []string{"help", "mtr"}, 0, []string{"followit mtr", "--stream"}, nil},
		{"help version", []string{"help", "version"}, 0, []string{"followit version"}, nil},
		{"help help", []string{"help", "help"}, 0, []string{"Usage:"}, nil},
		{"help unknown", []string{"help", "bogus"}, 2, nil, []string{"unknown command"}},
		{"trace help", []string{"trace", "-h"}, 0, []string{"Usage:", "-m, --max-hops", "Trace flags:", "--stream"}, nil},
		{"default trace help", []string{"--help"}, 0, []string{"followit trace", "--rdns"}, nil},
		{"mtr help", []string{"mtr", "-h"}, 0, []string{"followit mtr", "--report", "-c, --cycles"}, nil},
		{"unknown trace flag", []string{"trace", "--nope"}, 2, nil, []string{"flag provided but not defined"}},
		{"mtr unknown flag", []string{"mtr", "--nope"}, 2, nil, []string{"flag provided but not defined"}},
		{"trace missing target", []string{"trace", "--rdns"}, 2, nil, []string{"missing target"}},
		{"mtr missing target", []string{"mtr", "--report"}, 2, nil, []string{"missing target"}},
		{"trace invalid protocol", []string{"trace", "-p", "sctp", "1.1.1.1"}, 2, nil, []string{"unknown protocol"}},
		{"trace flags after target", []string{"1.1.1.1", "--rdns"}, 2, nil, []string{"flags must precede targets"}},
		{"trace flags after multi targets", []string{"trace", "a", "b", "-4"}, 2, nil, []string{"flags must precede targets"}},
		{"mtr flags after target", []string{"mtr", "1.1.1.1", "--report"}, 2, nil, []string{"flags must precede targets"}},
		{"trace invalid ipv4+ipv6", []string{"trace", "-4", "-6", "1.1.1.1"}, 2, nil, []string{"mutually exclusive"}},
		{"mtr invalid ipv4+ipv6", []string{"mtr", "-4", "-6", "1.1.1.1"}, 2, nil, []string{"mutually exclusive"}},
		{"trace invalid payload", []string{"trace", "--payload-size", "4", "1.1.1.1"}, 2, nil, []string{"payload size"}},
		{"trace port too large", []string{"trace", "-P", "70000", "1.1.1.1"}, 2, nil, []string{"port must be"}},
		{"trace max hops too large", []string{"trace", "-m", "300", "1.1.1.1"}, 2, nil, []string{"max hops"}},
		{"trace bad source", []string{"trace", "--source", "not-ip", "1.1.1.1"}, 2, nil, []string{"invalid source"}},
		{"trace source mismatch", []string{"trace", "-6", "--source", "127.0.0.1", "::1"}, 2, nil, []string{"IPv4 source"}},
		{"mtr report+stream", []string{"mtr", "--report", "--stream", "1.1.1.1"}, 2, nil, []string{"mutually exclusive"}},
		{"mtr tui+report", []string{"mtr", "--tui", "--report", "1.1.1.1"}, 2, nil, []string{"cannot be combined"}},
		{"mtr tui+stream", []string{"mtr", "--tui", "--stream", "1.1.1.1"}, 2, nil, []string{"cannot be combined"}},
		{"mtr tui non-tty", []string{"mtr", "--tui", "1.1.1.1"}, 2, nil, []string{"requires a terminal"}},
		{"mtr stream multi target", []string{"mtr", "--stream", "a", "b"}, 2, nil, []string{"single target only"}},
		{"mtr tui multi target", []string{"mtr", "--tui", "a", "b"}, 2, nil, []string{"single target only"}},
		{"mtr negative cycles", []string{"mtr", "-c", "-1", "1.1.1.1"}, 2, nil, []string{"cycles must not be negative"}},
		{"mtr bad duration", []string{"mtr", "-i", "abc", "1.1.1.1"}, 2, nil, []string{"invalid value"}},
		{"trace stream multi target", []string{"trace", "--stream", "a", "b"}, 2, nil, []string{"--stream supports a single target only"}},
		{"trace dash target via terminator", []string{"trace", "--", "-weird"}, 1, nil, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "trace dash target via terminator" {
				// Avoid actually probing: only verify parse accepts the target.
				cfg, help, err := parseTraceArgs(tc.args[1:])
				if help || err != nil || len(cfg.targets) != 1 || cfg.targets[0] != "-weird" {
					t.Fatalf("parse = %+v help=%v err=%v", cfg, help, err)
				}
				return
			}
			var stdout, stderr bytes.Buffer
			code := Run(ctx, tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d\nstdout=%s\nstderr=%s", code, tc.wantCode, stdout.String(), stderr.String())
			}
			for _, w := range tc.wantStdout {
				if !strings.Contains(stdout.String(), w) {
					t.Fatalf("stdout missing %q:\n%s", w, stdout.String())
				}
			}
			for _, w := range tc.wantStderr {
				if !strings.Contains(stderr.String(), w) {
					t.Fatalf("stderr missing %q:\n%s", w, stderr.String())
				}
			}
		})
	}
}

func TestParseTraceArgsAliasesAndDefaults(t *testing.T) {
	cfg, help, err := parseTraceArgs([]string{"--rdns", "1.1.1.1"})
	if help || err != nil {
		t.Fatalf("parse --rdns target: help=%v err=%v", help, err)
	}
	if cfg.opt.ResolveRDNS != true || len(cfg.targets) != 1 || cfg.targets[0] != "1.1.1.1" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if _, _, err := parseTraceArgs([]string{"1.1.1.1", "--rdns"}); err == nil || !strings.Contains(err.Error(), "flags must precede targets") {
		t.Fatalf("flags-after-target err = %v", err)
	}
	// Alias pairs map to the same field as their long names.
	aliasCases := [][2][]string{
		{{"-p", "udp"}, {"--protocol", "udp"}},
		{{"-4"}, {"--ipv4"}},
		{{"-6"}, {"--ipv6"}},
		{{"-m", "5"}, {"--max-hops", "5"}},
		{{"-f", "2"}, {"--first-hop", "2"}},
		{{"-q", "4"}, {"--queries", "4"}},
		{{"-w", "250ms"}, {"--timeout", "250ms"}},
		{{"-P", "53"}, {"--port", "53"}},
		{{"--parallel", "8"}, {"--parallel", "8"}},
		{{"--payload-size", "16"}, {"--payload-size", "16"}},
		{{"--source", "127.0.0.1"}, {"--source", "127.0.0.1"}},
	}
	for _, pair := range aliasCases {
		c1, _, e1 := parseTraceArgs(append(append([]string{}, pair[0]...), "1.1.1.1"))
		c2, _, e2 := parseTraceArgs(append(append([]string{}, pair[1]...), "1.1.1.1"))
		if e1 != nil || e2 != nil {
			t.Fatalf("alias %v/%v errors: %v / %v", pair[0], pair[1], e1, e2)
		}
		if c1.opt != c2.opt {
			t.Fatalf("alias mismatch %v vs %v: %+v vs %+v", pair[0], pair[1], c1.opt, c2.opt)
		}
	}
	cfg, _, err = parseTraceArgs([]string{"-p", "TCP", "-6", "-m", "12", "-f", "3", "-q", "2", "-w", "750ms", "-P", "443", "--parallel", "9", "--payload-size", "20", "--sequential", "--rdns", "--source", "::1", "--", "-target", "second"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.opt.Protocol != followit.ProtocolTCP || cfg.opt.IPVersion != followit.IPv6 || cfg.opt.MaxHops != 12 || cfg.opt.FirstHop != 3 ||
		cfg.opt.Queries != 2 || cfg.opt.Timeout != 750*time.Millisecond || cfg.opt.Port != 443 || cfg.opt.Parallel != 9 ||
		cfg.opt.PayloadSize != 20 || !cfg.opt.Sequential || !cfg.opt.ResolveRDNS || cfg.opt.Source != "::1" {
		t.Fatalf("full options = %+v", cfg.opt)
	}
	if len(cfg.targets) != 2 || cfg.targets[0] != "-target" || cfg.targets[1] != "second" {
		t.Fatalf("targets = %v", cfg.targets)
	}
	// A leading '-' target after "--" is accepted; single "-" is allowed anywhere.
	cfg, _, err = parseTraceArgs([]string{"--", "-x"})
	if err != nil || len(cfg.targets) != 1 || cfg.targets[0] != "-x" {
		t.Fatalf("terminator parse = %+v, %v", cfg, err)
	}
	cfg, _, err = parseTraceArgs([]string{"1.1.1.1", "-"})
	if err != nil || len(cfg.targets) != 2 || cfg.targets[1] != "-" {
		t.Fatalf("single dash target = %+v, %v", cfg, err)
	}
	// Help flag returns help=true and no error.
	if _, help, err := parseTraceArgs([]string{"-h"}); !help || err != nil {
		t.Fatalf("trace -h = help %v err %v", help, err)
	}
	// UDP/TCP port defaults are filled by the library normalization, not here.
	cfg, _, _ = parseTraceArgs([]string{"1.1.1.1"})
	if cfg.opt.Queries != 3 || cfg.opt.Timeout != 3*time.Second || cfg.opt.MaxHops != 30 || cfg.opt.Parallel != 32 || cfg.opt.PayloadSize != 56 {
		t.Fatalf("trace defaults = %+v", cfg.opt)
	}
	cfg, _, err = parseTraceArgs([]string{"--stream", "1.1.1.1"})
	if err != nil || !cfg.stream || len(cfg.targets) != 1 || cfg.targets[0] != "1.1.1.1" {
		t.Fatalf("--stream parse = %+v err=%v", cfg, err)
	}
	if _, _, err := parseTraceArgs([]string{"--stream", "a", "b"}); err == nil || !strings.Contains(err.Error(), "single target only") {
		t.Fatalf("--stream multi-target err = %v", err)
	}
}

func TestTraceStreamHeader(t *testing.T) {
	if got := traceStreamHeader("1.1.1.1", followit.Options{}); got != "followit to 1.1.1.1, 30 hops max, 3 probes, icmp\n" {
		t.Fatalf("default stream header = %q", got)
	}
	if got := traceStreamHeader("1.1.1.1", followit.Options{Protocol: followit.ProtocolTCP, MaxHops: 12, Queries: 2}); got != "followit to 1.1.1.1, 12 hops max, 2 probes, tcp\n" {
		t.Fatalf("custom stream header = %q", got)
	}
}

func TestTraceStreamPrinterOrdersByTTL(t *testing.T) {
	addr := net.ParseIP("192.0.2.1")
	var out bytes.Buffer
	printer := newTraceStreamPrinter(&out, followit.Options{FirstHop: 1, MaxHops: 5, Queries: 2})
	hop := func(ttl int, probes ...followit.Probe) followit.Event {
		return followit.Event{
			Type: followit.EventHop,
			TTL:  ttl,
			Hop:  &followit.Hop{TTL: ttl, Probes: probes},
		}
	}
	hop2 := hop(2,
		followit.Probe{Status: followit.StatusHop, Addr: addr, RTT: 2 * time.Millisecond},
		followit.Probe{Status: followit.StatusTimeout},
	)
	hop3 := hop(3, followit.Probe{Status: followit.StatusError})
	hop1 := hop(1,
		followit.Probe{Status: followit.StatusHop, Addr: addr, RTT: time.Millisecond},
		followit.Probe{Status: followit.StatusHop, Addr: addr, RTT: 1500 * time.Microsecond},
	)
	// Higher TTLs arriving first must wait for lower TTLs.
	printer.handle(hop2)
	printer.handle(hop3)
	if out.Len() != 0 {
		t.Fatalf("printed before lower TTLs completed:\n%s", out.String())
	}
	printer.handle(hop1)
	want := " 1  192.0.2.1  1.000 ms  1.500 ms\n" +
		" 2  192.0.2.1  2.000 ms  *\n" +
		" 3  !E\n"
	if out.String() != want {
		t.Fatalf("ordered output:\n%s\nwant:\n%s", out.String(), want)
	}
	// Out-of-order lower TTL events and non-hop events are ignored.
	printer.handle(hop1)
	printer.handle(followit.Event{Type: followit.EventProbe, TTL: 1, Probe: &followit.Probe{Status: followit.StatusTimeout}})
	if out.String() != want {
		t.Fatalf("unexpected duplicate output:\n%s", out.String())
	}
	// A later out-of-order hop is still buffered until its predecessor arrives.
	hop5 := hop(5, followit.Probe{Status: followit.StatusTimeout})
	hop4 := hop(4, followit.Probe{Status: followit.StatusTimeout})
	printer.handle(hop5)
	if out.String() != want {
		t.Fatalf("printed hop 5 before hop 4:\n%s", out.String())
	}
	printer.handle(hop4)
	if got := out.String(); got != want+" 4  *\n 5  *\n" {
		t.Fatalf("tail output:\n%s", got)
	}

	// Multiple different responders on one hop stay on the same line.
	var mixed bytes.Buffer
	mixedPrinter := newTraceStreamPrinter(&mixed, followit.Options{FirstHop: 1, MaxHops: 2, Queries: 3})
	mixedPrinter.handle(hop(1,
		followit.Probe{Status: followit.StatusHop, Addr: addr, RTT: time.Millisecond},
		followit.Probe{Status: followit.StatusTimeout},
		followit.Probe{Status: followit.StatusHop, Addr: net.ParseIP("192.0.2.2"), RTT: 2 * time.Millisecond},
	))
	if got, want := mixed.String(), " 1  192.0.2.1  1.000 ms  *  192.0.2.2  2.000 ms\n"; got != want {
		t.Fatalf("mixed hop line:\ngot  %q\nwant %q", got, want)
	}

	// Once a destination hop is printed, buffered and later higher TTLs are
	// dropped so stream output matches the reached-TTL cutoff of TraceResult.
	var destOut bytes.Buffer
	destPrinter := newTraceStreamPrinter(&destOut, followit.Options{FirstHop: 1, MaxHops: 4, Queries: 1})
	destPrinter.handle(hop(3, followit.Probe{Status: followit.StatusTimeout}))
	destPrinter.handle(hop(2, followit.Probe{Status: followit.StatusDestination, Addr: addr, RTT: 2 * time.Millisecond}))
	if destOut.Len() != 0 {
		t.Fatalf("printed destination before lower TTL:\n%s", destOut.String())
	}
	destPrinter.handle(hop(1, followit.Probe{Status: followit.StatusHop, Addr: addr, RTT: time.Millisecond}))
	destPrinter.handle(hop(4, followit.Probe{Status: followit.StatusTimeout}))
	wantDest := " 1  192.0.2.1  1.000 ms\n 2  192.0.2.1  2.000 ms\n"
	if destOut.String() != wantDest {
		t.Fatalf("destination cutoff output:\n%s\nwant:\n%s", destOut.String(), wantDest)
	}
}

func TestParseMTRArgsModesCyclesAndAliases(t *testing.T) {
	var out bytes.Buffer
	in := strings.NewReader("")
	parse := func(args ...string) (mtrConfig, bool, error) {
		return parseMTRArgs(args, in, &out)
	}
	cfg, help, err := parse("1.1.1.1")
	if help || err != nil {
		t.Fatalf("default parse: help=%v err=%v", help, err)
	}
	if cfg.mode != "report" || cfg.opt.Cycles != 10 || cfg.opt.Interval != time.Second ||
		cfg.opt.Queries != 1 || cfg.opt.Timeout != time.Second {
		t.Fatalf("non-TTY default cfg = %+v", cfg)
	}
	// Explicit cycles respected, including 0 (run until canceled).
	for _, tc := range []struct {
		args       []string
		wantCycles int
		wantMode   string
	}{
		{[]string{"-c", "3", "1.1.1.1"}, 3, "report"},
		{[]string{"--cycles", "3", "1.1.1.1"}, 3, "report"},
		{[]string{"-c", "0", "1.1.1.1"}, 0, "report"},
		{[]string{"--report", "-c", "5", "1.1.1.1"}, 5, "report"},
		{[]string{"--report", "1.1.1.1"}, 10, "report"},
		{[]string{"--stream", "-c", "5", "1.1.1.1"}, 5, "stream"},
		{[]string{"--stream", "1.1.1.1"}, 0, "stream"},
		{[]string{"a", "b"}, 10, "report"},
		{[]string{"--report", "-c", "2", "a", "b"}, 2, "report"},
		{[]string{"-i", "250ms", "-c", "1", "1.1.1.1"}, 1, "report"},
		{[]string{"--interval", "250ms", "-c", "1", "1.1.1.1"}, 1, "report"},
	} {
		cfg, help, err := parse(tc.args...)
		if help || err != nil {
			t.Fatalf("parse %v: help=%v err=%v", tc.args, help, err)
		}
		if cfg.mode != tc.wantMode || cfg.opt.Cycles != tc.wantCycles {
			t.Fatalf("parse %v = mode %q cycles %d, want %q/%d", tc.args, cfg.mode, cfg.opt.Cycles, tc.wantMode, tc.wantCycles)
		}
	}
	cfg, _, err = parse("-c", "1", "-i", "250ms", "-p", "udp", "-q", "2", "1.1.1.1")
	if err != nil || cfg.opt.Interval != 250*time.Millisecond || cfg.opt.Protocol != followit.ProtocolUDP || cfg.opt.Queries != 2 {
		t.Fatalf("mtr aliases cfg=%+v err=%v", cfg, err)
	}
	// Help flag.
	if _, help, err := parse("-h"); !help || err != nil {
		t.Fatalf("mtr -h help=%v err=%v", help, err)
	}
	// Mutual exclusion and multi-target errors.
	for _, args := range [][]string{
		{"--report", "--stream", "1.1.1.1"},
		{"--tui", "--report", "1.1.1.1"},
		{"--tui", "--stream", "1.1.1.1"},
		{"--stream", "a", "b"},
		{"--tui", "a", "b"},
		{"--tui", "1.1.1.1"},
		{"-c", "-2", "1.1.1.1"},
		{"-p", "nope", "1.1.1.1"},
		{"-4", "-6", "1.1.1.1"},
		{"1.1.1.1", "--report"},
	} {
		if _, help, err := parse(args...); help || err == nil {
			t.Fatalf("parse %v expected error, got help=%v err=%v", args, help, err)
		}
	}
}

func TestHelpAndUsageContent(t *testing.T) {
	var b bytes.Buffer
	usageGeneral(&b)
	for _, want := range []string{"followit trace", "followit mtr", "followit version", "followit help", "Trace flags:", "MTR flags", "--report", "--stream", "--tui", "Flags must precede targets"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("general usage missing %q", want)
		}
	}
	b.Reset()
	usageTrace(&b)
	for _, want := range []string{"-p, --protocol", "--max-hops", "-m, --max-hops", "--rdns", "--sequential", "Trace flags:", "--stream", "-h, --help"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("trace usage missing %q", want)
		}
	}
	b.Reset()
	usageMTR(&b)
	for _, want := range []string{"-c, --cycles", "--report", "--stream", "--tui", "--interval"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("mtr usage missing %q", want)
		}
	}
	b.Reset()
	usageVersion(&b)
	if !strings.Contains(b.String(), "followit version") {
		t.Fatalf("version usage = %q", b.String())
	}
}

func TestBuildCommonOptionsAndVisitedHelpers(t *testing.T) {
	// Source validation for IPv4/IPv6 combinations.
	for _, tc := range []struct {
		cf  commonFlags
		err bool
	}{
		{commonFlags{protocol: "icmp", source: "127.0.0.1"}, false},
		{commonFlags{protocol: "icmp", source: "::1"}, false},
		{commonFlags{protocol: "icmp", source: "bad"}, true},
		{commonFlags{protocol: "icmp", ipv4: true, source: "::1"}, true},
		{commonFlags{protocol: "icmp", ipv6: true, source: "127.0.0.1"}, true},
		{commonFlags{protocol: "icmp", ipv4: true, ipv6: true}, true},
		{commonFlags{protocol: "bad"}, true},
		{commonFlags{protocol: "icmp", port: 70000}, true},
		{commonFlags{protocol: "icmp", payloadSize: 4}, true},
		{commonFlags{protocol: "icmp", maxHops: 300}, true},
	} {
		_, err := buildCommonOptions(&tc.cf)
		if (err != nil) != tc.err {
			t.Fatalf("buildCommonOptions(%+v) err=%v wantErr=%v", tc.cf, err, tc.err)
		}
		if err != nil && !errors.Is(err, followit.ErrInvalidArg) {
			t.Fatalf("error should wrap ErrInvalidArg: %v", err)
		}
	}
	if isTerminal(nil) || isTerminal(bytes.NewBuffer(nil)) || isTerminal((*bytes.Buffer)(nil)) {
		t.Fatal("non-file should not be treated as TTY")
	}
	// Defaults wired through nil run streams do not panic.
	if got := Run(context.Background(), []string{"trace"}, nil, nil, nil); got != 2 {
		t.Fatalf("nil streams missing target code = %d", got)
	}
}

func TestRunCLIOptionalLoopbackModes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	baseArgs := []string{"-m", "1", "-q", "1", "-w", "200ms", "--parallel", "2", "127.0.0.1"}
	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Run(ctx, args, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}
	code, out, errOut := run(append([]string{"trace"}, baseArgs...)...)
	permissionDenied := false
	if code == 1 && strings.Contains(errOut, "permission denied") {
		permissionDenied = true
	} else if code != 0 {
		t.Fatalf("trace loopback code=%d stdout=%q stderr=%q", code, out, errOut)
	} else if !strings.Contains(out, "followit to 127.0.0.1") {
		t.Fatalf("trace output = %q", out)
	}

	// Trace streaming mode prints a header and one line per completed probe.
	code, out, errOut = run(append([]string{"trace", "--stream"}, baseArgs...)...)
	if code == 1 && strings.Contains(errOut, "permission denied") {
		// Non-root runners return the same permission failure as regular trace.
	} else if code != 0 || !strings.Contains(out, "followit to 127.0.0.1, 1 hops max, 1 probes, icmp") ||
		!strings.Contains(out, " 1  ") || !strings.Contains(out, " ms") {
		t.Fatalf("trace stream code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Report mode: either succeeds on a privileged runner or reports the
	// permission failure as a runtime (exit 1) error.
	code, out, errOut = run(append([]string{"mtr", "--report", "-c", "1", "-i", "1ms"}, baseArgs...)...)
	if permissionDenied {
		if code != 1 || !strings.Contains(errOut, "permission denied") {
			t.Fatalf("mtr report nonroot code=%d stderr=%q", code, errOut)
		}
	} else if code != 0 || !strings.Contains(out, "Target: 127.0.0.1") || !strings.Contains(out, "TTL") {
		t.Fatalf("mtr report code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Stream mode: same optional loopback behavior.
	code, out, errOut = run(append([]string{"mtr", "--stream", "-c", "1", "-i", "1ms"}, baseArgs...)...)
	if permissionDenied {
		if code != 1 || !strings.Contains(errOut, "permission denied") {
			t.Fatalf("mtr stream nonroot code=%d stderr=%q", code, errOut)
		}
	} else if code != 0 || !strings.Contains(out, "Target: 127.0.0.1") {
		t.Fatalf("mtr stream code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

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
		{"version", []string{"version"}, 0, []string{"followit 0.6.0"}, nil},
		{"version help", []string{"version", "-h"}, 0, []string{"Usage: followit version"}, nil},
		{"version alias help", []string{"version", "--help"}, 0, []string{"Usage: followit version"}, nil},
		{"version extra", []string{"version", "x"}, 2, nil, []string{"takes no arguments"}},
		{"help general", []string{"help"}, 0, []string{"Usage:", "followit ping", "followit trace", "followit mtr"}, nil},
		{"help ping", []string{"help", "ping"}, 0, []string{"Usage:", "-c, --count", "--payload-size"}, nil},
		{"help trace", []string{"help", "trace"}, 0, []string{"followit trace", "-p, --protocol"}, nil},
		{"help mtr", []string{"help", "mtr"}, 0, []string{"followit mtr", "--stream"}, nil},
		{"help version", []string{"help", "version"}, 0, []string{"followit version"}, nil},
		{"help help", []string{"help", "help"}, 0, []string{"Usage:"}, nil},
		{"help unknown", []string{"help", "bogus"}, 2, nil, []string{"unknown command"}},
		{"unknown subcommand", []string{"pmtuu", "8.8.8.8"}, 2, nil, []string{"unknown command"}},
		{"ping help", []string{"ping", "-h"}, 0, []string{"followit ping", "-c, --count", "--interval"}, nil},
		{"trace help", []string{"trace", "-h"}, 0, []string{"Usage:", "-m, --max-hops", "Trace flags:", "--stream", "--tui"}, nil},
		{"default trace help", []string{"--help"}, 0, []string{"followit trace", "--rdns"}, nil},
		{"mtr help", []string{"mtr", "-h"}, 0, []string{"followit mtr", "--report", "-c, --cycles"}, nil},
		{"unknown ping flag", []string{"ping", "--nope"}, 2, nil, []string{"flag provided but not defined"}},
		{"unknown trace flag", []string{"trace", "--nope"}, 2, nil, []string{"flag provided but not defined"}},
		{"mtr unknown flag", []string{"mtr", "--nope"}, 2, nil, []string{"flag provided but not defined"}},
		{"ping missing target", []string{"ping", "-c", "1"}, 2, nil, []string{"missing target"}},
		{"ping multi target", []string{"ping", "a", "b"}, 2, nil, []string{"single target only"}},
		{"ping flags after target", []string{"ping", "8.8.8.8", "-c", "1"}, 2, nil, []string{"flags must precede targets"}},
		{"ping invalid ipv4+ipv6", []string{"ping", "-4", "-6", "8.8.8.8"}, 2, nil, []string{"mutually exclusive"}},
		{"ping negative count", []string{"ping", "-c", "-1", "8.8.8.8"}, 2, nil, []string{"count must not be negative"}},
		{"ping negative interval", []string{"ping", "-i", "-1s", "8.8.8.8"}, 2, nil, []string{"interval must not be negative"}},
		{"ping interval too small", []string{"ping", "-i", "500us", "8.8.8.8"}, 2, nil, []string{"interval must be at least 1ms"}},
		{"ping interval zero", []string{"ping", "-i", "0s", "8.8.8.8"}, 2, nil, []string{"interval must be at least 1ms"}},
		{"ping negative timeout", []string{"ping", "-w", "-1s", "8.8.8.8"}, 2, nil, []string{"timeout must not be negative"}},
		{"ping timeout zero", []string{"ping", "-w", "0s", "8.8.8.8"}, 2, nil, []string{"timeout must be greater than 0"}},
		{"ping max in flight zero", []string{"ping", "--max-in-flight", "0", "8.8.8.8"}, 2, nil, []string{"max in-flight must be at least 1"}},
		{"ping high rate needs yes non-interactive", []string{"ping", "-i", "1ms", "8.8.8.8"}, 2, nil, []string{"require --yes"}},
		{"ping invalid payload", []string{"ping", "--payload-size", "4", "8.8.8.8"}, 2, nil, []string{"payload size"}},
		{"ping zero payload", []string{"ping", "--payload-size", "0", "8.8.8.8"}, 2, nil, []string{"payload size"}},
		{"ping payload too large", []string{"ping", "--payload-size", "65508", "8.8.8.8"}, 2, nil, []string{"payload size"}},
		{"ping bad source", []string{"ping", "--source", "not-ip", "8.8.8.8"}, 2, nil, []string{"invalid source"}},
		{"ping source mismatch", []string{"ping", "-6", "--source", "127.0.0.1", "::1"}, 2, nil, []string{"IPv4 source"}},
		{"trace missing target", []string{"trace", "--rdns"}, 2, nil, []string{"missing target"}},
		{"mtr missing target", []string{"mtr", "--report"}, 2, nil, []string{"missing target"}},
		{"trace invalid protocol", []string{"trace", "-p", "sctp", "8.8.8.8"}, 2, nil, []string{"unknown protocol"}},
		{"trace flags after target", []string{"8.8.8.8", "--rdns"}, 2, nil, []string{"flags must precede targets"}},
		{"trace flags after multi targets", []string{"trace", "a", "b", "-4"}, 2, nil, []string{"flags must precede targets"}},
		{"mtr flags after target", []string{"mtr", "8.8.8.8", "--report"}, 2, nil, []string{"flags must precede targets"}},
		{"trace invalid ipv4+ipv6", []string{"trace", "-4", "-6", "8.8.8.8"}, 2, nil, []string{"mutually exclusive"}},
		{"mtr invalid ipv4+ipv6", []string{"mtr", "-4", "-6", "8.8.8.8"}, 2, nil, []string{"mutually exclusive"}},
		{"trace invalid payload", []string{"trace", "--payload-size", "4", "8.8.8.8"}, 2, nil, []string{"payload size"}},
		{"trace zero payload", []string{"trace", "--payload-size", "0", "8.8.8.8"}, 2, nil, []string{"payload size"}},
		{"trace payload too large", []string{"trace", "--payload-size", "65508", "8.8.8.8"}, 2, nil, []string{"payload size"}},
		{"trace port too large", []string{"trace", "-P", "70000", "8.8.8.8"}, 2, nil, []string{"port must be"}},
		{"trace port negative", []string{"trace", "-P", "-1", "8.8.8.8"}, 2, nil, []string{"port must be between 1 and 65535"}},
		{"trace port zero", []string{"trace", "-P", "0", "8.8.8.8"}, 2, nil, []string{"port must be between 1 and 65535"}},
		{"trace first hop zero", []string{"trace", "-f", "0", "8.8.8.8"}, 2, nil, []string{"first hop must be at least 1"}},
		{"trace first hop negative", []string{"trace", "-f", "-1", "8.8.8.8"}, 2, nil, []string{"first hop must be at least 1"}},
		{"trace first hop above max", []string{"trace", "-f", "40", "-m", "30", "8.8.8.8"}, 2, nil, []string{"first hop must not exceed max hops"}},
		{"trace max hops negative", []string{"trace", "-m", "-5", "8.8.8.8"}, 2, nil, []string{"max hops must be between 1 and 255"}},
		{"trace max hops zero", []string{"trace", "-m", "0", "8.8.8.8"}, 2, nil, []string{"max hops must be between 1 and 255"}},
		{"trace max hops too large", []string{"trace", "-m", "300", "8.8.8.8"}, 2, nil, []string{"max hops"}},
		{"trace queries negative", []string{"trace", "-q", "-1", "8.8.8.8"}, 2, nil, []string{"queries must be at least 1"}},
		{"trace queries zero", []string{"trace", "-q", "0", "8.8.8.8"}, 2, nil, []string{"queries must be at least 1"}},
		{"trace queries too large", []string{"trace", "-q", "101", "8.8.8.8"}, 2, nil, []string{"queries must be between 1 and 100"}},
		{"trace parallel negative", []string{"trace", "--parallel", "-1", "8.8.8.8"}, 2, nil, []string{"parallel must be at least 1"}},
		{"trace parallel zero", []string{"trace", "--parallel", "0", "8.8.8.8"}, 2, nil, []string{"parallel must be at least 1"}},
		{"trace timeout negative", []string{"trace", "-w", "-1s", "8.8.8.8"}, 2, nil, []string{"timeout must be greater than 0"}},
		{"trace timeout zero", []string{"trace", "-w", "0s", "8.8.8.8"}, 2, nil, []string{"timeout must be greater than 0"}},
		{"trace bad source", []string{"trace", "--source", "not-ip", "8.8.8.8"}, 2, nil, []string{"invalid source"}},
		{"trace source mismatch", []string{"trace", "-6", "--source", "127.0.0.1", "::1"}, 2, nil, []string{"IPv4 source"}},
		{"mtr report+stream", []string{"mtr", "--report", "--stream", "8.8.8.8"}, 2, nil, []string{"mutually exclusive"}},
		{"mtr tui+report", []string{"mtr", "--tui", "--report", "8.8.8.8"}, 2, nil, []string{"cannot be combined"}},
		{"mtr tui+stream", []string{"mtr", "--tui", "--stream", "8.8.8.8"}, 2, nil, []string{"cannot be combined"}},
		{"mtr tui non-tty", []string{"mtr", "--tui", "8.8.8.8"}, 2, nil, []string{"requires a terminal"}},
		{"mtr stream multi target", []string{"mtr", "--stream", "a", "b"}, 2, nil, []string{"single target only"}},
		{"mtr tui multi target", []string{"mtr", "--tui", "a", "b"}, 2, nil, []string{"single target only"}},
		{"mtr negative cycles", []string{"mtr", "-c", "-1", "8.8.8.8"}, 2, nil, []string{"cycles must not be negative"}},
		{"mtr rediscovery threshold zero", []string{"mtr", "--rediscovery-threshold", "0", "8.8.8.8"}, 2, nil, []string{"rediscovery threshold"}},
		{"mtr rediscovery threshold too large", []string{"mtr", "--rediscovery-threshold", "101", "8.8.8.8"}, 2, nil, []string{"rediscovery threshold"}},
		{"mtr bad duration", []string{"mtr", "-i", "abc", "8.8.8.8"}, 2, nil, []string{"invalid value"}},
		{"mtr interval zero", []string{"mtr", "-i", "0s", "8.8.8.8"}, 2, nil, []string{"interval must be greater than 0"}},
		{"mtr interval negative", []string{"mtr", "-i", "-1s", "8.8.8.8"}, 2, nil, []string{"interval must be greater than 0"}},
		{"mtr first hop zero", []string{"mtr", "-f", "0", "8.8.8.8"}, 2, nil, []string{"first hop must be at least 1"}},
		{"mtr max hops negative", []string{"mtr", "-m", "-5", "8.8.8.8"}, 2, nil, []string{"max hops must be between 1 and 255"}},
		{"mtr port zero", []string{"mtr", "-P", "0", "8.8.8.8"}, 2, nil, []string{"port must be between 1 and 65535"}},
		{"trace stream multi target", []string{"trace", "--stream", "a", "b"}, 2, nil, []string{"--stream supports a single target only"}},
		{"trace stream+tui", []string{"trace", "--stream", "--tui", "8.8.8.8"}, 2, nil, []string{"--stream and --tui are mutually exclusive"}},
		{"trace tui multi target", []string{"trace", "--tui", "a", "b"}, 2, nil, []string{"--tui supports a single target only"}},
		{"trace tui non-tty", []string{"trace", "--tui", "8.8.8.8"}, 2, nil, []string{"requires a terminal (TTY)"}},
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

func TestCancellationDoesNotFailReportModes(t *testing.T) {
	for _, err := range []error{nil, context.Canceled, context.DeadlineExceeded} {
		if isReportableError(err) {
			t.Fatalf("isReportableError(%v) = true, want false", err)
		}
	}
	if !isReportableError(errors.New("boom")) {
		t.Fatal("real error should be reportable")
	}
	if got := pmtuExitCode(&followit.PMTUResult{MTU: 1492, Err: context.Canceled}); got != 0 {
		t.Fatalf("canceled PMTU result exit code = %d, want 0", got)
	}
	if got := pmtuExitCode(&followit.PMTUResult{MTU: 1492, Err: errors.New("boom")}); got != 1 {
		t.Fatalf("failed PMTU result exit code = %d, want 1", got)
	}
}

func TestParsePingArgsAliasesAndDefaults(t *testing.T) {
	cfg, help, err := parsePingArgs([]string{"8.8.8.8"})
	if help || err != nil {
		t.Fatalf("parse ping: help=%v err=%v", help, err)
	}
	if cfg.target != "8.8.8.8" || cfg.yes || cfg.opt.Count != 0 || cfg.opt.Interval != time.Second ||
		cfg.opt.Timeout != 3*time.Second || cfg.opt.MaxInFlight != 32 || cfg.opt.IPVersion != followit.IPAny ||
		cfg.opt.PayloadSize != 56 || cfg.opt.Source != "" || cfg.opt.Sequential {
		t.Fatalf("ping defaults = %+v", cfg)
	}
	if _, _, err := parsePingArgs([]string{"8.8.8.8", "-c", "1"}); err == nil || !strings.Contains(err.Error(), "flags must precede targets") {
		t.Fatalf("ping flags-after-target err = %v", err)
	}
	aliasCases := [][2][]string{
		{{"-c", "4"}, {"--count", "4"}},
		{{"-i", "250ms"}, {"--interval", "250ms"}},
		{{"-w", "750ms"}, {"--timeout", "750ms"}},
		{{"-4"}, {"--ipv4"}},
		{{"-6"}, {"--ipv6"}},
		{{"--source", "127.0.0.1"}, {"--source", "127.0.0.1"}},
		{{"--payload-size", "16"}, {"--payload-size", "16"}},
	}
	for _, pair := range aliasCases {
		c1, _, e1 := parsePingArgs(append(append([]string{}, pair[0]...), "8.8.8.8"))
		c2, _, e2 := parsePingArgs(append(append([]string{}, pair[1]...), "8.8.8.8"))
		if e1 != nil || e2 != nil {
			t.Fatalf("ping alias %v/%v errors: %v / %v", pair[0], pair[1], e1, e2)
		}
		if c1.opt.Count != c2.opt.Count || c1.opt.Interval != c2.opt.Interval ||
			c1.opt.Timeout != c2.opt.Timeout || c1.opt.MaxInFlight != c2.opt.MaxInFlight ||
			c1.opt.IPVersion != c2.opt.IPVersion ||
			c1.opt.PayloadSize != c2.opt.PayloadSize || c1.opt.Source != c2.opt.Source ||
			c1.opt.Sequential != c2.opt.Sequential {
			t.Fatalf("ping alias mismatch %v vs %v: %+v vs %+v", pair[0], pair[1], c1.opt, c2.opt)
		}
	}
	cfg, help, err = parsePingArgs([]string{"-c", "4", "-i", "250ms", "-w", "750ms", "-6", "--source", "::1", "--payload-size", "16", "--sequential", "::1"})
	if help || err != nil {
		t.Fatalf("explicit ping parse: help=%v err=%v", help, err)
	}
	if cfg.target != "::1" || cfg.opt.Count != 4 || cfg.opt.Interval != 250*time.Millisecond ||
		cfg.opt.Timeout != 750*time.Millisecond || cfg.opt.IPVersion != followit.IPv6 ||
		cfg.opt.PayloadSize != 16 || cfg.opt.Source != "::1" || !cfg.opt.Sequential {
		t.Fatalf("explicit ping = %+v", cfg)
	}
	cfg, help, err = parsePingArgs([]string{"--max-in-flight", "4", "--yes", "8.8.8.8"})
	if help || err != nil {
		t.Fatalf("ping risk flags parse: help=%v err=%v", help, err)
	}
	if !cfg.yes || cfg.opt.MaxInFlight != 4 {
		t.Fatalf("ping risk flags = %+v", cfg)
	}
	for _, args := range [][]string{
		{"-i", "500us", "8.8.8.8"},
		{"--max-in-flight", "0", "8.8.8.8"},
	} {
		if _, help, err := parsePingArgs(args); help || err == nil || !errors.Is(err, followit.ErrInvalidArg) {
			t.Fatalf("parsePingArgs(%v) help=%v err=%v, want invalid arg", args, help, err)
		}
	}
	cfg, _, err = parsePingArgs([]string{"-6", "--payload-size", "65527", "::1"})
	if err != nil || cfg.opt.IPVersion != followit.IPv6 || cfg.opt.PayloadSize != 65527 {
		t.Fatalf("ping IPv6 max payload parse = %+v, %v", cfg, err)
	}
	for _, args := range [][]string{
		{"--payload-size", "65508", "8.8.8.8"},
		{"-4", "--payload-size", "65508", "8.8.8.8"},
		{"-6", "--payload-size", "65528", "::1"},
	} {
		if _, _, err := parsePingArgs(args); err == nil || !errors.Is(err, followit.ErrInvalidArg) {
			t.Fatalf("parsePingArgs(%v) err = %v, want overflow", args, err)
		}
	}
	if _, help, err := parsePingArgs([]string{"-h"}); !help || err != nil {
		t.Fatalf("ping -h = help %v err %v", help, err)
	}
	cfg, help, err = parsePingArgs([]string{"--", "-weird"})
	if help || err != nil || cfg.target != "-weird" {
		t.Fatalf("ping terminator = %+v help=%v err=%v", cfg, help, err)
	}
}

func TestConfirmPingRisk(t *testing.T) {
	safe := followit.PingOptions{Interval: time.Second, Timeout: 3 * time.Second, MaxInFlight: 32}
	if pingNeedsConfirmation(safe) {
		t.Fatal("default ping parameters should not need confirmation")
	}
	if pingNeedsConfirmation(followit.PingOptions{
		Interval: 100 * time.Millisecond, Timeout: time.Hour, MaxInFlight: 32, Sequential: true,
	}) {
		t.Fatal("sequential ping with a >=10ms interval should not need confirmation")
	}
	if !pingNeedsConfirmation(followit.PingOptions{
		Interval: 5 * time.Millisecond, Timeout: time.Millisecond, MaxInFlight: 1000, Sequential: true,
	}) {
		t.Fatal("interval below 10ms should need confirmation")
	}
	if !pingNeedsConfirmation(followit.PingOptions{
		Interval: 10 * time.Millisecond, Timeout: 400 * time.Millisecond, MaxInFlight: 32,
	}) {
		t.Fatal("timeout/interval above max-in-flight should need confirmation")
	}
	// Single-probe runs never prompt; multi-probe runs keep the rate checks
	// even when the interval is tiny.
	for _, bounded := range []followit.PingOptions{
		{Count: 1, Interval: time.Millisecond, Timeout: time.Hour, MaxInFlight: 1},
		{Interval: time.Second, Timeout: 3 * time.Second, MaxInFlight: 1},
		{Interval: 100 * time.Millisecond, Timeout: 20 * time.Second, MaxInFlight: 1},
	} {
		if pingNeedsConfirmation(bounded) {
			t.Fatalf("bounded/low-rate ping should not need confirmation: %+v", bounded)
		}
	}
	for _, highRate := range []followit.PingOptions{
		{Count: 22, Interval: 5 * time.Millisecond},
		{Count: 100, Interval: time.Millisecond},
		{Interval: 50 * time.Millisecond, Timeout: 3 * time.Second, MaxInFlight: 1},
	} {
		if !pingNeedsConfirmation(highRate) {
			t.Fatalf("high-rate/backpressured ping should need confirmation: %+v", highRate)
		}
	}

	high := followit.PingOptions{Interval: time.Millisecond, Timeout: time.Second, MaxInFlight: 2}
	var out bytes.Buffer
	ok, err := confirmPingRisk(high, true, false, strings.NewReader(""), &out)
	if err != nil || !ok || out.Len() != 0 {
		t.Fatalf("--yes non-interactive = ok:%v err:%v out:%q", ok, err, out.String())
	}
	ok, err = confirmPingRisk(high, false, false, strings.NewReader(""), &out)
	if err == nil || ok || !strings.Contains(err.Error(), "--yes") || out.Len() != 0 {
		t.Fatalf("non-interactive without --yes = ok:%v err:%v out:%q", ok, err, out.String())
	}
	for _, tc := range []struct {
		name  string
		input string
		want  bool
	}{
		{"y", "y\n", true},
		{"yes", "YES\n", true},
		{"n", "n\n", false},
		{"empty", "\n", false},
		{"eof", "", false},
	} {
		out.Reset()
		ok, err := confirmPingRisk(high, false, true, strings.NewReader(tc.input), &out)
		if err != nil {
			t.Fatalf("interactive %s err = %v", tc.name, err)
		}
		if ok != tc.want {
			t.Fatalf("interactive %s = %v, want %v", tc.name, ok, tc.want)
		}
		if !strings.Contains(out.String(), "warning: high-rate or backpressured ping parameters") ||
			!strings.Contains(out.String(), "Continue? [y/N]") {
			t.Fatalf("interactive %s prompt = %q", tc.name, out.String())
		}
	}
	out.Reset()
	ok, err = confirmPingRisk(safe, false, true, strings.NewReader(""), &out)
	if err != nil || !ok || out.Len() != 0 {
		t.Fatalf("safe interactive = ok:%v err:%v out:%q", ok, err, out.String())
	}
}

func TestPingReplyAndSummaryOutput(t *testing.T) {
	var out bytes.Buffer
	addr := net.ParseIP("192.0.2.1")
	writePingReply(&out, followit.PingReply{
		Seq: 1, Addr: addr, RTT: 1500 * time.Microsecond, TTL: 64, Status: followit.StatusDestination,
	}, 56)
	if got, want := out.String(), "64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=1.500 ms\n"; got != want {
		t.Fatalf("destination reply = %q, want %q", got, want)
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{
		Seq: 11, Addr: addr, RTT: 2 * time.Millisecond, TTL: 0, Status: followit.StatusDestination,
	}, 56)
	if got, want := out.String(), "64 bytes from 192.0.2.1: icmp_seq=11 time=2.000 ms\n"; got != want {
		t.Fatalf("destination reply without TTL = %q, want %q", got, want)
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{Seq: 2, Status: followit.StatusTimeout}, 56)
	if got, want := out.String(), "Request timeout for icmp_seq 2\n"; got != want {
		t.Fatalf("timeout reply = %q, want %q", got, want)
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{Seq: 3, Addr: addr, Status: followit.StatusHop}, 56)
	if !strings.Contains(out.String(), "From 192.0.2.1: icmp_seq=3 Time to live exceeded") {
		t.Fatalf("hop reply = %q", out.String())
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{Seq: 4, Addr: addr, Status: followit.StatusUnreachable}, 56)
	if !strings.Contains(out.String(), "From 192.0.2.1: icmp_seq=4 Destination unreachable") {
		t.Fatalf("unreachable reply = %q", out.String())
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{Seq: 5, Status: followit.StatusError, Err: errors.New("boom")}, 56)
	if !strings.Contains(out.String(), "Request error for icmp_seq 5: boom") {
		t.Fatalf("error reply = %q", out.String())
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{Seq: 6, Status: followit.StatusError}, 56)
	if !strings.Contains(out.String(), "Request error for icmp_seq 6") {
		t.Fatalf("nil-error reply = %q", out.String())
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{Seq: 8, Status: followit.StatusHop}, 56)
	if !strings.Contains(out.String(), "From unknown: icmp_seq=8") {
		t.Fatalf("hop reply without addr = %q", out.String())
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{Seq: 9, Status: followit.StatusUnreachable}, 56)
	if !strings.Contains(out.String(), "From unknown: icmp_seq=9") {
		t.Fatalf("unreachable reply without addr = %q", out.String())
	}
	out.Reset()
	writePingReply(&out, followit.PingReply{Seq: 10, Status: followit.StatusDestination}, 56)
	if !strings.Contains(out.String(), "64 bytes from unknown: icmp_seq=10") {
		t.Fatalf("destination reply without addr = %q", out.String())
	}

	var summary bytes.Buffer
	writePingSummary(&summary, "example.com", &followit.PingResult{
		Sent: 4, Received: 3, LossPct: 25,
		Min: time.Millisecond, Avg: 2 * time.Millisecond, Max: 3 * time.Millisecond,
	})
	wantSummary := "\n--- example.com ping statistics ---\n" +
		"4 packets transmitted, 3 received, 25.0% packet loss\n" +
		"rtt min/avg/max = 1.000/2.000/3.000 ms\n"
	if summary.String() != wantSummary {
		t.Fatalf("summary = %q, want %q", summary.String(), wantSummary)
	}
	summary.Reset()
	writePingSummary(&summary, "example.com", &followit.PingResult{Sent: 2, Received: 0, LossPct: 100})
	if got := summary.String(); strings.Contains(got, "rtt min/avg/max") || !strings.Contains(got, "2 packets transmitted, 0 received, 100.0% packet loss") {
		t.Fatalf("zero-receive summary = %q", got)
	}
	writePingSummary(&summary, "example.com", nil)
}

func TestParseTraceArgsAliasesAndDefaults(t *testing.T) {
	cfg, help, err := parseTraceArgs([]string{"--rdns", "8.8.8.8"})
	if help || err != nil {
		t.Fatalf("parse --rdns target: help=%v err=%v", help, err)
	}
	if cfg.opt.ResolveRDNS != true || len(cfg.targets) != 1 || cfg.targets[0] != "8.8.8.8" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if _, _, err := parseTraceArgs([]string{"8.8.8.8", "--rdns"}); err == nil || !strings.Contains(err.Error(), "flags must precede targets") {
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
		c1, _, e1 := parseTraceArgs(append(append([]string{}, pair[0]...), "8.8.8.8"))
		c2, _, e2 := parseTraceArgs(append(append([]string{}, pair[1]...), "8.8.8.8"))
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
	cfg, _, err = parseTraceArgs([]string{"first", "--", "-second"})
	if err != nil || len(cfg.targets) != 2 || cfg.targets[0] != "first" || cfg.targets[1] != "-second" {
		t.Fatalf("mid-target terminator parse = %+v, %v", cfg, err)
	}
	cfg, _, err = parseTraceArgs([]string{"8.8.8.8", "-"})
	if err != nil || len(cfg.targets) != 2 || cfg.targets[1] != "-" {
		t.Fatalf("single dash target = %+v, %v", cfg, err)
	}
	// Help flag returns help=true and no error.
	if _, help, err := parseTraceArgs([]string{"-h"}); !help || err != nil {
		t.Fatalf("trace -h = help %v err %v", help, err)
	}
	// UDP/TCP port defaults are filled by the library normalization, not here.
	cfg, _, _ = parseTraceArgs([]string{"8.8.8.8"})
	if cfg.opt.Queries != 3 || cfg.opt.Timeout != 3*time.Second || cfg.opt.MaxHops != 30 || cfg.opt.Parallel != 32 || cfg.opt.PayloadSize != 56 {
		t.Fatalf("trace defaults = %+v", cfg.opt)
	}
	cfg, _, err = parseTraceArgs([]string{"-6", "--payload-size", "65527", "::1"})
	if err != nil || cfg.opt.IPVersion != followit.IPv6 || cfg.opt.PayloadSize != 65527 {
		t.Fatalf("trace IPv6 max payload parse = %+v, %v", cfg, err)
	}
	for _, args := range [][]string{
		{"--payload-size", "65508", "8.8.8.8"},
		{"-4", "--payload-size", "65508", "8.8.8.8"},
		{"-6", "--payload-size", "65528", "::1"},
	} {
		if _, _, err := parseTraceArgs(args); err == nil || !errors.Is(err, followit.ErrInvalidArg) {
			t.Fatalf("parseTraceArgs(%v) err = %v, want overflow", args, err)
		}
	}
	cfg, _, err = parseTraceArgs([]string{"--stream", "8.8.8.8"})
	if err != nil || !cfg.stream || cfg.tui || len(cfg.targets) != 1 || cfg.targets[0] != "8.8.8.8" {
		t.Fatalf("--stream parse = %+v err=%v", cfg, err)
	}
	if _, _, err := parseTraceArgs([]string{"--stream", "a", "b"}); err == nil || !strings.Contains(err.Error(), "single target only") {
		t.Fatalf("--stream multi-target err = %v", err)
	}
	cfg, _, err = parseTraceArgs([]string{"--tui", "8.8.8.8"})
	if err != nil || cfg.stream || !cfg.tui || len(cfg.targets) != 1 || cfg.targets[0] != "8.8.8.8" {
		t.Fatalf("--tui parse = %+v err=%v", cfg, err)
	}
	if _, _, err := parseTraceArgs([]string{"--stream", "--tui", "8.8.8.8"}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("--stream --tui err = %v", err)
	}
	if _, _, err := parseTraceArgs([]string{"--tui", "a", "b"}); err == nil || !strings.Contains(err.Error(), "single target only") {
		t.Fatalf("--tui multi-target err = %v", err)
	}
}

func TestTraceStreamHeader(t *testing.T) {
	if got := traceStreamHeader("8.8.8.8", nil, followit.Options{}); got != "followit trace  8.8.8.8  protocol: icmp  max-hops: 30  probes: 3\n" {
		t.Fatalf("default stream header = %q", got)
	}
	if got := traceStreamHeader("example.com", net.ParseIP("192.0.2.10"), followit.Options{Protocol: followit.ProtocolTCP, MaxHops: 12, Queries: 2}); got != "followit trace  example.com (192.0.2.10)  protocol: tcp  max-hops: 12  probes: 2\n" {
		t.Fatalf("resolved stream header = %q", got)
	}
}

func TestTraceStreamOutput(t *testing.T) {
	addr := net.ParseIP("192.0.2.1")
	opt := followit.Options{FirstHop: 1, MaxHops: 2, Queries: 1}
	hop := func(ttl int, probes ...followit.Probe) followit.Event {
		return followit.Event{
			Type:   followit.EventHop,
			TTL:    ttl,
			Hop:    &followit.Hop{TTL: ttl, Probes: probes},
			Target: "example.com",
		}
	}

	var out bytes.Buffer
	renderer := newTraceStreamOutput(&out, "example.com", opt)
	if err := renderer.handle(followit.Event{
		Type: followit.EventTargetResolved, Target: "example.com", Addr: net.ParseIP("203.0.113.5"),
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "followit trace  example.com (203.0.113.5)  protocol: icmp  max-hops: 2  probes: 1\n"; got != want {
		t.Fatalf("resolved header = %q, want %q", got, want)
	}
	if err := renderer.handle(hop(1, followit.Probe{Status: followit.StatusHop, Addr: addr, RTT: time.Millisecond})); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "followit trace  example.com (203.0.113.5)  protocol: icmp  max-hops: 2  probes: 1\n 1  192.0.2.1  1.000 ms\n"; got != want {
		t.Fatalf("stream output = %q, want %q", got, want)
	}
	// Cancellation and deadline expiry are graceful and never duplicate the header.
	for _, err := range []error{context.Canceled, context.DeadlineExceeded} {
		if gotErr := renderer.handle(followit.Event{Type: followit.EventTargetDone, Target: "example.com", Err: err}); gotErr != nil {
			t.Fatalf("TargetDone(%v) error = %v", err, gotErr)
		}
		renderer.printHeader(net.ParseIP("198.51.100.1"))
		if strings.Count(out.String(), "followit trace  ") != 1 {
			t.Fatalf("header printed more than once:\n%s", out.String())
		}
	}
	boom := errors.New("boom")
	if gotErr := renderer.handle(followit.Event{Type: followit.EventTargetDone, Target: "example.com", Err: boom}); gotErr != boom {
		t.Fatalf("TargetDone(boom) error = %v", gotErr)
	}

	// Fallback without a resolved event keeps the header IP-less, and a
	// resolution error prints no header.
	var fallback bytes.Buffer
	fallbackOut := newTraceStreamOutput(&fallback, "example.com", opt)
	if err := fallbackOut.handle(hop(1, followit.Probe{Status: followit.StatusTimeout})); err != nil {
		t.Fatal(err)
	}
	if got, want := fallback.String(), "followit trace  example.com  protocol: icmp  max-hops: 2  probes: 1\n 1  *\n"; got != want {
		t.Fatalf("fallback output = %q, want %q", got, want)
	}
	var failedOut bytes.Buffer
	failedRenderer := newTraceStreamOutput(&failedOut, "example.com", opt)
	if err := failedRenderer.handle(followit.Event{Type: followit.EventTargetDone, Target: "example.com", Err: boom}); err != boom {
		t.Fatalf("resolution failure error = %v", err)
	}
	if failedOut.Len() != 0 {
		t.Fatalf("resolution failure wrote header: %q", failedOut.String())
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
	cfg, help, err := parse("8.8.8.8")
	if help || err != nil {
		t.Fatalf("default parse: help=%v err=%v", help, err)
	}
	if cfg.mode != "report" || cfg.opt.Cycles != 10 || cfg.opt.Interval != time.Second ||
		cfg.opt.Queries != 1 || cfg.opt.Timeout != time.Second || cfg.opt.RediscoveryThreshold != 3 {
		t.Fatalf("non-TTY default cfg = %+v", cfg)
	}
	cfg, help, err = parse("--rediscovery-threshold", "7", "8.8.8.8")
	if help || err != nil || cfg.opt.RediscoveryThreshold != 7 {
		t.Fatalf("custom rediscovery threshold parse = %+v help=%v err=%v", cfg, help, err)
	}
	for _, value := range []string{"0", "-1", "101"} {
		if _, _, err := parse("--rediscovery-threshold", value, "8.8.8.8"); err == nil || !errors.Is(err, followit.ErrInvalidArg) {
			t.Fatalf("rediscovery threshold %s err = %v, want invalid arg", value, err)
		}
	}
	cfg, help, err = parse("-6", "--payload-size", "65527", "::1")
	if help || err != nil || cfg.opt.IPVersion != followit.IPv6 || cfg.opt.PayloadSize != 65527 {
		t.Fatalf("mtr IPv6 max payload parse = %+v help=%v err=%v", cfg, help, err)
	}
	for _, args := range [][]string{
		{"--payload-size", "65508", "8.8.8.8"},
		{"-6", "--payload-size", "65528", "::1"},
	} {
		if _, _, err := parse(args...); err == nil || !errors.Is(err, followit.ErrInvalidArg) {
			t.Fatalf("parseMTRArgs(%v) err = %v, want overflow", args, err)
		}
	}
	// Explicit cycles respected, including 0 (run until canceled).
	for _, tc := range []struct {
		args       []string
		wantCycles int
		wantMode   string
	}{
		{[]string{"-c", "3", "8.8.8.8"}, 3, "report"},
		{[]string{"--cycles", "3", "8.8.8.8"}, 3, "report"},
		{[]string{"-c", "0", "8.8.8.8"}, 0, "report"},
		{[]string{"--report", "-c", "5", "8.8.8.8"}, 5, "report"},
		{[]string{"--report", "8.8.8.8"}, 10, "report"},
		{[]string{"--stream", "-c", "5", "8.8.8.8"}, 5, "stream"},
		{[]string{"--stream", "8.8.8.8"}, 0, "stream"},
		{[]string{"a", "b"}, 10, "report"},
		{[]string{"--report", "-c", "2", "a", "b"}, 2, "report"},
		{[]string{"-i", "250ms", "-c", "1", "8.8.8.8"}, 1, "report"},
		{[]string{"--interval", "250ms", "-c", "1", "8.8.8.8"}, 1, "report"},
	} {
		cfg, help, err := parse(tc.args...)
		if help || err != nil {
			t.Fatalf("parse %v: help=%v err=%v", tc.args, help, err)
		}
		if cfg.mode != tc.wantMode || cfg.opt.Cycles != tc.wantCycles {
			t.Fatalf("parse %v = mode %q cycles %d, want %q/%d", tc.args, cfg.mode, cfg.opt.Cycles, tc.wantMode, tc.wantCycles)
		}
	}
	cfg, _, err = parse("-c", "1", "-i", "250ms", "-p", "udp", "-q", "2", "8.8.8.8")
	if err != nil || cfg.opt.Interval != 250*time.Millisecond || cfg.opt.Protocol != followit.ProtocolUDP || cfg.opt.Queries != 2 {
		t.Fatalf("mtr aliases cfg=%+v err=%v", cfg, err)
	}
	// Help flag.
	if _, help, err := parse("-h"); !help || err != nil {
		t.Fatalf("mtr -h help=%v err=%v", help, err)
	}
	// Mutual exclusion and multi-target errors.
	for _, args := range [][]string{
		{"--report", "--stream", "8.8.8.8"},
		{"--tui", "--report", "8.8.8.8"},
		{"--tui", "--stream", "8.8.8.8"},
		{"--stream", "a", "b"},
		{"--tui", "a", "b"},
		{"--tui", "8.8.8.8"},
		{"-c", "-2", "8.8.8.8"},
		{"-p", "nope", "8.8.8.8"},
		{"-4", "-6", "8.8.8.8"},
		{"8.8.8.8", "--report"},
	} {
		if _, help, err := parse(args...); help || err == nil {
			t.Fatalf("parse %v expected error, got help=%v err=%v", args, help, err)
		}
	}
}

func TestHelpAndUsageContent(t *testing.T) {
	var b bytes.Buffer
	usageGeneral(&b)
	for _, want := range []string{"followit ping", "followit trace", "followit mtr", "followit version", "followit help", "Trace/MTR common flags:", "Ping flags:", "Trace flags:", "MTR flags", "--report", "--stream", "--tui", "Flags must precede targets"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("general usage missing %q", want)
		}
	}
	if strings.Contains(b.String(), "Common flags:") {
		t.Fatalf("general usage still has ambiguous Common flags heading:\n%s", b.String())
	}
	if strings.Contains(b.String(), "Raw ICMP sockets require") || strings.Contains(b.String(), "which followit") ||
		strings.Contains(b.String(), "setcap") {
		t.Fatalf("general usage should leave permission guidance to runtime errors:\n%s", b.String())
	}
	general := b.String()
	if mtrIdx, pingIdx := strings.Index(general, "MTR flags:"), strings.Index(general, "Ping flags:"); mtrIdx < 0 || pingIdx < mtrIdx {
		t.Fatalf("general usage should list Ping flags after MTR flags:\n%s", general)
	}
	b.Reset()
	usagePing(&b)
	for _, want := range []string{"followit ping", "-c, --count", "-i, --interval", "minimum 1ms", "--max-in-flight int", "--yes", "-w, --timeout", "-4, --ipv4", "-6, --ipv6", "--source", "--payload-size", "--sequential", "-h, --help", "Only the", "prompt for confirmation"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("ping usage missing %q", want)
		}
	}
	if strings.Contains(b.String(), "--rdns") || strings.Contains(b.String(), "--parallel") {
		t.Fatalf("ping usage should not list unsupported trace/MTR flags:\n%s", b.String())
	}
	b.Reset()
	usageTrace(&b)
	for _, want := range []string{"-p, --protocol", "--max-hops", "-m, --max-hops", "--rdns", "--sequential", "Trace flags:", "--stream", "--tui", "-h, --help"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("trace usage missing %q", want)
		}
	}
	b.Reset()
	usageMTR(&b)
	for _, want := range []string{"-c, --cycles", "--report", "--stream", "--tui", "--interval", "--rediscovery-threshold"} {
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
	valid := commonFlags{
		protocol: "icmp", firstHop: 1, maxHops: 30, queries: 3,
		timeout: 3 * time.Second, parallel: 32, payloadSize: 56,
	}
	// Source validation for IPv4/IPv6 combinations and explicit flag ranges.
	for _, tc := range []struct {
		name string
		mod  func(*commonFlags)
		err  bool
	}{
		{"source v4", func(cf *commonFlags) { cf.source = "127.0.0.1" }, false},
		{"source v6", func(cf *commonFlags) { cf.source = "::1" }, false},
		{"bad source", func(cf *commonFlags) { cf.source = "bad" }, true},
		{"v4 with v6 source", func(cf *commonFlags) { cf.ipv4 = true; cf.source = "::1" }, true},
		{"v6 with v4 source", func(cf *commonFlags) { cf.ipv6 = true; cf.source = "127.0.0.1" }, true},
		{"ipv4 and ipv6", func(cf *commonFlags) { cf.ipv4 = true; cf.ipv6 = true }, true},
		{"bad protocol", func(cf *commonFlags) { cf.protocol = "bad" }, true},
		{"port default zero", func(cf *commonFlags) { cf.port = 0 }, false},
		{"port too large", func(cf *commonFlags) { cf.port = 70000 }, true},
		{"port negative", func(cf *commonFlags) { cf.port = -1 }, true},
		{"payload small", func(cf *commonFlags) { cf.payloadSize = 4 }, true},
		{"payload zero", func(cf *commonFlags) { cf.payloadSize = 0 }, true},
		{"payload negative", func(cf *commonFlags) { cf.payloadSize = -1 }, true},
		{"payload too large", func(cf *commonFlags) { cf.payloadSize = 65508 }, true},
		{"payload v6 max", func(cf *commonFlags) { cf.ipv6 = true; cf.payloadSize = 65527 }, false},
		{"payload v6 too large", func(cf *commonFlags) { cf.ipv6 = true; cf.payloadSize = 65528 }, true},
		{"max hops too large", func(cf *commonFlags) { cf.maxHops = 300 }, true},
		{"max hops negative", func(cf *commonFlags) { cf.maxHops = -1 }, true},
		{"max hops zero", func(cf *commonFlags) { cf.maxHops = 0 }, true},
		{"first hop zero", func(cf *commonFlags) { cf.firstHop = 0 }, true},
		{"first hop negative", func(cf *commonFlags) { cf.firstHop = -1 }, true},
		{"first hop above max hops", func(cf *commonFlags) { cf.firstHop = 40; cf.maxHops = 30 }, true},
		{"queries zero", func(cf *commonFlags) { cf.queries = 0 }, true},
		{"queries negative", func(cf *commonFlags) { cf.queries = -1 }, true},
		{"queries too large", func(cf *commonFlags) { cf.queries = 101 }, true},
		{"timeout zero", func(cf *commonFlags) { cf.timeout = 0 }, true},
		{"timeout negative", func(cf *commonFlags) { cf.timeout = -time.Second }, true},
		{"parallel zero", func(cf *commonFlags) { cf.parallel = 0 }, true},
		{"parallel negative", func(cf *commonFlags) { cf.parallel = -1 }, true},
	} {
		cf := valid
		tc.mod(&cf)
		_, err := buildCommonOptions(&cf)
		if (err != nil) != tc.err {
			t.Fatalf("%s: buildCommonOptions(%+v) err=%v wantErr=%v", tc.name, cf, err, tc.err)
		}
		if err != nil && !errors.Is(err, followit.ErrInvalidArg) {
			t.Fatalf("%s: error should wrap ErrInvalidArg: %v", tc.name, err)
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
	} else if !strings.Contains(out, "followit trace  127.0.0.1") {
		t.Fatalf("trace output = %q", out)
	}

	// Ping sends one ICMP echo request and prints reply + summary.
	code, out, errOut = run("ping", "-c", "1", "-i", "1ms", "-w", "200ms", "--yes", "127.0.0.1")
	if code == 1 && strings.Contains(errOut, "permission denied") {
		// Non-root runners return the same permission failure as trace.
	} else if code != 0 || !strings.Contains(out, "followit ping  127.0.0.1 (127.0.0.1)  protocol: icmp  payload: 56 bytes") ||
		!strings.Contains(out, "64 bytes from 127.0.0.1: icmp_seq=1") ||
		!strings.Contains(out, "1 packets transmitted, 1 received, 0.0% packet loss") ||
		!strings.Contains(out, "rtt min/avg/max =") {
		t.Fatalf("ping loopback code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Trace streaming mode prints a header and one line per completed probe.
	code, out, errOut = run(append([]string{"trace", "--stream"}, baseArgs...)...)
	if code == 1 && strings.Contains(errOut, "permission denied") {
		// Non-root runners return the same permission failure as regular trace.
	} else if code != 0 || !strings.Contains(out, "followit trace  127.0.0.1 (127.0.0.1)  protocol: icmp  max-hops: 1  probes: 1") ||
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
	} else if code != 0 || !strings.Contains(out, "followit mtr  127.0.0.1 (127.0.0.1)  protocol: icmp") || !strings.Contains(out, "TTL") {
		t.Fatalf("mtr report code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Stream mode: same optional loopback behavior.
	code, out, errOut = run(append([]string{"mtr", "--stream", "-c", "1", "-i", "1ms"}, baseArgs...)...)
	if permissionDenied {
		if code != 1 || !strings.Contains(errOut, "permission denied") {
			t.Fatalf("mtr stream nonroot code=%d stderr=%q", code, errOut)
		}
	} else if code != 0 || !strings.Contains(out, "followit mtr  127.0.0.1 (127.0.0.1)  protocol: icmp") {
		t.Fatalf("mtr stream code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

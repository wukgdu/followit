// Package cli implements followit's command-line interface using only Go's
// standard flag package for parsing.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/wukgdu/followit"
	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
	"github.com/wukgdu/followit/internal/tui"
)

// Version is the CLI version reported by "followit version".
var Version = followit.Version

// Run executes the CLI with the given arguments and streams and returns the
// process exit code (0 success, 1 engine/target/runtime error, 2 usage error).
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 {
		usageGeneral(stderr)
		return 2
	}
	switch args[0] {
	case "ping":
		return runPing(ctx, args[1:], stdin, stdout, stderr)
	case "trace":
		return runTrace(ctx, args[1:], stdin, stdout, stderr)
	case "mtr":
		return runMTR(ctx, args[1:], stdin, stdout, stderr)
	case "pmtu":
		return runPMTU(ctx, args[1:], stdout, stderr)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "help":
		return runHelp(args[1:], stdout, stderr)
	default:
		if !looksLikeImplicitTraceTarget(args[0]) {
			return usageError(stderr, fmt.Errorf("unknown command %q", args[0]), usageGeneral)
		}
		return runTrace(ctx, args, stdin, stdout, stderr)
	}
}

func looksLikeImplicitTraceTarget(arg string) bool {
	if arg == "" {
		return false
	}
	if strings.HasPrefix(arg, "-") {
		return true
	}
	if net.ParseIP(arg) != nil {
		return true
	}
	if strings.ContainsAny(arg, ".:") {
		return true
	}
	return strings.EqualFold(arg, "localhost")
}

type commonFlags struct {
	protocol    string
	ipv4        bool
	ipv6        bool
	maxHops     int
	firstHop    int
	queries     int
	timeout     time.Duration
	port        int
	parallel    int
	payloadSize int
	sequential  bool
	rdns        bool
	showMPLS    bool
	source      string
}

func registerBoolAlias(fs *flag.FlagSet, p *bool, def bool, names ...string) {
	for _, name := range names {
		fs.BoolVar(p, name, def, "")
	}
}

func registerStringAlias(fs *flag.FlagSet, p *string, def string, names ...string) {
	for _, name := range names {
		fs.StringVar(p, name, def, "")
	}
}

func registerIntAlias(fs *flag.FlagSet, p *int, def int, names ...string) {
	for _, name := range names {
		fs.IntVar(p, name, def, "")
	}
}

func registerDurationAlias(fs *flag.FlagSet, p *time.Duration, def time.Duration, names ...string) {
	for _, name := range names {
		fs.DurationVar(p, name, def, "")
	}
}

func maxPayloadSizeForIPVersion(ipv followit.IPVersion) int {
	fam := engine.FamilyV4
	if ipv == followit.IPv6 {
		fam = engine.FamilyV6
	}
	return probe.MaxPayloadForFamily(fam)
}

func registerCommon(fs *flag.FlagSet, defaultQueries int, defaultTimeout time.Duration) *commonFlags {
	cf := &commonFlags{}
	registerStringAlias(fs, &cf.protocol, "icmp", "p", "protocol")
	registerBoolAlias(fs, &cf.ipv4, false, "4", "ipv4")
	registerBoolAlias(fs, &cf.ipv6, false, "6", "ipv6")
	registerIntAlias(fs, &cf.maxHops, 30, "m", "max-hops")
	registerIntAlias(fs, &cf.firstHop, 1, "f", "first-hop")
	registerIntAlias(fs, &cf.queries, defaultQueries, "q", "queries")
	registerDurationAlias(fs, &cf.timeout, defaultTimeout, "w", "timeout")
	registerIntAlias(fs, &cf.port, 0, "P", "port")
	registerIntAlias(fs, &cf.parallel, 32, "parallel")
	registerIntAlias(fs, &cf.payloadSize, 56, "payload-size")
	registerBoolAlias(fs, &cf.sequential, false, "sequential")
	registerBoolAlias(fs, &cf.rdns, false, "rdns")
	registerBoolAlias(fs, &cf.showMPLS, false, "show-mpls")
	registerStringAlias(fs, &cf.source, "", "source")
	return cf
}

func traceMTRCommonUsage() string {
	return `Trace/MTR common flags:
  -p, --protocol string    probe protocol: icmp | udp | tcp (default "icmp")
  -4, --ipv4               force IPv4
  -6, --ipv6               force IPv6 (mutually exclusive with -4/--ipv4)
  -m, --max-hops int       maximum TTL/hop limit (default 30)
  -f, --first-hop int      first TTL (default 1)
  -q, --queries int        probes per hop (trace default 3, mtr default 1; max 100)
  -w, --timeout duration   per-probe timeout (trace default 3s, mtr default 1s)
  -P, --port int           destination port for UDP/TCP (default UDP 33434, TCP 80)
      --parallel int       global maximum in-flight probes (default 32)
      --sequential         disable multi-TTL concurrency (traditional hop-by-hop)
      --rdns               enable reverse DNS lookup (default off; no DNS when off)
      --show-mpls          show MPLS label stacks from ICMP extensions (default off)
      --json               output a JSON report (forces report mode; NDJSON/JSONL with --stream)
      --output string      write report/JSON output to FILE instead of stdout ("-"=stdout)
      --source string      optional local source IP literal
      --payload-size int   payload bytes for ICMP/UDP (default 56, range 8..65507; 8..65527 IPv6-only)
  -h, --help               show this help
`
}

func pingFlagsUsage() string {
	return `Ping flags:
  -c, --count int           echo requests to send (default 0 = until interrupted)
  -i, --interval duration   wait between echo requests (default 1s, minimum 1ms)
      --max-in-flight int   maximum concurrent probes (default 32)
      --yes                 confirm high-rate/backpressured ping parameters without prompting
  -w, --timeout duration    per-reply timeout (default 3s)
  -4, --ipv4                force IPv4
  -6, --ipv6                force IPv6 (mutually exclusive with -4/--ipv4)
      --json                output a final JSON summary instead of text
      --output string       write report/JSON output to FILE instead of stdout ("-"=stdout)
      --source string       optional local source IP literal
      --payload-size int    ICMP Echo data bytes (default 56, range 8..65507; 8..65527 IPv6-only)
      --sequential          wait for each reply/timeout before sending the next request
  -h, --help                show this help
`
}

func usageGeneral(w io.Writer) {
	fmt.Fprint(w, `followit — traceroute, MTR, ping & PMTU in pure Go

Usage:
  followit [flags] <target> [target...]        traceroute (same as "followit trace")
  followit ping [flags] <target>               ICMP echo ping
  followit trace [flags] <target> [target...]  traceroute
  followit mtr [flags] <target> [target...]    MTR: TUI on a TTY for one target; --report/--stream text
  followit pmtu [flags] <target>               discover path MTU (DF probing)
  followit version                             print version
  followit help [command]                      show general or command help

Flags must precede targets. Use "--" before a target that starts with "-".

`+traceMTRCommonUsage()+`
Trace flags:
      --report           print the final grouped trace after all probes finish
                         (default when not a TTY or with multiple targets)
      --stream           print one line per hop in TTL order as hops complete (single target only)
      --tui              interactive full-screen trace TUI (default on a TTY for one target)

MTR flags:
  -c, --cycles int                cycles to run (TUI/stream default 0 = until canceled; report default 10)
  -i, --interval duration        wait between cycles (default 1s)
      --rediscovery-threshold int consecutive destination-missed cycles before full-range rediscovery (default 3, range 1..100)
      --report                    print a final report after the configured cycles
      --stream                    print one report per cycle (single target only)
      --tui                       force the interactive TUI (single target, requires a TTY)

`+pingFlagsUsage()+`
`+pmtuFlagsUsage())
}

func usagePing(w io.Writer) {
	fmt.Fprint(w, `Usage:
  followit ping [flags] <target>

Send ICMP/ICMPv6 Echo requests to one target. By default it runs until
interrupted; use -c/--count to send a fixed number of requests. Only the
Ping flags below are accepted; trace/MTR flags are not valid for ping.
Tiny intervals (below 10ms), or intervals below 100ms whose non-sequential
timeout/interval ratio exceeds --max-in-flight, prompt for confirmation on a
TTY before probing; only single-probe runs (-c 1) are exempt, and
non-interactive runs need --yes.

`+pingFlagsUsage())
}

func usageTrace(w io.Writer) {
	fmt.Fprint(w, `Usage:
  followit trace [flags] <target> [target...]
  followit [flags] <target> [target...]

Trace the network path to each target. Results are printed in target order.

`+traceMTRCommonUsage()+`
Trace flags:
      --report           print the final grouped trace after all probes finish
                         (default when not a TTY or with multiple targets)
      --stream           print one line per hop in TTL order as hops complete (single target only)
      --tui              interactive full-screen trace TUI (default on a TTY for one target)
`)
}

func usageMTR(w io.Writer) {
	fmt.Fprint(w, `Usage:
  followit mtr [flags] <target> [target...]

MTR continuously probes a target. With a TTY and one target, the interactive
Bubble Tea TUI starts by default. --report prints a final table (default 10
cycles when -c is not given); --stream prints one table per cycle. Multiple
targets always use report mode.

`+traceMTRCommonUsage()+`MTR flags:
  -c, --cycles int                cycles to run (TUI/stream default 0 = until canceled; report default 10)
  -i, --interval duration        wait between cycles (default 1s)
      --rediscovery-threshold int consecutive destination-missed cycles before full-range rediscovery (default 3, range 1..100)
      --report                    print a final report after the configured cycles
      --stream                    print one report per cycle (single target only)
      --tui                       force the interactive TUI (single target, requires a TTY)
`)
}

func usageVersion(w io.Writer) {
	fmt.Fprintln(w, "Usage: followit version")
}

func isContextCancellation(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func isReportableError(err error) bool {
	return err != nil && !isContextCancellation(err)
}

func printError(w io.Writer, target string, err error) {
	msg := strings.TrimPrefix(err.Error(), "followit: ")
	if target == "" {
		fmt.Fprintf(w, "followit: %s\n", msg)
		return
	}
	fmt.Fprintf(w, "followit: %s: %s\n", target, msg)
}

func usageError(stderr io.Writer, err error, usage func(io.Writer)) int {
	printError(stderr, "", err)
	fmt.Fprintln(stderr)
	usage(stderr)
	return 2
}

func visitedAny(fs *flag.FlagSet, names ...string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		for _, name := range names {
			if f.Name == name {
				found = true
			}
		}
	})
	return found
}

func positionalTargets(fs *flag.FlagSet, originalArgs []string) ([]string, error) {
	pos := fs.Args()
	if len(pos) == 0 {
		return nil, nil
	}
	start := len(originalArgs) - len(pos)
	// Go's flag package consumes a leading "--" before returning fs.Args(),
	// while a later "--" remains in pos and must act as a terminator too.
	terminated := start > 0 && start-1 < len(originalArgs) && originalArgs[start-1] == "--"
	targets := make([]string, 0, len(pos))
	for _, a := range pos {
		if !terminated && a == "--" {
			terminated = true
			continue
		}
		if !terminated && strings.HasPrefix(a, "-") && a != "-" {
			return nil, fmt.Errorf("flags must precede targets (got %q after targets); use -- before a target beginning with '-'", a)
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return nil, nil
	}
	return targets, nil
}

func buildCommonOptions(cf *commonFlags) (followit.Options, error) {
	proto, err := followit.ParseProtocol(cf.protocol)
	if err != nil {
		return followit.Options{}, err
	}
	if cf.ipv4 && cf.ipv6 {
		return followit.Options{}, fmt.Errorf("%w: -4/--ipv4 and -6/--ipv6 are mutually exclusive", followit.ErrInvalidArg)
	}
	if cf.port < 0 || cf.port > 65535 {
		return followit.Options{}, fmt.Errorf("%w: port must be between 1 and 65535", followit.ErrInvalidArg)
	}
	if cf.firstHop < 1 {
		return followit.Options{}, fmt.Errorf("%w: first hop must be at least 1", followit.ErrInvalidArg)
	}
	if cf.maxHops < 1 || cf.maxHops > 255 {
		return followit.Options{}, fmt.Errorf("%w: max hops must be between 1 and 255", followit.ErrInvalidArg)
	}
	if cf.firstHop > cf.maxHops {
		return followit.Options{}, fmt.Errorf("%w: first hop must not exceed max hops", followit.ErrInvalidArg)
	}
	if cf.queries < 1 {
		return followit.Options{}, fmt.Errorf("%w: queries must be at least 1", followit.ErrInvalidArg)
	}
	if cf.queries > 100 {
		return followit.Options{}, fmt.Errorf("%w: queries must be between 1 and 100", followit.ErrInvalidArg)
	}
	if cf.timeout <= 0 {
		return followit.Options{}, fmt.Errorf("%w: timeout must be greater than 0", followit.ErrInvalidArg)
	}
	if cf.parallel < 1 {
		return followit.Options{}, fmt.Errorf("%w: parallel must be at least 1", followit.ErrInvalidArg)
	}
	ipv := followit.IPAny
	if cf.ipv4 {
		ipv = followit.IPv4
	} else if cf.ipv6 {
		ipv = followit.IPv6
	}
	if cf.payloadSize < 8 {
		return followit.Options{}, fmt.Errorf("%w: payload size must be at least 8 bytes", followit.ErrInvalidArg)
	}
	if limit := maxPayloadSizeForIPVersion(ipv); cf.payloadSize > limit {
		return followit.Options{}, fmt.Errorf("%w: payload size must not exceed %d bytes", followit.ErrInvalidArg, limit)
	}
	if cf.source != "" {
		src := net.ParseIP(cf.source)
		if src == nil {
			return followit.Options{}, fmt.Errorf("%w: invalid source IP %q", followit.ErrInvalidArg, cf.source)
		}
		srcV4 := src.To4() != nil
		if ipv == followit.IPv4 && !srcV4 {
			return followit.Options{}, fmt.Errorf("%w: IPv6 source address cannot be used with -4/--ipv4", followit.ErrInvalidArg)
		}
		if ipv == followit.IPv6 && srcV4 {
			return followit.Options{}, fmt.Errorf("%w: IPv4 source address cannot be used with -6/--ipv6", followit.ErrInvalidArg)
		}
	}
	return followit.Options{
		Protocol:    proto,
		IPVersion:   ipv,
		FirstHop:    cf.firstHop,
		MaxHops:     cf.maxHops,
		Queries:     cf.queries,
		Timeout:     cf.timeout,
		Parallel:    cf.parallel,
		Sequential:  cf.sequential,
		Port:        cf.port,
		PayloadSize: cf.payloadSize,
		ResolveRDNS: cf.rdns,
		Source:      cf.source,
		ShowMPLS:    cf.showMPLS,
	}, nil
}

type traceConfig struct {
	report     bool
	stream     bool
	tui        bool
	jsonOutput bool
	output     string
	showMPLS   bool
	targets    []string
	opt        followit.Options
}

func parseTraceArgs(args []string) (traceConfig, bool, error) {
	var cfg traceConfig
	fs := flag.NewFlagSet("followit trace", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cf := registerCommon(fs, 3, 3*time.Second)
	var reportMode, streamMode, tuiMode, jsonOutput bool
	output := ""
	registerBoolAlias(fs, &reportMode, false, "report")
	registerBoolAlias(fs, &streamMode, false, "stream")
	registerBoolAlias(fs, &tuiMode, false, "tui")
	registerBoolAlias(fs, &jsonOutput, false, "json")
	registerStringAlias(fs, &output, "", "output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, true, nil
		}
		return cfg, false, err
	}
	targets, err := positionalTargets(fs, args)
	if err != nil {
		return cfg, false, err
	}
	if len(targets) == 0 {
		return cfg, false, errors.New("missing target")
	}
	if reportMode && streamMode {
		return cfg, false, errors.New("--report and --stream are mutually exclusive")
	}
	if reportMode && tuiMode {
		return cfg, false, errors.New("--report and --tui are mutually exclusive")
	}
	if streamMode && tuiMode {
		return cfg, false, errors.New("--stream and --tui are mutually exclusive")
	}
	if jsonOutput && tuiMode {
		return cfg, false, errors.New("--json and --tui are mutually exclusive")
	}
	if output != "" && tuiMode {
		return cfg, false, errors.New("--output and --tui are mutually exclusive")
	}
	if streamMode && len(targets) > 1 {
		return cfg, false, errors.New("--stream supports a single target only")
	}
	if tuiMode && len(targets) > 1 {
		return cfg, false, errors.New("--tui supports a single target only")
	}
	if visitedAny(fs, "P", "port") && cf.port < 1 {
		return cfg, false, fmt.Errorf("%w: port must be between 1 and 65535", followit.ErrInvalidArg)
	}
	opt, err := buildCommonOptions(cf)
	if err != nil {
		return cfg, false, err
	}
	cfg.report = reportMode
	cfg.stream = streamMode
	cfg.tui = tuiMode
	cfg.jsonOutput = jsonOutput
	cfg.output = output
	cfg.showMPLS = cf.showMPLS
	cfg.targets = targets
	cfg.opt = opt
	return cfg, false, nil
}

func traceStreamHeader(target string, addr net.IP, opt followit.Options) string {
	maxHops := opt.MaxHops
	if maxHops <= 0 {
		maxHops = 30
	}
	queries := opt.Queries
	if queries <= 0 {
		queries = 3
	}
	if addr != nil {
		return fmt.Sprintf("followit trace  %s (%s)  protocol: %s  max-hops: %d  probes: %d\n",
			target, addr.String(), opt.Protocol.String(), maxHops, queries)
	}
	return fmt.Sprintf("followit trace  %s  protocol: %s  max-hops: %d  probes: %d\n",
		target, opt.Protocol.String(), maxHops, queries)
}

type traceStreamPrinter struct {
	out      io.Writer
	pending  map[int]followit.Hop
	nextTTL  int
	reached  bool
	showMPLS bool
}

func newTraceStreamPrinter(out io.Writer, opt followit.Options) *traceStreamPrinter {
	first := opt.FirstHop
	if first <= 0 {
		first = 1
	}
	maxHops := opt.MaxHops
	if maxHops <= 0 {
		maxHops = 30
	}
	if first > maxHops {
		first = maxHops
	}
	return &traceStreamPrinter{
		out:     out,
		pending: make(map[int]followit.Hop),
		nextTTL: first,
	}
}

func hopHasDestination(hop followit.Hop) bool {
	for i := range hop.Probes {
		if hop.Probes[i].Status == followit.StatusDestination {
			return true
		}
	}
	return false
}

func (p *traceStreamPrinter) handle(ev followit.Event) {
	if p.reached || ev.Type != followit.EventHop || ev.Hop == nil {
		return
	}
	if ev.Hop.TTL < p.nextTTL {
		return
	}
	p.pending[ev.Hop.TTL] = *ev.Hop
	for {
		hop, ok := p.pending[p.nextTTL]
		if !ok {
			return
		}
		delete(p.pending, p.nextTTL)
		followit.FormatTraceHop(p.out, traceHopForDisplay(hop, p.showMPLS))
		p.nextTTL++
		if hopHasDestination(hop) {
			p.reached = true
			p.pending = nil
			return
		}
	}
}

type traceStreamOutput struct {
	out           io.Writer
	target        string
	opt           followit.Options
	printer       *traceStreamPrinter
	headerWritten bool
	showMPLS      bool
}

func newTraceStreamOutput(out io.Writer, target string, opt followit.Options) *traceStreamOutput {
	return &traceStreamOutput{
		out:     out,
		target:  target,
		opt:     opt,
		printer: newTraceStreamPrinter(out, opt),
	}
}

func (o *traceStreamOutput) printHeader(addr net.IP) {
	if o.headerWritten {
		return
	}
	fmt.Fprint(o.out, traceStreamHeader(o.target, addr, o.opt))
	o.headerWritten = true
}

func (o *traceStreamOutput) handle(ev followit.Event) error {
	switch ev.Type {
	case followit.EventTargetResolved:
		if ev.Target == o.target {
			o.printHeader(ev.Addr)
		}
	case followit.EventHop:
		if !o.headerWritten {
			o.printHeader(nil)
		}
		o.printer.handle(ev)
	case followit.EventTargetDone:
		if isReportableError(ev.Err) {
			return ev.Err
		}
	}
	return nil
}

func runTraceStream(ctx context.Context, target string, opt followit.Options, stdout, stderr io.Writer, showMPLS bool) int {
	ch, err := followit.TraceStreamReliable(ctx, []string{target}, opt)
	if err != nil {
		printError(stderr, "", err)
		if errors.Is(err, followit.ErrInvalidArg) {
			return 2
		}
		return 1
	}
	out := newTraceStreamOutput(stdout, target, opt)
	out.showMPLS = showMPLS
	out.printer.showMPLS = showMPLS
	failed := false
	for ev := range ch {
		if err := out.handle(ev); err != nil {
			failed = true
			printError(stderr, target, err)
		}
	}
	if failed {
		return 1
	}
	return 0
}

func traceModeFor(cfg traceConfig, tty bool) string {
	switch {
	case cfg.report:
		return "report"
	case cfg.stream:
		return "stream"
	case cfg.tui:
		return "tui"
	case cfg.jsonOutput || cfg.output != "":
		return "report"
	case tty && len(cfg.targets) == 1:
		return "tui"
	default:
		return "report"
	}
}

func runTrace(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg, help, err := parseTraceArgs(args)
	if help {
		usageTrace(stdout)
		return 0
	}
	if err != nil {
		return usageError(stderr, err, usageTrace)
	}
	isTTY := isTerminal(stdin) && isTerminal(stdout)
	mode := traceModeFor(cfg, isTTY)
	if mode == "tui" {
		if !isTTY {
			return usageError(stderr, errors.New("--tui requires a terminal (TTY)"), usageTrace)
		}
		if err := tui.RunTrace(ctx, cfg.targets[0], cfg.opt, stdout, cfg.showMPLS); err != nil {
			printError(stderr, "", err)
			if errors.Is(err, followit.ErrInvalidArg) {
				return 2
			}
			return 1
		}
		return 0
	}
	if mode == "stream" {
		out, closeOut, openErr := openStreamOutput(stdout, cfg.output)
		if openErr != nil {
			printError(stderr, "", openErr)
			return 1
		}
		var code int
		if cfg.jsonOutput {
			code = runTraceStreamJSON(ctx, cfg.targets[0], cfg.opt, out, stderr)
		} else {
			code = runTraceStream(ctx, cfg.targets[0], cfg.opt, out, stderr, cfg.showMPLS)
		}
		if closeErr := closeOut(); closeErr != nil {
			printError(stderr, "", closeErr)
			if code == 0 {
				code = 1
			}
		}
		return code
	}
	results, err := followit.Trace(ctx, cfg.targets, cfg.opt)
	if err != nil {
		printError(stderr, "", err)
		if errors.Is(err, followit.ErrInvalidArg) {
			return 2
		}
		return 1
	}
	failed := false
	var buf bytes.Buffer
	if cfg.jsonOutput {
		if err := followit.WriteTraceJSON(&buf, results, cfg.opt); err != nil {
			printError(stderr, "", err)
			return 1
		}
		for i, r := range results {
			if isReportableError(r.Err) {
				failed = true
				printError(stderr, cfg.targets[i], r.Err)
			}
		}
	} else {
		printed := false
		for i, r := range results {
			if isReportableError(r.Err) && len(r.Hops) == 0 {
				failed = true
				printError(stderr, cfg.targets[i], r.Err)
				continue
			}
			if printed {
				fmt.Fprintln(&buf)
			}
			followit.FormatTrace(&buf, traceResultForDisplay(r, cfg.showMPLS))
			printed = true
			if isReportableError(r.Err) {
				failed = true
				printError(stderr, cfg.targets[i], r.Err)
			}
		}
	}
	if err := writeReportBytes(stdout, cfg.output, buf.Bytes()); err != nil {
		printError(stderr, "", err)
		return 1
	}
	if failed {
		return 1
	}
	return 0
}

type pingConfig struct {
	target     string
	yes        bool
	jsonOutput bool
	output     string
	opt        followit.PingOptions
}

func parsePingArgs(args []string) (pingConfig, bool, error) {
	var cfg pingConfig
	fs := flag.NewFlagSet("followit ping", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	count := 0
	interval := time.Second
	timeout := 3 * time.Second
	maxInFlight := 32
	var ipv4, ipv6, sequential, yes bool
	source := ""
	payloadSize := 56
	registerIntAlias(fs, &count, 0, "c", "count")
	registerDurationAlias(fs, &interval, time.Second, "i", "interval")
	registerDurationAlias(fs, &timeout, 3*time.Second, "w", "timeout")
	registerBoolAlias(fs, &ipv4, false, "4", "ipv4")
	registerBoolAlias(fs, &ipv6, false, "6", "ipv6")
	registerStringAlias(fs, &source, "", "source")
	registerIntAlias(fs, &payloadSize, 56, "payload-size")
	registerBoolAlias(fs, &sequential, false, "sequential")
	registerIntAlias(fs, &maxInFlight, 32, "max-in-flight")
	registerBoolAlias(fs, &yes, false, "yes")
	var jsonOutput, streamMode bool
	output := ""
	registerBoolAlias(fs, &jsonOutput, false, "json")
	registerBoolAlias(fs, &streamMode, false, "stream")
	registerStringAlias(fs, &output, "", "output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, true, nil
		}
		return cfg, false, err
	}
	targets, err := positionalTargets(fs, args)
	if err != nil {
		return cfg, false, err
	}
	if len(targets) == 0 {
		return cfg, false, errors.New("missing target")
	}
	if len(targets) > 1 {
		return cfg, false, errors.New("ping supports a single target only")
	}
	if streamMode {
		return cfg, false, errors.New("ping does not support --stream")
	}
	if ipv4 && ipv6 {
		return cfg, false, fmt.Errorf("%w: -4/--ipv4 and -6/--ipv6 are mutually exclusive", followit.ErrInvalidArg)
	}
	if count < 0 {
		return cfg, false, fmt.Errorf("%w: count must not be negative", followit.ErrInvalidArg)
	}
	if interval < 0 {
		return cfg, false, fmt.Errorf("%w: interval must not be negative", followit.ErrInvalidArg)
	}
	if interval < time.Millisecond {
		return cfg, false, fmt.Errorf("%w: interval must be at least 1ms", followit.ErrInvalidArg)
	}
	if timeout < 0 {
		return cfg, false, fmt.Errorf("%w: timeout must not be negative", followit.ErrInvalidArg)
	}
	if timeout == 0 {
		return cfg, false, fmt.Errorf("%w: timeout must be greater than 0", followit.ErrInvalidArg)
	}
	if maxInFlight < 1 {
		return cfg, false, fmt.Errorf("%w: max in-flight must be at least 1", followit.ErrInvalidArg)
	}
	ipv := followit.IPAny
	if ipv4 {
		ipv = followit.IPv4
	} else if ipv6 {
		ipv = followit.IPv6
	}
	if payloadSize < 8 {
		return cfg, false, fmt.Errorf("%w: payload size must be at least 8 bytes", followit.ErrInvalidArg)
	}
	if limit := maxPayloadSizeForIPVersion(ipv); payloadSize > limit {
		return cfg, false, fmt.Errorf("%w: payload size must not exceed %d bytes", followit.ErrInvalidArg, limit)
	}
	if source != "" {
		src := net.ParseIP(source)
		if src == nil {
			return cfg, false, fmt.Errorf("%w: invalid source IP %q", followit.ErrInvalidArg, source)
		}
		srcV4 := src.To4() != nil
		if ipv == followit.IPv4 && !srcV4 {
			return cfg, false, fmt.Errorf("%w: IPv6 source address cannot be used with -4/--ipv4", followit.ErrInvalidArg)
		}
		if ipv == followit.IPv6 && srcV4 {
			return cfg, false, fmt.Errorf("%w: IPv4 source address cannot be used with -6/--ipv6", followit.ErrInvalidArg)
		}
	}
	cfg.target = targets[0]
	cfg.yes = yes
	cfg.jsonOutput = jsonOutput
	cfg.output = output
	cfg.opt = followit.PingOptions{
		Count:       count,
		Interval:    interval,
		Timeout:     timeout,
		MaxInFlight: maxInFlight,
		IPVersion:   ipv,
		PayloadSize: payloadSize,
		Source:      source,
		Sequential:  sequential,
	}
	return cfg, false, nil
}

func effectivePingGuard(opt followit.PingOptions) (interval, timeout time.Duration, maxInFlight int) {
	interval = opt.Interval
	if interval <= 0 {
		interval = time.Second
	}
	timeout = opt.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	maxInFlight = opt.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = 32
	}
	return interval, timeout, maxInFlight
}

const (
	pingTinyInterval              = 10 * time.Millisecond
	pingBackpressureCheckInterval = 100 * time.Millisecond
)

func pingNeedsConfirmation(opt followit.PingOptions) bool {
	interval, timeout, maxInFlight := effectivePingGuard(opt)
	// A single probe cannot form a sustained high-rate run, regardless of the
	// configured interval, timeout or in-flight cap.
	if opt.Count == 1 {
		return false
	}
	if interval < pingTinyInterval {
		return true
	}
	if opt.Sequential || interval >= pingBackpressureCheckInterval {
		return false
	}
	return float64(timeout)/float64(interval) > float64(maxInFlight)
}

func confirmPingRisk(opt followit.PingOptions, yes, interactive bool, in io.Reader, out io.Writer) (bool, error) {
	if !pingNeedsConfirmation(opt) || yes {
		return true, nil
	}
	interval, timeout, maxInFlight := effectivePingGuard(opt)
	if !interactive {
		return false, errors.New("high-rate or backpressured ping parameters require --yes in non-interactive mode (or use a larger interval/timeout)")
	}
	fmt.Fprintf(out, "warning: high-rate or backpressured ping parameters (interval=%s, timeout=%s, max-in-flight=%d); in-flight probes are capped and excess sends may be delayed.\n", interval, timeout, maxInFlight)
	fmt.Fprint(out, "Continue? [y/N]: ")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

func pingMillis(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func writePingReply(w io.Writer, reply followit.PingReply, payloadSize int) {
	switch reply.Status {
	case followit.StatusDestination:
		addr := "unknown"
		if reply.Addr != nil {
			addr = reply.Addr.String()
		}
		if reply.TTL > 0 {
			fmt.Fprintf(w, "%d bytes from %s: icmp_seq=%d ttl=%d time=%.3f ms\n",
				payloadSize+8, addr, reply.Seq, reply.TTL, pingMillis(reply.RTT))
		} else {
			fmt.Fprintf(w, "%d bytes from %s: icmp_seq=%d time=%.3f ms\n",
				payloadSize+8, addr, reply.Seq, pingMillis(reply.RTT))
		}
	case followit.StatusTimeout:
		fmt.Fprintf(w, "Request timeout for icmp_seq %d\n", reply.Seq)
	case followit.StatusHop:
		addr := "unknown"
		if reply.Addr != nil {
			addr = reply.Addr.String()
		}
		fmt.Fprintf(w, "From %s: icmp_seq=%d Time to live exceeded\n", addr, reply.Seq)
	case followit.StatusUnreachable:
		addr := "unknown"
		if reply.Addr != nil {
			addr = reply.Addr.String()
		}
		fmt.Fprintf(w, "From %s: icmp_seq=%d Destination unreachable\n", addr, reply.Seq)
	default:
		if reply.Err != nil {
			fmt.Fprintf(w, "Request error for icmp_seq %d: %v\n", reply.Seq, reply.Err)
		} else {
			fmt.Fprintf(w, "Request error for icmp_seq %d\n", reply.Seq)
		}
	}
}

func writePingSummary(w io.Writer, target string, r *followit.PingResult) {
	if r == nil {
		return
	}
	fmt.Fprintf(w, "\n--- %s ping statistics ---\n", target)
	fmt.Fprintf(w, "%d packets transmitted, %d received, %.1f%% packet loss\n",
		r.Sent, r.Received, r.LossPct)
	if r.Received > 0 {
		fmt.Fprintf(w, "rtt min/avg/max = %.3f/%.3f/%.3f ms\n",
			pingMillis(r.Min), pingMillis(r.Avg), pingMillis(r.Max))
	}
}

type trackingWriter struct {
	w   io.Writer
	err error
}

func (t *trackingWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil && t.err == nil {
		t.err = err
	}
	return n, err
}

func runPing(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg, help, err := parsePingArgs(args)
	if help {
		usagePing(stdout)
		return 0
	}
	if err != nil {
		return usageError(stderr, err, usagePing)
	}
	interactive := isTerminal(stdin) && isTerminal(stdout)
	proceed, confirmErr := confirmPingRisk(cfg.opt, cfg.yes, interactive, stdin, stderr)
	if confirmErr != nil {
		return usageError(stderr, confirmErr, usagePing)
	}
	if !proceed {
		fmt.Fprintln(stderr, "followit: ping canceled")
		return 1
	}
	payloadSize := cfg.opt.PayloadSize
	if payloadSize <= 0 {
		payloadSize = 56
	}
	jsonMode := cfg.jsonOutput
	var textOut io.Writer = stdout
	var textClose func() error
	var textTracker *trackingWriter
	if !jsonMode {
		w, closeFn, openErr := openStreamOutput(stdout, cfg.output)
		if openErr != nil {
			printError(stderr, "", openErr)
			return 1
		}
		textClose = closeFn
		textTracker = &trackingWriter{w: w}
		textOut = textTracker
	}
	finishText := func(code int) int {
		if textClose != nil {
			if err := textClose(); err != nil {
				printError(stderr, "", err)
				if code == 0 {
					code = 1
				}
			}
			textClose = nil
		}
		if textTracker != nil && textTracker.err != nil {
			printError(stderr, "", textTracker.err)
			if code == 0 {
				code = 1
			}
		}
		return code
	}
	headerPrinted := false
	printHeader := func(addr net.IP) {
		if headerPrinted {
			return
		}
		ip := ""
		if addr != nil {
			ip = fmt.Sprintf(" (%s)", addr.String())
		}
		fmt.Fprintf(textOut, "followit ping  %s%s  protocol: icmp  payload: %d bytes\n",
			cfg.target, ip, payloadSize)
		headerPrinted = true
	}
	cfg.opt.OnResolved = func(addr net.IP) {
		if !jsonMode {
			printHeader(addr)
		}
	}
	cfg.opt.OnReply = func(reply followit.PingReply) {
		if jsonMode {
			return
		}
		if !headerPrinted {
			printHeader(nil)
		}
		writePingReply(textOut, reply, payloadSize)
	}
	result, err := followit.Ping(ctx, cfg.target, cfg.opt)
	if err != nil {
		printError(stderr, "", err)
		code := 1
		if errors.Is(err, followit.ErrInvalidArg) {
			code = 2
		}
		if !jsonMode {
			return finishText(code)
		}
		return code
	}
	if result == nil {
		if !jsonMode {
			return finishText(1)
		}
		return 1
	}
	if jsonMode {
		var buf bytes.Buffer
		if err := followit.WritePingJSON(&buf, result, cfg.opt); err != nil {
			printError(stderr, "", err)
			return 1
		}
		if err := writeReportBytes(stdout, cfg.output, buf.Bytes()); err != nil {
			printError(stderr, "", err)
			return 1
		}
		if isReportableError(result.Err) {
			printError(stderr, cfg.target, result.Err)
			if errors.Is(result.Err, followit.ErrInvalidArg) {
				return 2
			}
			return 1
		}
		if result.Received == 0 {
			return 1
		}
		return 0
	}
	if isReportableError(result.Err) {
		printError(stderr, cfg.target, result.Err)
		code := 1
		if errors.Is(result.Err, followit.ErrInvalidArg) {
			code = 2
		}
		return finishText(code)
	}
	if result.Sent > 0 || headerPrinted {
		printHeader(result.Addr)
		writePingSummary(textOut, cfg.target, result)
	}
	code := 0
	if result.Received == 0 {
		code = 1
	}
	return finishText(code)
}

type mtrConfig struct {
	mode       string
	targets    []string
	opt        followit.MTROptions
	jsonOutput bool
	output     string
	showMPLS   bool
}

func parseMTRArgs(args []string, stdin io.Reader, stdout io.Writer) (mtrConfig, bool, error) {
	var cfg mtrConfig
	fs := flag.NewFlagSet("followit mtr", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cf := registerCommon(fs, 1, time.Second)
	cycles := 0
	interval := time.Second
	rediscoveryThreshold := followit.DefaultRediscoveryThreshold
	var reportMode, streamMode, tuiMode, jsonOutput bool
	output := ""
	registerIntAlias(fs, &cycles, 0, "c", "cycles")
	registerDurationAlias(fs, &interval, time.Second, "i", "interval")
	registerIntAlias(fs, &rediscoveryThreshold, followit.DefaultRediscoveryThreshold, "rediscovery-threshold")
	registerBoolAlias(fs, &reportMode, false, "report")
	registerBoolAlias(fs, &streamMode, false, "stream")
	registerBoolAlias(fs, &tuiMode, false, "tui")
	registerBoolAlias(fs, &jsonOutput, false, "json")
	registerStringAlias(fs, &output, "", "output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, true, nil
		}
		return cfg, false, err
	}
	targets, err := positionalTargets(fs, args)
	if err != nil {
		return cfg, false, err
	}
	if len(targets) == 0 {
		return cfg, false, errors.New("missing target")
	}
	if reportMode && streamMode {
		return cfg, false, errors.New("--report and --stream are mutually exclusive")
	}
	if tuiMode && (reportMode || streamMode) {
		return cfg, false, errors.New("--tui cannot be combined with --report or --stream")
	}
	if jsonOutput && tuiMode {
		return cfg, false, errors.New("--json and --tui are mutually exclusive")
	}
	if output != "" && tuiMode {
		return cfg, false, errors.New("--output and --tui are mutually exclusive")
	}
	if (tuiMode || streamMode) && len(targets) > 1 {
		return cfg, false, errors.New("--tui and --stream support a single target only")
	}
	if cycles < 0 {
		return cfg, false, fmt.Errorf("%w: cycles must not be negative", followit.ErrInvalidArg)
	}
	if interval <= 0 {
		return cfg, false, fmt.Errorf("%w: interval must be greater than 0", followit.ErrInvalidArg)
	}
	if rediscoveryThreshold < 1 || rediscoveryThreshold > followit.MaxRediscoveryThreshold {
		return cfg, false, fmt.Errorf("%w: rediscovery threshold must be between 1 and %d", followit.ErrInvalidArg, followit.MaxRediscoveryThreshold)
	}
	if visitedAny(fs, "P", "port") && cf.port < 1 {
		return cfg, false, fmt.Errorf("%w: port must be between 1 and 65535", followit.ErrInvalidArg)
	}
	baseOpt, err := buildCommonOptions(cf)
	if err != nil {
		return cfg, false, err
	}
	isTTY := isTerminal(stdout) && isTerminal(stdin)
	mode := "report"
	switch {
	case reportMode:
		mode = "report"
	case streamMode:
		mode = "stream"
	case tuiMode:
		if !isTTY {
			return cfg, false, errors.New("--tui requires a terminal (TTY)")
		}
		mode = "tui"
	case len(targets) > 1:
		mode = "report"
	case jsonOutput || output != "":
		mode = "report"
	default:
		if isTTY {
			mode = "tui"
		} else {
			mode = "report"
		}
	}
	if !visitedAny(fs, "c", "cycles") {
		if mode == "report" {
			cycles = 10
		} else {
			cycles = 0
		}
	}
	cfg.mode = mode
	cfg.targets = targets
	cfg.jsonOutput = jsonOutput
	cfg.output = output
	cfg.showMPLS = cf.showMPLS
	cfg.opt = followit.MTROptions{
		Options:              baseOpt,
		Cycles:               cycles,
		Interval:             interval,
		RediscoveryThreshold: rediscoveryThreshold,
	}
	return cfg, false, nil
}

func writeMTRStream(stdout io.Writer, ch <-chan *followit.MTRSnapshot, showMPLS bool) error {
	lastPrintedCycle := -1
	printedAny := false
	for snap := range ch {
		if snap == nil {
			continue
		}
		if snap.Rediscovering {
			if printedAny {
				fmt.Fprintln(stdout)
			}
			fmt.Fprintln(stdout, "Rediscovering path after destination loss...")
			printedAny = true
			continue
		}
		if snap.Report != nil && snap.Cycle > 0 {
			// Non-Done snapshots are independent completed cycles; do not compare
			// their cycle number with previous ones because a path-length
			// rediscovery resets cycle numbering back to 1. Only the final Done
			// snapshot is suppressed when it duplicates the last printed cycle.
			print := !snap.Done || !printedAny || snap.Cycle != lastPrintedCycle
			if print {
				if printedAny {
					fmt.Fprintln(stdout)
				}
				followit.FormatMTR(stdout, mtrReportForDisplay(snap.Report, showMPLS))
				printedAny = true
				lastPrintedCycle = snap.Cycle
			}
		}
		if snap.Done && isReportableError(snap.Err) {
			return snap.Err
		}
	}
	return nil
}

func runMTR(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg, help, err := parseMTRArgs(args, stdin, stdout)
	if help {
		usageMTR(stdout)
		return 0
	}
	if err != nil {
		return usageError(stderr, err, usageMTR)
	}
	switch cfg.mode {
	case "report":
		reports, err := followit.MTR(ctx, cfg.targets, cfg.opt)
		if err != nil {
			printError(stderr, "", err)
			if errors.Is(err, followit.ErrInvalidArg) {
				return 2
			}
			return 1
		}
		failed := false
		var buf bytes.Buffer
		if cfg.jsonOutput {
			if err := followit.WriteMTRJSON(&buf, reports, cfg.opt); err != nil {
				printError(stderr, "", err)
				return 1
			}
			for i, r := range reports {
				if isReportableError(r.Err) {
					failed = true
					printError(stderr, cfg.targets[i], r.Err)
				}
			}
		} else {
			printed := false
			for i, r := range reports {
				if isReportableError(r.Err) && r.Cycles == 0 {
					failed = true
					printError(stderr, cfg.targets[i], r.Err)
					continue
				}
				if printed {
					fmt.Fprintln(&buf)
				}
				followit.FormatMTR(&buf, mtrReportForDisplay(r, cfg.showMPLS))
				printed = true
				if isReportableError(r.Err) {
					failed = true
					printError(stderr, cfg.targets[i], r.Err)
				}
			}
		}
		if err := writeReportBytes(stdout, cfg.output, buf.Bytes()); err != nil {
			printError(stderr, "", err)
			return 1
		}
		if failed {
			return 1
		}
		return 0

	case "stream":
		out, closeOut, openErr := openStreamOutput(stdout, cfg.output)
		if openErr != nil {
			printError(stderr, "", openErr)
			return 1
		}
		if cfg.jsonOutput {
			code := runMTRStreamJSON(ctx, cfg.targets[0], cfg.opt, out, stderr)
			if closeErr := closeOut(); closeErr != nil {
				printError(stderr, "", closeErr)
				if code == 0 {
					code = 1
				}
			}
			return code
		}
		ch, err := followit.MTRStream(ctx, cfg.targets[0], cfg.opt)
		if err != nil {
			_ = closeOut()
			printError(stderr, "", err)
			if errors.Is(err, followit.ErrInvalidArg) {
				return 2
			}
			return 1
		}
		code := 0
		if err := writeMTRStream(out, ch, cfg.showMPLS); err != nil {
			printError(stderr, cfg.targets[0], err)
			code = 1
		}
		if closeErr := closeOut(); closeErr != nil {
			printError(stderr, "", closeErr)
			if code == 0 {
				code = 1
			}
		}
		return code

	case "tui":
		if err := tui.RunWithOutput(ctx, cfg.targets[0], cfg.opt, stdout, cfg.showMPLS); err != nil {
			printError(stderr, "", err)
			if errors.Is(err, followit.ErrInvalidArg) {
				return 2
			}
			return 1
		}
		return 0
	}
	return 2
}
func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		if strings.HasPrefix(args[0], "-") && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help") {
			usageVersion(stdout)
			return 0
		}
		return usageError(stderr, fmt.Errorf("version takes no arguments"), usageVersion)
	}
	fmt.Fprintf(stdout, "followit %s\n", Version)
	return 0
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usageGeneral(stdout)
		return 0
	}
	switch args[0] {
	case "ping":
		usagePing(stdout)
	case "trace":
		usageTrace(stdout)
	case "mtr":
		usageMTR(stdout)
	case "pmtu":
		usagePMTU(stdout)
	case "version":
		usageVersion(stdout)
	case "help":
		usageGeneral(stdout)
	default:
		return usageError(stderr, fmt.Errorf("unknown command %q", args[0]), usageGeneral)
	}
	return 0
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

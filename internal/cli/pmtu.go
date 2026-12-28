package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/wukgdu/followit"
)

type pmtuConfig struct {
	target     string
	stream     bool
	jsonOutput bool
	output     string
	opt        followit.PMTUOptions
}

func pmtuFlagsUsage() string {
	return `PMTU flags:
  -p, --protocol string      probe protocol: udp | icmp (default "udp")
  -4, --ipv4                 force IPv4
  -6, --ipv6                 force IPv6 (mutually exclusive with -4/--ipv4)
  -P, --port int             UDP destination port (default 33434; ignored for icmp)
  -w, --timeout duration     per-probe timeout (default 2s)
      --retries int          retries per size (default 2, range 0..10)
      --min-size int         minimum payload bytes (default 8)
      --max-size int         maximum payload bytes (default 0 = protocol ceiling)
      --per-hop              walk TTLs from local MTU, retry on MTU drops, output per-hop PMTU
      --bottleneck           locate bottleneck with one fixed oversized probe per TTL
  -f, --first-hop int        first TTL for --per-hop/--bottleneck (default 1)
  -m, --max-hops int         maximum TTL for --per-hop/--bottleneck (default 30)
      --source string        optional local source IP literal
      --rdns                 enable reverse DNS lookup (default off)
      --json                 output a JSON report (NDJSON/JSONL with --stream)
      --output string        write output to FILE instead of stdout ("-"=stdout)
      --stream               print progress as probes/phases complete (NDJSON/JSONL with --json)
  -h, --help                 show this help
`
}

func usagePMTU(w io.Writer) {
	fmt.Fprint(w, `Usage:
  followit pmtu [flags] <target>

Discover the path MTU to one target using DF probes. The default library
protocol is ICMP; the CLI default is UDP. Use --per-hop for a per-hop PMTU
walk starting from the local egress interface MTU (when available) that
retries the current hop with a smaller probe when a hop reports a lower MTU,
or --bottleneck for the legacy fixed oversized-probe bottleneck scan.

`+pmtuFlagsUsage())
}

func parsePMTUArgs(args []string) (pmtuConfig, bool, error) {
	var cfg pmtuConfig
	fs := flag.NewFlagSet("followit pmtu", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	protocol := "udp"
	var ipv4, ipv6, perHop, bottleneck, rdns, jsonOutput, stream bool
	port := 33434
	timeout := 2 * time.Second
	retries := 2
	minSize := 8
	maxSize := 0
	firstHop := 1
	maxHops := 30
	source := ""
	output := ""
	registerStringAlias(fs, &protocol, "udp", "p", "protocol")
	registerBoolAlias(fs, &ipv4, false, "4", "ipv4")
	registerBoolAlias(fs, &ipv6, false, "6", "ipv6")
	registerIntAlias(fs, &port, 33434, "P", "port")
	registerDurationAlias(fs, &timeout, 2*time.Second, "w", "timeout")
	registerIntAlias(fs, &retries, 2, "retries")
	registerIntAlias(fs, &minSize, 8, "min-size")
	registerIntAlias(fs, &maxSize, 0, "max-size")
	registerBoolAlias(fs, &perHop, false, "per-hop")
	registerBoolAlias(fs, &bottleneck, false, "bottleneck")
	registerIntAlias(fs, &firstHop, 1, "f", "first-hop")
	registerIntAlias(fs, &maxHops, 30, "m", "max-hops")
	registerStringAlias(fs, &source, "", "source")
	registerBoolAlias(fs, &rdns, false, "rdns")
	registerBoolAlias(fs, &jsonOutput, false, "json")
	registerStringAlias(fs, &output, "", "output")
	registerBoolAlias(fs, &stream, false, "stream")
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
		return cfg, false, errors.New("pmtu supports a single target only")
	}
	if ipv4 && ipv6 {
		return cfg, false, fmt.Errorf("%w: -4/--ipv4 and -6/--ipv6 are mutually exclusive", followit.ErrInvalidArg)
	}
	if perHop && bottleneck {
		return cfg, false, fmt.Errorf("%w: --per-hop and --bottleneck are mutually exclusive", followit.ErrInvalidArg)
	}
	proto, err := followit.ParseProtocol(protocol)
	if err != nil {
		return cfg, false, err
	}
	if proto != followit.ProtocolICMP && proto != followit.ProtocolUDP {
		return cfg, false, fmt.Errorf("%w: pmtu supports only udp and icmp", followit.ErrInvalidArg)
	}
	if port < 1 || port > 65535 {
		return cfg, false, fmt.Errorf("%w: port must be between 1 and 65535", followit.ErrInvalidArg)
	}
	if timeout <= 0 {
		return cfg, false, fmt.Errorf("%w: timeout must be greater than 0", followit.ErrInvalidArg)
	}
	if retries < 0 || retries > 10 {
		return cfg, false, fmt.Errorf("%w: retries must be between 0 and 10", followit.ErrInvalidArg)
	}
	if minSize < 8 {
		return cfg, false, fmt.Errorf("%w: min size must be at least 8 bytes", followit.ErrInvalidArg)
	}
	ipv := followit.IPAny
	if ipv4 {
		ipv = followit.IPv4
	} else if ipv6 {
		ipv = followit.IPv6
	}
	if maxSize < 0 || maxSize > maxPayloadSizeForIPVersion(ipv) {
		return cfg, false, fmt.Errorf("%w: max size must not exceed %d bytes", followit.ErrInvalidArg, maxPayloadSizeForIPVersion(ipv))
	}
	if maxSize > 0 && minSize > maxSize {
		return cfg, false, fmt.Errorf("%w: min size must not exceed max size", followit.ErrInvalidArg)
	}
	if firstHop < 1 {
		return cfg, false, fmt.Errorf("%w: first hop must be at least 1", followit.ErrInvalidArg)
	}
	if maxHops < 1 || maxHops > 255 {
		return cfg, false, fmt.Errorf("%w: max hops must be between 1 and 255", followit.ErrInvalidArg)
	}
	if firstHop > maxHops {
		return cfg, false, fmt.Errorf("%w: first hop must not exceed max hops", followit.ErrInvalidArg)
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
	cfg.stream = stream
	cfg.jsonOutput = jsonOutput
	cfg.output = output
	cfg.opt = followit.PMTUOptions{
		Protocol:    proto,
		IPVersion:   ipv,
		Port:        port,
		Timeout:     timeout,
		Retries:     retries,
		RetriesSet:  true,
		MinSize:     minSize,
		MaxSize:     maxSize,
		PerHop:      perHop,
		Bottleneck:  bottleneck,
		FirstHop:    firstHop,
		MaxHops:     maxHops,
		Source:      source,
		ResolveRDNS: rdns,
	}
	return cfg, false, nil
}

func pmtuAddrLabel(addr net.IP, hostname string) string {
	if hostname != "" && addr != nil {
		return fmt.Sprintf("%s (%s)", hostname, addr.String())
	}
	if addr != nil {
		return addr.String()
	}
	return "???"
}

func writePMTUText(w io.Writer, r *followit.PMTUResult, perHop bool) {
	if r == nil {
		return
	}
	addr := ""
	if r.Addr != nil {
		addr = fmt.Sprintf(" (%s)", r.Addr.String())
	}
	fmt.Fprintf(w, "followit pmtu  %s%s  protocol: %s  path-mtu: %d  payload: %d\n",
		r.Target, addr, r.Protocol.String(), r.MTU, r.PayloadMTU)
	if r.BottleneckTTL > 0 {
		reported := r.ReportedMTU
		for _, h := range r.Hops {
			if h.TTL == r.BottleneckTTL && h.MTU > 0 {
				reported = h.MTU
				break
			}
		}
		fmt.Fprintf(w, "bottleneck: hop %d (%s)  reported-mtu: %d\n",
			r.BottleneckTTL, pmtuAddrLabel(r.BottleneckAddr, r.BottleneckHostname), reported)
	}
	if perHop && len(r.Hops) > 0 {
		fmt.Fprintln(w, "TTL  Addr  MTU")
		for _, h := range r.Hops {
			fmt.Fprintf(w, "%3d  %s  %d\n", h.TTL, pmtuAddrLabel(h.Addr, h.Hostname), h.MTU)
		}
	}
	if r.BlackholeSuspected {
		if r.BlackholeTTL > 0 {
			fmt.Fprintf(w, "warning: PMTU blackhole suspected at hop %d\n", r.BlackholeTTL)
		} else {
			fmt.Fprintln(w, "warning: PMTU blackhole suspected")
		}
	}
}

func writePMTUEventText(w io.Writer, ev followit.PMTUEvent) {
	switch ev.Type {
	case followit.PMTUEventProbe:
		if ev.ReportedMTU > 0 {
			fmt.Fprintf(w, "size=%d kind=%s mtu=%d\n", ev.Size, ev.Kind, ev.ReportedMTU)
		} else {
			fmt.Fprintf(w, "size=%d kind=%s\n", ev.Size, ev.Kind)
		}
	case followit.PMTUEventPhase:
		fmt.Fprintf(w, "phase: %s\n", ev.Phase)
	}
}

func pmtuExitCode(r *followit.PMTUResult) int {
	if r == nil {
		return 1
	}
	if r.Err != nil {
		return 1
	}
	if r.MTU <= 0 {
		return 1
	}
	return 0
}

func runPMTUStream(ctx context.Context, cfg pmtuConfig, stdout, stderr io.Writer) int {
	ch, err := followit.PMTUStream(ctx, cfg.target, cfg.opt)
	if err != nil {
		printError(stderr, "", err)
		if errors.Is(err, followit.ErrInvalidArg) {
			return 2
		}
		return 1
	}
	out, closeOut, openErr := openStreamOutput(stdout, cfg.output)
	if openErr != nil {
		go func() {
			for range ch {
			}
		}()
		printError(stderr, "", openErr)
		return 1
	}
	var enc *followit.NDJSONEncoder
	if cfg.jsonOutput {
		enc = followit.NewNDJSONEncoder(out, "pmtu")
	}
	var final *followit.PMTUResult
	var encodeErr error
	for ev := range ch {
		if cfg.jsonOutput {
			if encodeErr == nil {
				if err := enc.EncodePMTUEvent(ev); err != nil {
					encodeErr = err
				}
			}
		} else if ev.Type == followit.PMTUEventDone {
			if ev.Result != nil {
				writePMTUText(out, ev.Result, cfg.opt.PerHop || cfg.opt.Bottleneck)
			}
		} else {
			writePMTUEventText(out, ev)
		}
		if ev.Type == followit.PMTUEventDone {
			final = ev.Result
		}
	}
	if closeErr := closeOut(); closeErr != nil && encodeErr == nil {
		encodeErr = closeErr
	}
	if encodeErr != nil {
		printError(stderr, "", encodeErr)
		return 1
	}
	if final != nil && final.Err != nil &&
		!errors.Is(final.Err, context.Canceled) && !errors.Is(final.Err, context.DeadlineExceeded) {
		printError(stderr, cfg.target, final.Err)
	}
	return pmtuExitCode(final)
}

func runPMTU(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, help, err := parsePMTUArgs(args)
	if help {
		usagePMTU(stdout)
		return 0
	}
	if err != nil {
		return usageError(stderr, err, usagePMTU)
	}
	if cfg.stream {
		return runPMTUStream(ctx, cfg, stdout, stderr)
	}
	result, err := followit.PMTU(ctx, cfg.target, cfg.opt)
	if err != nil {
		printError(stderr, "", err)
		if errors.Is(err, followit.ErrInvalidArg) {
			return 2
		}
		return 1
	}
	if result == nil {
		return 1
	}
	var buf bytes.Buffer
	if cfg.jsonOutput {
		if err := followit.WritePMTUJSON(&buf, result, cfg.opt); err != nil {
			printError(stderr, "", err)
			return 1
		}
	} else {
		writePMTUText(&buf, result, cfg.opt.PerHop || cfg.opt.Bottleneck)
	}
	if err := writeReportBytes(stdout, cfg.output, buf.Bytes()); err != nil {
		printError(stderr, "", err)
		return 1
	}
	if result.Err != nil && !errors.Is(result.Err, context.Canceled) && !errors.Is(result.Err, context.DeadlineExceeded) {
		printError(stderr, cfg.target, result.Err)
	}
	return pmtuExitCode(result)
}

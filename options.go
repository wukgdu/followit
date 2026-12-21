package followit

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/wukgdu/followit/internal/mtr"
)

// Protocol selects the probe protocol.
type Protocol int

const (
	// ProtocolICMP uses ICMP/ICMPv6 Echo probes.
	ProtocolICMP Protocol = iota
	// ProtocolUDP uses UDP probes and ICMP unreachable errors.
	ProtocolUDP
	// ProtocolTCP uses TCP connect probes with unique local source ports.
	ProtocolTCP
)

// ParseProtocol parses a protocol name or unambiguous prefix (i, u, t, icmp,
// udp, tcp), case-insensitively.
func ParseProtocol(s string) (Protocol, error) {
	x := strings.ToLower(strings.TrimSpace(s))
	if x == "" {
		return ProtocolICMP, fmt.Errorf("%w: empty protocol", ErrInvalidArg)
	}
	switch {
	case strings.HasPrefix("icmp", x):
		return ProtocolICMP, nil
	case strings.HasPrefix("udp", x):
		return ProtocolUDP, nil
	case strings.HasPrefix("tcp", x):
		return ProtocolTCP, nil
	default:
		return ProtocolICMP, fmt.Errorf("%w: unknown protocol %q", ErrInvalidArg, s)
	}
}

// String implements fmt.Stringer.
func (p Protocol) String() string {
	switch p {
	case ProtocolICMP:
		return "icmp"
	case ProtocolUDP:
		return "udp"
	case ProtocolTCP:
		return "tcp"
	default:
		return "unknown"
	}
}

// IPVersion selects the address family used to resolve and probe targets.
type IPVersion int

const (
	// IPAny prefers IPv4 when both families are available.
	IPAny IPVersion = iota
	// IPv4 forces IPv4.
	IPv4
	// IPv6 forces IPv6.
	IPv6
)

// String implements fmt.Stringer.
func (v IPVersion) String() string {
	switch v {
	case IPAny:
		return "any"
	case IPv4:
		return "ipv4"
	case IPv6:
		return "ipv6"
	default:
		return "unknown"
	}
}

// Options controls traceroute and MTR probing. The zero value is usable:
// zero-valued fields select defaults, while negative or out-of-range explicit
// values are rejected with ErrInvalidArg by Trace, MTR and MTRStream.
type Options struct {
	Protocol    Protocol      // default ProtocolICMP
	IPVersion   IPVersion     // default IPAny (prefers IPv4)
	FirstHop    int           // default 1
	MaxHops     int           // default 30
	Queries     int           // per-hop probes: Trace default 3, MTR default 1 (maximum 100)
	Timeout     time.Duration // per-probe timeout: Trace default 3s, MTR default 1s
	Parallel    int           // global in-flight probe limit, default 32
	Sequential  bool          // false: concurrent multi-TTL probing; true: hop-by-hop
	Port        int           // UDP default 33434; TCP default 80; ignored for ICMP
	PayloadSize int           // probe payload bytes, default 56 (range 8..65507 IPv4/auto; 8..65527 IPv6-only)
	ResolveRDNS bool          // optional reverse DNS; default false (no queries)
	Source      string        // optional local source IP literal
}

// MTROptions controls MTR sampling in addition to Options.
type MTROptions struct {
	Options
	Cycles   int           // 0 = run until ctx is canceled; default 0
	Interval time.Duration // wait between cycles, default 1s
	// RediscoveryThreshold is the number of consecutive completed cycles
	// without any destination response before a full-range path rediscovery
	// scan runs. Default DefaultRediscoveryThreshold; valid explicit range
	// 1..MaxRediscoveryThreshold.
	RediscoveryThreshold int
}

const (
	maxQueries       = 100
	maxPayloadSizeV4 = 65507 // 65535 - IPv4 header(20) - ICMP/UDP header(8)
	// maxPayloadSizeV6 is the protocol ceiling without extension headers.
	// IPv6 source fragmentation adds an 8-byte Fragment header, leaving at
	// most 65519 bytes of payload data; path MTU limits may lower it further.
	maxPayloadSizeV6 = 65527 // 65535 IPv6 payload length - ICMPv6/UDP header(8)
	// DefaultRediscoveryThreshold is the default number of consecutive MTR
	// cycles without a destination response before full-range rediscovery.
	DefaultRediscoveryThreshold = mtr.DefaultRediscoveryThreshold
	// MaxRediscoveryThreshold is the maximum accepted explicit MTR rediscovery
	// threshold.
	MaxRediscoveryThreshold = 100
)

func maxPayloadSizeForIPVersion(v IPVersion) int {
	if v == IPv6 {
		return maxPayloadSizeV6
	}
	return maxPayloadSizeV4
}

func normalizeOptions(opt Options, forMTR bool) (Options, error) {
	switch opt.Protocol {
	case ProtocolICMP, ProtocolUDP, ProtocolTCP:
	default:
		return opt, fmt.Errorf("%w: unknown protocol %d", ErrInvalidArg, opt.Protocol)
	}
	switch opt.IPVersion {
	case IPAny, IPv4, IPv6:
	default:
		return opt, fmt.Errorf("%w: unknown IP version %d", ErrInvalidArg, opt.IPVersion)
	}
	if opt.FirstHop < 0 {
		return opt, fmt.Errorf("%w: first hop must be at least 1", ErrInvalidArg)
	}
	if opt.FirstHop == 0 {
		opt.FirstHop = 1
	}
	if opt.MaxHops < 0 || opt.MaxHops > 255 {
		return opt, fmt.Errorf("%w: max hops must be between 1 and 255", ErrInvalidArg)
	}
	if opt.MaxHops == 0 {
		opt.MaxHops = 30
	}
	if opt.FirstHop > opt.MaxHops {
		return opt, fmt.Errorf("%w: first hop must not exceed max hops", ErrInvalidArg)
	}
	if opt.Queries < 0 {
		return opt, fmt.Errorf("%w: queries must not be negative", ErrInvalidArg)
	}
	if opt.Queries == 0 {
		if forMTR {
			opt.Queries = 1
		} else {
			opt.Queries = 3
		}
	}
	if opt.Queries > maxQueries {
		return opt, fmt.Errorf("%w: queries must be between 1 and %d", ErrInvalidArg, maxQueries)
	}
	if opt.Timeout < 0 {
		return opt, fmt.Errorf("%w: timeout must not be negative", ErrInvalidArg)
	}
	if opt.Timeout == 0 {
		if forMTR {
			opt.Timeout = time.Second
		} else {
			opt.Timeout = 3 * time.Second
		}
	}
	if opt.Parallel < 0 {
		return opt, fmt.Errorf("%w: parallel must not be negative", ErrInvalidArg)
	}
	if opt.Parallel == 0 {
		opt.Parallel = 32
	}
	if opt.PayloadSize < 0 {
		return opt, fmt.Errorf("%w: payload size must be at least 8 bytes", ErrInvalidArg)
	}
	if opt.PayloadSize == 0 {
		opt.PayloadSize = 56
	} else if opt.PayloadSize < 8 {
		return opt, fmt.Errorf("%w: payload size must be at least 8 bytes", ErrInvalidArg)
	} else if limit := maxPayloadSizeForIPVersion(opt.IPVersion); opt.PayloadSize > limit {
		return opt, fmt.Errorf("%w: payload size must not exceed %d bytes", ErrInvalidArg, limit)
	}
	if opt.Port < 0 || opt.Port > 65535 {
		return opt, fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalidArg)
	}
	if opt.Port == 0 {
		switch opt.Protocol {
		case ProtocolUDP:
			opt.Port = 33434
		case ProtocolTCP:
			opt.Port = 80
		default:
			opt.Port = 0
		}
	}
	if opt.Source != "" {
		ip := net.ParseIP(opt.Source)
		if ip == nil {
			return opt, fmt.Errorf("%w: invalid source IP %q", ErrInvalidArg, opt.Source)
		}
		norm := normalizeIP(ip)
		if norm == nil {
			return opt, fmt.Errorf("%w: invalid source IP %q", ErrInvalidArg, opt.Source)
		}
		opt.Source = norm.String()
		srcV4 := norm.To4() != nil
		if opt.IPVersion == IPv4 && !srcV4 {
			return opt, fmt.Errorf("%w: IPv6 source address cannot be used with IPv4-only mode", ErrInvalidArg)
		}
		if opt.IPVersion == IPv6 && srcV4 {
			return opt, fmt.Errorf("%w: IPv4 source address cannot be used with IPv6-only mode", ErrInvalidArg)
		}
	}
	return opt, nil
}

func normalizeTraceOptions(opt Options) (Options, error) {
	return normalizeOptions(opt, false)
}

func normalizeMTROptions(opt MTROptions) (MTROptions, error) {
	if opt.Cycles < 0 {
		return opt, fmt.Errorf("%w: cycles must not be negative", ErrInvalidArg)
	}
	if opt.Interval < 0 {
		return opt, fmt.Errorf("%w: interval must not be negative", ErrInvalidArg)
	}
	if opt.Interval == 0 {
		opt.Interval = time.Second
	}
	if opt.RediscoveryThreshold < 0 || opt.RediscoveryThreshold > MaxRediscoveryThreshold {
		return opt, fmt.Errorf("%w: rediscovery threshold must be between 1 and %d", ErrInvalidArg, MaxRediscoveryThreshold)
	}
	if opt.RediscoveryThreshold == 0 {
		opt.RediscoveryThreshold = DefaultRediscoveryThreshold
	}
	o, err := normalizeOptions(opt.Options, true)
	if err != nil {
		return opt, err
	}
	opt.Options = o
	return opt, nil
}

func sourceIP(opt Options) net.IP {
	if opt.Source == "" {
		return nil
	}
	ip := net.ParseIP(opt.Source)
	if ip == nil {
		return nil
	}
	return normalizeIP(ip)
}

func validateSourceForTarget(source string, addr net.IP) error {
	if source == "" {
		return nil
	}
	src := net.ParseIP(source)
	if src == nil {
		return fmt.Errorf("%w: invalid source IP %q", ErrInvalidArg, source)
	}
	srcV4 := src.To4() != nil
	dstV4 := addr.To4() != nil
	if srcV4 != dstV4 {
		return fmt.Errorf("%w: source %s address family does not match target %s", ErrInvalidArg, source, addr.String())
	}
	return nil
}

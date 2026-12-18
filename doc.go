// Package followit provides a pure-Go traceroute, MTR and ICMP ping engine
// with ICMP, UDP and TCP probes over IPv4 and IPv6.
//
// The package sends and receives probes directly using raw sockets and never
// executes system network commands. It performs no third-party network
// requests; reverse DNS is the only optional resolver activity and is disabled
// by default (see Options.ResolveRDNS).
//
// Raw ICMP sockets normally require root/administrator privileges or the
// CAP_NET_RAW capability on Linux. Permission failures wrap ErrPermission.
package followit

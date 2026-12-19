//go:build integration

package followit_test

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/wukgdu/followit"
)

func remoteSkipRawUnavailable(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if errors.Is(err, followit.ErrPermission) || errors.Is(err, followit.ErrUnsupported) {
		t.Skipf("raw sockets unavailable: %v", err)
	}
}

func remotePathContainsHost(hosts []string, want string) bool {
	wantIP := net.ParseIP(want)
	for _, h := range hosts {
		if h == want || (wantIP != nil && net.ParseIP(h).Equal(wantIP)) {
			return true
		}
	}
	return false
}

func isGitHubHostedRunner() bool {
	if os.Getenv("RUNNER_ENVIRONMENT") == "github-hosted" {
		return true
	}
	// RUNNER_ENVIRONMENT is set to "self-hosted" for self-hosted runners in
	// GitHub Actions; if it is absent while GITHUB_ACTIONS is true, treat the
	// runner as hosted to avoid failing on the blocked-ICMP path.
	return os.Getenv("GITHUB_ACTIONS") == "true" && os.Getenv("RUNNER_ENVIRONMENT") != "self-hosted"
}

// runRemotePathIntegration verifies multi-hop/full-path probing to an external
// IP literal supplied by envName. It skips unless the environment variable is
// set, and skips on GitHub-hosted runners because Azure-hosted VMs block
// inbound ICMP, so external Trace/MTR cannot receive ICMP replies or errors.
// Network reachability failures on other runners fail with diagnostics rather
// than being mistaken for code passing.
func runRemotePathIntegration(t *testing.T, envName string) {
	t.Helper()
	target := os.Getenv(envName)
	if target == "" {
		t.Skipf("%s not set; set it on a self-hosted runner or local network to run this opt-in test", envName)
	}
	if isGitHubHostedRunner() {
		t.Skip("GitHub-hosted runners block inbound ICMP (Azure VMs), so external Trace/MTR cannot succeed; run this opt-in test on a self-hosted runner or local network (https://docs.github.com/en/actions/concepts/runners/github-hosted-runners)")
	}
	if net.ParseIP(target) == nil {
		t.Fatalf("%s must be an IP literal, got %q", envName, target)
	}
	t.Logf("platform=%s/%s target=%s", runtime.GOOS, runtime.GOARCH, target)
	const (
		udpPort = 33434 // closed/unassigned UDP port for Port Unreachable destination detection
		tcpPort = 443   // stable remote TCP service (e.g. 8.8.8.8:443)
	)
	cases := []struct {
		proto followit.Protocol
		port  int
	}{
		{followit.ProtocolICMP, 0},
		{followit.ProtocolUDP, udpPort},
		{followit.ProtocolTCP, tcpPort},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.proto.String(), func(t *testing.T) {
			opt := followit.Options{
				Protocol:  tc.proto,
				IPVersion: followit.IPv4,
				MaxHops:   20,
				Queries:   1,
				Timeout:   1500 * time.Millisecond,
				Parallel:  8,
				Port:      tc.port,
			}
			t.Run("trace", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
				defer cancel()
				results, err := followit.Trace(ctx, []string{target}, opt)
				if err != nil {
					remoteSkipRawUnavailable(t, err)
					t.Fatalf("Trace error: %v", err)
				}
				if len(results) != 1 {
					t.Fatalf("results = %d, want 1", len(results))
				}
				r := results[0]
				if r.Err != nil {
					remoteSkipRawUnavailable(t, r.Err)
					t.Fatalf("Trace target error: %v", r.Err)
				}
				if r.Addr == nil {
					t.Fatal("Trace resolved address is nil")
				}
				destTTL := 0
				intermediate := 0
				for _, h := range r.Hops {
					hopDest := false
					for _, p := range h.Probes {
						if p.Status == followit.StatusError {
							t.Fatalf("TTL %d probe StatusError: %v", h.TTL, p.Err)
						}
						if p.Status == followit.StatusHop && p.Addr != nil {
							intermediate++
						}
						if p.Status == followit.StatusDestination && p.Addr != nil && p.Addr.Equal(r.Addr) {
							hopDest = true
						}
					}
					if hopDest && destTTL == 0 {
						destTTL = h.TTL
					}
				}
				t.Logf("%s trace to %s (%s): hops=%d destTTL=%d intermediate=%d",
					tc.proto, target, r.Addr, len(r.Hops), destTTL, intermediate)
				if destTTL == 0 {
					t.Fatalf("remote path did not reach %s with %s within %d hops: %+v",
						target, tc.proto, opt.MaxHops, r.Hops)
				}
				if destTTL < 2 {
					t.Fatalf("remote trace destination at TTL %d; expected a multi-hop path", destTTL)
				}
				if intermediate == 0 {
					t.Fatalf("remote trace saw no intermediate responder hops: %+v", r.Hops)
				}
			})
			t.Run("mtr", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				reports, err := followit.MTR(ctx, []string{target}, followit.MTROptions{
					Options:  opt,
					Cycles:   2,
					Interval: 10 * time.Millisecond,
				})
				if err != nil {
					remoteSkipRawUnavailable(t, err)
					t.Fatalf("MTR error: %v", err)
				}
				if len(reports) != 1 {
					t.Fatalf("reports = %d, want 1", len(reports))
				}
				r := reports[0]
				if r.Err != nil {
					remoteSkipRawUnavailable(t, r.Err)
					t.Fatalf("MTR target error: %v", r.Err)
				}
				if r.Addr == nil {
					t.Fatal("MTR resolved address is nil")
				}
				if r.Cycles != 2 || len(r.Hops) < 2 {
					t.Fatalf("MTR report = %+v, want 2 cycles and multi-hop path", r)
				}
				const wantSent = 2 // Cycles * Queries
				intermediate := 0
				last := r.Hops[len(r.Hops)-1]
				for i, h := range r.Hops {
					if h.Sent != wantSent {
						t.Fatalf("MTR hop %d Sent = %d, want %d (stats=%+v)", i+1, h.Sent, wantSent, h)
					}
					if len(h.Hosts) > 0 && !remotePathContainsHost(h.Hosts, r.Addr.String()) {
						intermediate++
					}
				}
				if !remotePathContainsHost(last.Hosts, r.Addr.String()) {
					t.Fatalf("MTR last hop hosts = %v, want target %s (report=%+v)", last.Hosts, r.Addr, r)
				}
				if intermediate == 0 {
					t.Fatalf("MTR saw no intermediate responding hops: %+v", r.Hops)
				}
				t.Logf("%s MTR to %s (%s): hops=%d last=%+v",
					tc.proto, target, r.Addr, len(r.Hops), last)
			})
		})
	}
}

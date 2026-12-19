//go:build integration && linux

package followit_test

import "testing"

// TestLinuxIntegrationRemotePath runs the shared external full-path Trace/MTR
// checks on Linux. The Linux CI integration job invokes it with
// FOLLOWIT_LINUX_REMOTE_TARGET=1.1.1.1, where it skips on GitHub-hosted runners
// because inbound ICMP is blocked; run it locally or on a self-hosted runner
// to exercise external ICMP/UDP/TCP path probing.
func TestLinuxIntegrationRemotePath(t *testing.T) {
	runRemotePathIntegration(t, "FOLLOWIT_LINUX_REMOTE_TARGET")
}

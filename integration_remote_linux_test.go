//go:build integration && linux

package followit_test

import "testing"

// TestLinuxIntegrationRemotePath runs the shared external full-path Trace/MTR
// checks on Linux. The Linux CI integration job sets
// FOLLOWIT_LINUX_REMOTE_TARGET=1.1.1.1 as a control for whether the hosted
// runner network allows external ICMP, UDP error, and TCP path probing.
func TestLinuxIntegrationRemotePath(t *testing.T) {
	runRemotePathIntegration(t, "FOLLOWIT_LINUX_REMOTE_TARGET")
}

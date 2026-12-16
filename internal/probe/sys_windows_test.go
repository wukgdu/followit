//go:build windows

package probe

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRetryableBindErrors(t *testing.T) {
	// Both WSAEADDRINUSE and the WSAEACCES returned by Windows reserved /
	// excluded port ranges must be treated as retryable local bind errors.
	for _, err := range []error{windows.WSAEADDRINUSE, windows.WSAEACCES} {
		if !isRetryableBindError(err) {
			t.Fatalf("isRetryableBindError(%v) = false", err)
		}
		if !isDialSetupError(err) {
			t.Fatalf("isDialSetupError(%v) = false", err)
		}
	}
	if isRetryableBindError(errors.New("other")) || isRetryableBindError(windows.WSAECONNREFUSED) {
		t.Fatal("unrelated errors must not be retryable bind errors")
	}
	if !isConnRefused(windows.WSAECONNREFUSED) {
		t.Fatal("WSAECONNREFUSED should be classified as refused")
	}
	if !IsPermissionError(windows.WSAEACCES) || !IsPermissionError(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("Windows permission error helpers not working")
	}
	if IsPermissionError(errors.New("other")) {
		t.Fatal("generic error should not be permission error")
	}
}

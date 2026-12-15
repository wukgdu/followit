//go:build unix

package probe

import (
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/wukgdu/followit/internal/engine"
)

func TestUnixPlatformHelpers(t *testing.T) {
	if !IsPermissionError(syscall.EPERM) || !IsPermissionError(os.ErrPermission) {
		t.Fatal("IsPermissionError should recognize EPERM/os.ErrPermission")
	}
	if IsPermissionError(errors.New("nope")) {
		t.Fatal("generic error should not be permission error")
	}
	if !isConnRefused(syscall.ECONNREFUSED) || isConnRefused(errors.New("other")) {
		t.Fatal("isConnRefused mismatch")
	}
	// Exercise applyTTL success through a real UDP socket's RawConn.
	l, err := netListenUDP()
	if err != nil {
		t.Skipf("cannot open UDP socket: %v", err)
	}
	defer l.Close()
	raw, err := l.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := applyTTL(engine.FamilyV4, 1, raw); err != nil {
		t.Fatalf("applyTTL v4: %v", err)
	}
	if err := applyTTL(engine.FamilyV4, 999, &fakeRawConn{}); err != nil {
		// fakeRawConn invokes Control with an invalid fd; setsockopt is expected
		// to fail without panicking.
		t.Log("expected invalid fd error:", err)
	}
}

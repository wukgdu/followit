package followit

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

func TestPermissionErrorWrapping(t *testing.T) {
	if wrapPermission(nil) != nil {
		t.Fatal("nil should stay nil")
	}
	if wrapEngineError(nil) != nil {
		t.Fatal("nil should stay nil")
	}
	wrapped := wrapPermission(syscall.EPERM)
	if !errors.Is(wrapped, ErrPermission) {
		t.Fatalf("EPERM did not wrap ErrPermission: %v", wrapped)
	}
	msg := wrapped.Error()
	if !strings.Contains(msg, "setcap") || !strings.Contains(msg, "sudo") ||
		!strings.Contains(msg, "/path/to/followit") || strings.Contains(msg, "which followit") {
		t.Fatalf("permission hint wrong: %q", msg)
	}
	if got := wrapPermission(wrapped); got != wrapped {
		t.Fatal("already wrapped error should be returned unchanged")
	}
	plain := errors.New("boom")
	if wrapPermission(plain) != plain {
		t.Fatal("unrelated error should be unchanged")
	}
	if !errors.Is(ErrNoAddress, ErrNoAddress) || !errors.Is(ErrUnsupported, ErrUnsupported) ||
		!errors.Is(ErrCanceled, ErrCanceled) || !errors.Is(ErrReadFailed, ErrReadFailed) {
		t.Fatal("sentinel identity failed")
	}
}

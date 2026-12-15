package engine

import (
	"errors"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestPortAllocatorUniqueWrapAndQuarantine(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	a, err := newPortAllocator(65534, 65534, 65535, 10*time.Second, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := a.allocate()
	if err != nil || p1 != 65534 {
		t.Fatalf("first = %d, %v", p1, err)
	}
	p2, err := a.allocate()
	if err != nil || p2 != 65535 {
		t.Fatalf("second = %d, %v", p2, err)
	}
	if _, err := a.allocate(); !errors.Is(err, errPortsExhausted) {
		t.Fatalf("expected exhaustion, got %v", err)
	}
	a.release(p1)
	// Quarantined: cannot be handed out immediately, only the other active
	// port blocks everything; still exhausted until quarantine expires.
	if _, err := a.allocate(); !errors.Is(err, errPortsExhausted) {
		t.Fatalf("expected quarantine exhaustion, got %v", err)
	}
	clk.advance(10 * time.Second)
	p3, err := a.allocate()
	if err != nil || p3 != 65534 {
		t.Fatalf("wrap allocate = %d, %v", p3, err)
	}
	a.release(p2)
	a.release(p2) // duplicate release is ignored
	clk.advance(9 * time.Second)
	if _, err := a.allocate(); !errors.Is(err, errPortsExhausted) {
		t.Fatalf("expected still quarantined exhaustion, got %v", err)
	}
	clk.advance(time.Second)
	p4, err := a.allocate()
	if err != nil || p4 != 65535 {
		t.Fatalf("after expiry = %d, %v", p4, err)
	}
}

func TestPortAllocatorValidation(t *testing.T) {
	if _, err := newPortAllocator(0, 0, 10, 0, nil); !errors.Is(err, errBadPortRange) {
		t.Fatalf("expected bad range, got %v", err)
	}
	if _, err := newPortAllocator(0, 20, 10, 0, nil); !errors.Is(err, errBadPortRange) {
		t.Fatalf("expected reversed range error, got %v", err)
	}
	// Start outside range clamps to low.
	a, err := newPortAllocator(99999, 100, 102, 0, func() time.Time { return time.Unix(0, 0) })
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.allocate()
	if err != nil || p != 100 {
		t.Fatalf("clamped start = %d, %v", p, err)
	}
	// Zero quarantine allows immediate reuse.
	a.release(100)
	p, err = a.allocate()
	if err != nil {
		t.Fatal(err)
	}
	// Cursor is 101 now; allocate 102 then wraps to 100 reusing released port.
	if p != 101 {
		t.Fatalf("next port = %d", p)
	}
}

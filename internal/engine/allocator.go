package engine

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

var (
	errPortsExhausted = errors.New("no free port available")
	errBadPortRange   = errors.New("invalid port range")
)

// portAllocator hands out ports from a bounded range, skipping ports that are
// in use or still quarantined after release.
type portAllocator struct {
	mu              sync.Mutex
	low             int
	high            int
	cursor          int
	quarantine      time.Duration
	now             func() time.Time
	active          map[int]struct{}
	quarantineUntil map[int]time.Time
}

func newPortAllocator(start, low, high int, quarantine time.Duration, now func() time.Time) (*portAllocator, error) {
	if low < 1 || high > 65535 || low > high {
		return nil, errBadPortRange
	}
	if start < low {
		start = low
	}
	if start > high {
		start = low
	}
	if now == nil {
		now = time.Now
	}
	return &portAllocator{
		low:             low,
		high:            high,
		cursor:          start,
		quarantine:      quarantine,
		now:             now,
		active:          make(map[int]struct{}),
		quarantineUntil: make(map[int]time.Time),
	}, nil
}

func (a *portAllocator) allocate() (uint16, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.purgeLocked(now)
	count := a.high - a.low + 1
	for i := 0; i < count; i++ {
		p := a.cursor
		a.cursor++
		if a.cursor > a.high {
			a.cursor = a.low
		}
		if _, ok := a.active[p]; ok {
			continue
		}
		if until, ok := a.quarantineUntil[p]; ok && now.Before(until) {
			continue
		}
		a.active[p] = struct{}{}
		return uint16(p), nil
	}
	return 0, errPortsExhausted
}

func (a *portAllocator) release(port uint16) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := int(port)
	if _, ok := a.active[p]; !ok {
		return
	}
	delete(a.active, p)
	if a.quarantine > 0 {
		a.quarantineUntil[p] = a.now().Add(a.quarantine)
	}
}

// discard frees a port that was allocated but never put on the wire. There is
// no late-reply risk, so it is not quarantined.
func (a *portAllocator) discard(port uint16) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.active, int(port))
}

// randomizeCursor picks a fresh random starting point in the pool. It is used
// after a local bind failure so retries do not walk sequentially through a
// contiguous OS-reserved/excluded port range.
func (a *portAllocator) randomizeCursor() {
	var b [2]byte
	_, err := rand.Read(b[:])
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.cursor++
		if a.cursor > a.high {
			a.cursor = a.low
		}
		return
	}
	span := a.high - a.low + 1
	a.cursor = a.low + int(binary.BigEndian.Uint16(b[:]))%span
}

func (a *portAllocator) purgeLocked(now time.Time) {
	for p, until := range a.quarantineUntil {
		if !now.Before(until) {
			delete(a.quarantineUntil, p)
		}
	}
}

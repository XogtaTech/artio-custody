//go:build faultinject

package fault

import (
	"fmt"
	"sync"
	"sync/atomic"
)

// The injecting implementation. Present only in a binary built with
// -tags faultinject; see the package comment in fault.go for why that
// distinction is a build tag and not a flag.

type armed struct {
	err   error
	after int64 // fire only after this many prior hits
	hits  atomic.Int64
	fired atomic.Int64
}

var (
	mu     sync.RWMutex
	points = map[string]*armed{}
)

// Point returns the armed error for name, if any.
//
// Call sites treat a non-nil return exactly as they would a real failure of the
// operation that follows, which is the point: the test exercises the caller's
// actual error path rather than a special one.
func Point(name string) error {
	mu.RLock()
	a := points[name]
	mu.RUnlock()
	if a == nil {
		return nil
	}
	if a.hits.Add(1) <= a.after {
		return nil
	}
	a.fired.Add(1)
	return a.err
}

// Enabled reports that injection is compiled in.
func Enabled() bool { return true }

// Arm makes name fail with err until the returned function is called.
//
// after skips that many hits before firing, which is how a mid-batch failure is
// expressed: arm MidPartitions with after=2 and the third partition fails while
// the first two have already committed.
func Arm(name string, err error, after int64) func() {
	if err == nil {
		err = fmt.Errorf("fault: injected failure at %s", name)
	}
	a := &armed{err: err, after: after}

	mu.Lock()
	points[name] = a
	mu.Unlock()

	return func() {
		mu.Lock()
		delete(points, name)
		mu.Unlock()
	}
}

// Fired reports how many times a point actually returned its error. A test that
// expects an injected failure should check this rather than assume: a point
// that never fired means the code path moved and the test is now asserting
// nothing.
func Fired(name string) int64 {
	mu.RLock()
	a := points[name]
	mu.RUnlock()
	if a == nil {
		return 0
	}
	return a.fired.Load()
}

// Reset disarms every point.
func Reset() {
	mu.Lock()
	points = map[string]*armed{}
	mu.Unlock()
}

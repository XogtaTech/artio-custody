// Package api is the tokenize service's HTTP surface — section 6's minority
// path.
//
// The file path in package batch is the dominant one and does the volume. This
// exists for callers that need a token synchronously, and it is shaped almost
// entirely by two design constraints.
//
// # Micro-batching makes synchronous replication affordable
//
// Section 9 forbids releasing a token before its mapping is durable on both
// sides, and a cross-site round trip is 10 to 80 ms. Paying that per PAN at
// 5,000 new PANs a second would need roughly 400 commits in flight. Section 6's
// table gives the alternative:
//
//	one per PAN          5,000 commits/s   ~400 in flight at 80 ms RTT
//	10 ms window, ~50    100 commits/s     ~8
//	20 ms window, ~100   50 commits/s      ~4
//
// So new PANs are held for a short window, assigned together, and committed
// once. The wait is bounded and paid only by the creating path.
//
// # The two endpoints are split
//
// Existing PANs answer from the in-memory lookup structure in under a
// millisecond; new ones pay the window plus a synchronous commit. That gap is
// 30x to 90x and trivially measurable, which makes it an oracle for "is this
// card already known to you". Section 6 splits the endpoints so that the
// creating one can be padded, rate-limited and audited separately — see
// residual risk 3. The padding itself lives at the gateway, which is where
// section 13 puts every oracle control.
package api

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/batch"
	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
)

// ErrShuttingDown is returned to callers waiting when the batcher stops.
var ErrShuttingDown = errors.New("api: service is shutting down")

// microBatcher collects single-PAN requests into batches.
type microBatcher struct {
	tokenizer *batch.Tokenizer
	window    time.Duration
	maxBatch  int

	mu      sync.Mutex
	pending []*pendingRequest
	timer   *time.Timer
	closed  bool

	// gauge is the queue-depth metric; the zero value records nowhere.
	gauge metrics.Gauge

	// batchID is a monotonic counter for audit. Real batch identity comes from
	// the file path; API assignments still need something to attribute a row
	// to, and section 13 requires the API to be audited.
	batchSeq int64

	wg sync.WaitGroup
}

type pendingRequest struct {
	pan  []byte
	done chan tokenResult
}

type tokenResult struct {
	token token.Token
	err   error
}

func newMicroBatcher(t *batch.Tokenizer, window time.Duration, maxBatch int) *microBatcher {
	if window <= 0 {
		window = 10 * time.Millisecond
	}
	if maxBatch <= 0 {
		maxBatch = 500
	}
	return &microBatcher{tokenizer: t, window: window, maxBatch: maxBatch}
}

// submit queues a PAN and waits for its token.
//
// The caller's ctx bounds the wait. A cancelled request still has its PAN
// assigned if the batch has already gone to the database — abandoning it there
// would leave a token nobody received, which is a wasted token rather than a
// correctness problem, but the mapping is real either way and a retry will find
// the same token.
func (m *microBatcher) submit(ctx context.Context, pan []byte) (token.Token, error) {
	req := &pendingRequest{pan: pan, done: make(chan tokenResult, 1)}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return token.Zero, ErrShuttingDown
	}
	m.pending = append(m.pending, req)
	m.gauge.Set(float64(len(m.pending)))
	full := len(m.pending) >= m.maxBatch

	switch {
	case full:
		// A full batch fires immediately rather than waiting out the window.
		// The window exists to amortise the commit, and a full batch has
		// already achieved that.
		ready := m.takeLocked()
		m.mu.Unlock()
		m.wg.Add(1)
		go m.run(ready) // #nosec G118 -- deliberately outlives the request: the shared microbatch runs for every waiter
	case m.timer == nil:
		m.timer = time.AfterFunc(m.window, m.fire)
		m.mu.Unlock()
	default:
		m.mu.Unlock()
	}

	select {
	case res := <-req.done:
		return res.token, res.err // nosemgrep: trailofbits.go.missing-unlock-before-return.missing-unlock-before-return -- each switch branch above released m.mu before this select; the result arrives on req.done
	case <-ctx.Done():
		return token.Zero, ctx.Err() // nosemgrep: trailofbits.go.missing-unlock-before-return.missing-unlock-before-return -- each switch branch above released m.mu before this select; cancellation returns without the lock
	}
}

func (m *microBatcher) fire() {
	m.mu.Lock()
	ready := m.takeLocked()
	m.mu.Unlock()
	if len(ready) == 0 {
		return
	}
	m.wg.Add(1)
	m.run(ready)
}

// takeLocked removes the pending set and stops the timer. Caller holds mu.
func (m *microBatcher) takeLocked() []*pendingRequest {
	ready := m.pending
	m.pending = nil
	m.gauge.Set(0)
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	return ready
}

// run tokenizes one micro-batch and fans the results back to its waiters.
func (m *microBatcher) run(reqs []*pendingRequest) {
	defer m.wg.Done()
	if len(reqs) == 0 {
		return
	}

	m.mu.Lock()
	m.batchSeq++
	seq := m.batchSeq
	m.mu.Unlock()

	pans := make([][]byte, len(reqs))
	for i, r := range reqs {
		pans[i] = r.pan
	}

	// A generous timeout rather than the caller's context: this batch may be
	// serving several callers, and one of them going away must not abandon the
	// others' assignments mid-commit.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := m.tokenizer.Tokenize(ctx, seq, pans)
	for i, r := range reqs {
		if err != nil {
			r.done <- tokenResult{err: err}
			continue
		}
		r.done <- tokenResult{token: res.Tokens[i]}
	}
}

// close stops accepting and drains what is queued.
func (m *microBatcher) close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	ready := m.takeLocked()
	m.mu.Unlock()

	if len(ready) > 0 {
		m.wg.Add(1)
		m.run(ready)
	}
	m.wg.Wait()
}

// stats reports the current queue depth, for the health endpoint.
func (m *microBatcher) depth() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending)
}

var _ = fmt.Sprintf

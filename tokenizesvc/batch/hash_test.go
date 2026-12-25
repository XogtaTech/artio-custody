package batch

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- test-only: random sleeps to shuffle goroutine timing, no security use
	"sync/atomic"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/core/hmacwire"
	"github.com/xogtatech/artio-custody/core/index"
)

// slowHasher stands in for an hmacwire.Pool: safe for concurrent use, with a
// random delay per call so chunks complete out of order. Key = SHA-256 of the
// PAN (and of "v2"+PAN for the second version), so the expected value of every
// row is known independently of the order calls finish in.
type slowHasher struct {
	inFlight, maxInFlight atomic.Int32
	calls                 atomic.Int32
	failOn                []byte
}

func fakeKey(prefix string, pan []byte) index.Key {
	sum := sha256.Sum256(append([]byte(prefix), pan...))
	var k index.Key
	copy(k[:], sum[:])
	return k
}

func (h *slowHasher) SumBatch(dst []index.Key, pans [][]byte) error {
	return h.SumBatchVersions(dst, nil, pans, 0, 0)
}

func (h *slowHasher) SumBatchVersions(dstA, dstB []index.Key, pans [][]byte, _, _ uint16) error {
	n := h.inFlight.Add(1)
	defer h.inFlight.Add(-1)
	for {
		m := h.maxInFlight.Load()
		if n <= m || h.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	h.calls.Add(1)
	time.Sleep(time.Duration(rand.IntN(3000)) * time.Microsecond)
	for i, p := range pans {
		if h.failOn != nil && string(p) == string(h.failOn) {
			return errors.New("injected hashing failure")
		}
		dstA[i] = fakeKey("", p)
		if dstB != nil {
			dstB[i] = fakeKey("v2", p)
		}
	}
	return nil
}

func hashPANs(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = []byte(fmt.Sprintf("4%015d", i))
	}
	return out
}

// Chunks are hashed concurrently and finish in any order; keys[i] must still be
// the hash of pans[i], and concurrency must stay within Workers.
func TestHashAllKeepsRowOrderUnderConcurrency(t *testing.T) {
	for _, dual := range []bool{false, true} {
		t.Run(fmt.Sprintf("dual=%v", dual), func(t *testing.T) {
			h := &slowHasher{}
			cfg := Config{Workers: 4, HMACBatchSize: 7}
			if dual {
				cfg.DualWriteKeyVersion = 2
			}
			tk := &Tokenizer{cfg: cfg, hmac: h}

			pans := hashPANs(500) // 72 chunks, the last one short
			keys, dualKeys, err := tk.hashAll(pans)
			if err != nil {
				t.Fatal(err)
			}
			if len(keys) != len(pans) {
				t.Fatalf("got %d keys for %d PANs", len(keys), len(pans))
			}
			for i, p := range pans {
				if keys[i] != fakeKey("", p) {
					t.Fatalf("keys[%d] is not the hash of pans[%d]", i, i)
				}
				if dual && dualKeys[i] != fakeKey("v2", p) {
					t.Fatalf("dualKeys[%d] is not the v2 hash of pans[%d]", i, i)
				}
			}
			if !dual && dualKeys != nil {
				t.Error("dual keys returned outside a rotation")
			}
			if got := h.calls.Load(); got != 72 {
				t.Errorf("%d hashing calls, want 72", got)
			}
			if m := h.maxInFlight.Load(); m > int32(cfg.Workers) {
				t.Errorf("%d chunks in flight at once, above Workers=%d", m, cfg.Workers)
			} else if m < 2 {
				t.Errorf("chunks never overlapped (max in flight %d); hashing is still sequential", m)
			}
		})
	}
}

func TestHashAllReportsAChunkFailure(t *testing.T) {
	pans := hashPANs(100)
	h := &slowHasher{failOn: pans[63]}
	tk := &Tokenizer{cfg: Config{Workers: 4, HMACBatchSize: 10}, hmac: h}
	if _, _, err := tk.hashAll(pans); err == nil {
		t.Fatal("hashAll succeeded although one chunk failed")
	}
}

// One chunk, or one worker, stays on the calling goroutine.
func TestHashAllSmallBatch(t *testing.T) {
	h := &slowHasher{}
	tk := &Tokenizer{cfg: Config{Workers: 8, HMACBatchSize: 100}, hmac: h}
	pans := hashPANs(40)
	keys, _, err := tk.hashAll(pans)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range pans {
		if keys[i] != fakeKey("", p) {
			t.Fatalf("keys[%d] wrong", i)
		}
	}
}

// A request has a slot that is not a caller's, so no chunk is a whole request.
func TestAChunkLeavesASlotForTheCheck(t *testing.T) {
	for _, size := range []int{0, hmacwire.MaxPANs, hmacwire.MaxBatch, hmacwire.MaxBatch + 1} {
		cfg := Config{Partitions: 1, HMACBatchSize: size}
		if err := cfg.setDefaults(); err != nil || cfg.HMACBatchSize != hmacwire.MaxPANs {
			t.Errorf("%d: %d, %v", size, cfg.HMACBatchSize, err)
		}
	}
}

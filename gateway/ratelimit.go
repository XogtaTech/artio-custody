package gateway

import (
	"sync"
	"time"
)

// Per-caller rate limiting.
//
// Residual risk 4: "API as dictionary oracle — anyone who can call tokenize
// builds PAN-to-token pairs for cards they hold", mitigated by "authz, rate
// limits, audit" and explicitly "not addressable by cryptography".
//
// So this is one of only three controls standing between a compromised
// legitimate caller and a PAN-to-token dictionary. It is deliberately per
// principal rather than per connection or per source address: a caller with
// several hosts is still one caller, and the budget being spent is theirs.

// limiter is a token bucket with lazy refill.
//
// No background goroutine and no timer per principal — the bucket is brought up
// to date on the request that reads it. At the rates this endpoint sees, the
// arithmetic costs less than the scheduling would.
type limiter struct {
	ratePerSecond float64
	burst         float64

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func newLimiter(ratePerSecond float64, burst int, now time.Time) *limiter {
	b := float64(burst)
	if b <= 0 {
		// A burst below the per-second rate makes steady traffic at that rate
		// fail, which reads as a bug rather than a limit.
		b = ratePerSecond
	}
	return &limiter{
		ratePerSecond: ratePerSecond,
		burst:         b,
		tokens:        b,
		last:          now,
	}
}

// allowN consumes n tokens if the bucket has them.
//
// n rather than 1 because a request carries a batch: tokenizing 500 PANs in one
// call is 500 chances to learn something, not one, and charging per request
// would let a caller multiply their budget by batching.
func (l *limiter) allowN(now time.Time, n int) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if elapsed := now.Sub(l.last); elapsed > 0 {
		l.tokens += elapsed.Seconds() * l.ratePerSecond
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
	}

	want := float64(n)
	if l.tokens >= want {
		l.tokens -= want
		return true, 0
	}

	// A request larger than the whole bucket can never succeed; say so with a
	// finite wait rather than a growing one.
	if want > l.burst {
		return false, 0
	}
	deficit := want - l.tokens
	return false, time.Duration(deficit / l.ratePerSecond * float64(time.Second))
}

// rateLimiter holds one bucket per principal.
type rateLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*limiter
	now      func() time.Time
	lastSeen map[string]time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{
		buckets:  make(map[string]*limiter),
		lastSeen: make(map[string]time.Time),
		now:      time.Now,
	}
}

// allow charges n against a principal's bucket.
func (rl *rateLimiter) allow(p Principal, n int) (bool, time.Duration) {
	if p.RatePerSecond <= 0 {
		// Only reachable for capabilities that do not require a limit;
		// NewStaticAuthenticator refuses an unlimited tokenize grant.
		return true, 0
	}

	now := rl.now()

	rl.mu.Lock()
	b, ok := rl.buckets[p.Name]
	if !ok {
		b = newLimiter(p.RatePerSecond, p.Burst, now)
		rl.buckets[p.Name] = b
	}
	rl.lastSeen[p.Name] = now
	rl.mu.Unlock()

	return b.allowN(now, n)
}

// evictIdle drops buckets untouched for longer than maxIdle.
//
// A principal whose bucket is dropped comes back full, which is a small
// generosity to an idle caller and not a way around the limit: refilling to
// full is what maxIdle of inactivity would have done anyway.
func (rl *rateLimiter) evictIdle(maxIdle time.Duration) int {
	cutoff := rl.now().Add(-maxIdle)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	dropped := 0
	for name, seen := range rl.lastSeen {
		if seen.Before(cutoff) {
			delete(rl.buckets, name)
			delete(rl.lastSeen, name)
			dropped++
		}
	}
	return dropped
}

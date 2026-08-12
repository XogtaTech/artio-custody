package transfer

import (
	"fmt"
	"time"
)

// SleepFn is an injectable sleep function — replaced in tests with a no-op.
type SleepFn func(time.Duration)

// RetryPolicy executes operations with exponential backoff.
type RetryPolicy struct {
	maxAttempts int
	initialWait time.Duration
	sleep       SleepFn
}

// NewRetryPolicy creates a policy. maxRetries=0 means one attempt total.
func NewRetryPolicy(maxRetries int, initialDelaySec int64) *RetryPolicy {
	return &RetryPolicy{
		maxAttempts: maxRetries + 1,
		initialWait: time.Duration(initialDelaySec) * time.Second,
		sleep:       time.Sleep,
	}
}

// withSleep returns a copy of the policy with a custom sleep function (tests).
func (p *RetryPolicy) withSleep(fn SleepFn) *RetryPolicy {
	return &RetryPolicy{
		maxAttempts: p.maxAttempts,
		initialWait: p.initialWait,
		sleep:       fn,
	}
}

// Execute calls op repeatedly until it succeeds or attempts are exhausted.
// op receives the current attempt number (1-based).
func (p *RetryPolicy) Execute(op func(attempt int) error) error {
	wait := p.initialWait
	var lastErr error
	for attempt := 1; attempt <= p.maxAttempts; attempt++ {
		lastErr = op(attempt)
		if lastErr == nil {
			return nil
		}
		if attempt < p.maxAttempts {
			p.sleep(wait)
			wait *= 2
			if wait > 5*time.Minute {
				wait = 5 * time.Minute // cap
			}
		}
	}
	return fmt.Errorf("all %d attempt(s) failed: %w", p.maxAttempts, lastErr)
}

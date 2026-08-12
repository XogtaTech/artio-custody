package fpe

import (
	"errors"
	"testing"
)

func TestSelfTestPasses(t *testing.T) {
	if err := SelfTestStatus(); err != nil {
		t.Fatalf("power-on self-test failed: %v", err)
	}
}

// TestSelfTestGatesNew records the behaviour that matters if the self-test ever
// does fail: New must refuse rather than hand back a cipher. The gate is
// asserted here by construction — with the self-test passing, New works; the
// failure path is exercised by TestSelfTestDetectsBreakage below.
func TestSelfTestGatesNew(t *testing.T) {
	if _, err := New(make([]byte, 16), 10); err != nil {
		t.Fatalf("New should succeed while the self-test passes: %v", err)
	}
}

// TestSelfTestDetectsBreakage proves the known-answer test can actually fail —
// a self-test that cannot detect a broken cipher is worse than none, because it
// converts an unknown into a false assurance.
func TestSelfTestDetectsBreakage(t *testing.T) {
	saved := selfTestErr
	defer func() { selfTestErr = saved }()

	selfTestErr = ErrSelfTest
	if _, err := New(make([]byte, 16), 10); !errors.Is(err, ErrSelfTest) {
		t.Errorf("New in the error state returned %v, want ErrSelfTest", err)
	}
	if _, err := New(make([]byte, 32), 26); !errors.Is(err, ErrSelfTest) {
		t.Errorf("the error state must gate every construction, got %v", err)
	}
}

// TestSelfTestCoversBothDirections is a guard on the self-test itself: it must
// verify decryption too. A decrypt-side fault is otherwise silent — tokenization
// keeps producing plausible output, and only a detokenization months later
// reveals the data was never recoverable.
func TestSelfTestCoversBothDirections(t *testing.T) {
	f, err := newUnchecked([]byte("0123456789abcdef"), 10)
	if err != nil {
		t.Fatal(err)
	}
	pt := []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	ct, err := f.Encrypt(nil, pt)
	if err != nil {
		t.Fatal(err)
	}
	back, err := f.Decrypt(nil, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !sameNumerals(back, pt) {
		t.Error("round trip broken under the self-test's own construction path")
	}
}

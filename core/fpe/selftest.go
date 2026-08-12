package fpe

import (
	"encoding/hex"
	"errors"
	"fmt"
)

// ErrSelfTest means the power-on known-answer test failed and this package will
// not perform cryptography.
//
// A cryptographic module that fails its self-test must enter an error state and
// stop offering services rather than continue on the assumption that the failure
// was cosmetic. That is a FIPS 140-3 requirement, but it is also just correct:
// a cipher that does not reproduce a known answer is not a cipher, and the only
// safe thing to do with one is refuse.
var ErrSelfTest = errors.New("fpe: power-on self-test failed; cryptographic services unavailable")

// selfTestErr is set once at package initialisation and gates New. A non-nil
// value is the module's error state.
var selfTestErr = runSelfTest()

// SelfTestStatus reports the result of the power-on self-test: nil when it
// passed.
//
// Exported so that a service can surface it at startup and a run manifest can
// record it. An operator should be able to see that the check ran, not infer it
// from the absence of a crash.
func SelfTestStatus() error { return selfTestErr }

// runSelfTest performs a known-answer test on FF1 in both directions.
//
// The vector is the AES-128, empty-tweak, radix-10 sample from NIST SP 800-38G —
// the same one ff1_test.go asserts, deliberately. The test suite proves the
// implementation was correct when it was built; this proves the binary in front
// of you is still computing the same thing, which is a different claim and the
// one that matters at runtime. Bit rot, a miscompiled build, a corrupted page,
// or a swapped-out AES implementation all show up here and nowhere else.
//
// Both directions are tested because a decrypt-side fault is otherwise silent:
// tokenization would keep producing plausible output and only detokenization,
// possibly months later, would reveal that the data was never recoverable.
func runSelfTest() error {
	key, err := hex.DecodeString("2B7E151628AED2A6ABF7158809CF4F3C")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSelfTest, err)
	}

	plaintext := []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	expected := []uint16{2, 4, 3, 3, 4, 7, 7, 4, 8, 4}

	// Constructed directly rather than through New, which gates on the very
	// variable this function is initialising.
	f, err := newUnchecked(key, 10)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSelfTest, err)
	}

	got, err := f.Encrypt(nil, plaintext)
	if err != nil {
		return fmt.Errorf("%w: encrypt: %v", ErrSelfTest, err)
	}
	if !sameNumerals(got, expected) {
		return fmt.Errorf("%w: encrypt produced %v, want %v", ErrSelfTest, got, expected)
	}

	back, err := f.Decrypt(nil, expected)
	if err != nil {
		return fmt.Errorf("%w: decrypt: %v", ErrSelfTest, err)
	}
	if !sameNumerals(back, plaintext) {
		return fmt.Errorf("%w: decrypt produced %v, want %v", ErrSelfTest, back, plaintext)
	}

	return nil
}

func sameNumerals(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

package fpe

import (
	"bytes"
	"testing"
)

func TestLuhnValid(t *testing.T) {
	valid := []string{
		"4111111111111111", // the canonical Visa test PAN
		"5500005555555559",
		"378282246310005", // 15-digit Amex
		"046454286",       // a Luhn-valid 9-digit SIN shape
	}
	for _, s := range valid {
		if !LuhnValid(digits(t, s)) {
			t.Errorf("%s should be Luhn-valid", s)
		}
	}

	invalid := []string{
		"4111111111111112",
		"1234567890123456",
		"046454287",
	}
	for _, s := range invalid {
		if LuhnValid(digits(t, s)) {
			t.Errorf("%s should not be Luhn-valid", s)
		}
	}
}

func TestLuhnCheckAgrees(t *testing.T) {
	// Recomputing the check digit of a valid number must reproduce it.
	for _, s := range []string{"4111111111111111", "378282246310005", "046454286"} {
		x := digits(t, s)
		got := LuhnCheck(x[:len(x)-1])
		if got != x[len(x)-1] {
			t.Errorf("%s: LuhnCheck = %d, want %d", s, got, x[len(x)-1])
		}
	}
}

// TestLuhnPreservingRoundTrip is the property the contract promises: the token
// still passes the validation the source system applied, and still decrypts back.
func TestLuhnPreservingRoundTrip(t *testing.T) {
	f, err := New(bytes.Repeat([]byte{3}, 32), 10)
	if err != nil {
		t.Fatal(err)
	}
	tweak, err := TweakSpec{Scope: ScopeColumn, Dataset: "hr", Column: "sin"}.Tweak()
	if err != nil {
		t.Fatal(err)
	}

	for _, s := range []string{"046454286", "4111111111111111", "378282246310005"} {
		in := digits(t, s)

		ct, err := f.EncryptLuhn(tweak, in)
		if err != nil {
			t.Fatalf("%s: EncryptLuhn: %v", s, err)
		}
		if len(ct) != len(in) {
			t.Errorf("%s: length changed from %d to %d", s, len(in), len(ct))
		}
		if !LuhnValid(ct) {
			t.Errorf("%s: token %s fails the Luhn check the source would apply", s, render(ct))
		}
		if equal(ct, in) {
			t.Errorf("%s: ciphertext equals plaintext", s)
		}

		back, err := f.DecryptLuhn(tweak, ct)
		if err != nil {
			t.Fatalf("%s: DecryptLuhn: %v", s, err)
		}
		if !equal(back, in) {
			t.Errorf("%s: round trip gave %s", s, render(back))
		}
	}
}

// TestLuhnRejectsInvalid documents why this refuses rather than passing bad rows
// through: the check digit is recomputed on the way out, so a value that was not
// Luhn-valid going in cannot be reconstructed coming back.
func TestLuhnRejectsInvalid(t *testing.T) {
	f, err := New(bytes.Repeat([]byte{3}, 32), 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.EncryptLuhn(nil, digits(t, "4111111111111112")); err != ErrLuhn {
		t.Errorf("got %v, want ErrLuhn", err)
	}
}

// TestLuhnDomainFloor: the payload is one digit shorter than the field, so a
// 7-digit Luhn value encrypts 6 digits and sits exactly on MinDomain, while a
// 6-digit value falls below it and must be refused rather than weakened.
func TestLuhnDomainFloor(t *testing.T) {
	f, err := New(bytes.Repeat([]byte{3}, 32), 10)
	if err != nil {
		t.Fatal(err)
	}

	seven := digits(t, "1234566")
	if !LuhnValid(seven) {
		seven[6] = LuhnCheck(seven[:6])
	}
	if _, err := f.EncryptLuhn(nil, seven); err != nil {
		t.Errorf("7-digit Luhn value should sit exactly on MinDomain: %v", err)
	}

	six := digits(t, "123455")
	six[5] = LuhnCheck(six[:5])
	if _, err := f.EncryptLuhn(nil, six); err == nil {
		t.Error("6-digit Luhn value encrypts 5 digits, below MinDomain, and should be refused")
	}
}

func TestLuhnNeedsDecimalRadix(t *testing.T) {
	f, err := New(bytes.Repeat([]byte{3}, 32), 26)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.EncryptLuhn(nil, []uint16{1, 2, 3, 4, 5, 6, 7}); err == nil {
		t.Error("Luhn preservation at radix 26 should be refused")
	}
}

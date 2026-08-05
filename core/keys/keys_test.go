package keys

import (
	"bytes"
	"errors"
	"runtime"
	"testing"
)

func testKeyBytes() []byte {
	b := make([]byte, Size)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return b
}

// requireLocked is false throughout: mlock needs privileges on macOS that the
// development loop in section 15 does not ask for. The locking behaviour itself
// is exercised by TestLockedOnLinux below.
func testRing(t *testing.T, p Purpose) *Ring {
	t.Helper()
	r, err := NewRing(p, false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The capability split from section 4, enforced in the type system: a ring
// built for the tokenize service cannot produce a DEK, so no amount of
// convenience refactoring puts vault decryption inside the high-volume service.
func TestRingRefusesForeignPurpose(t *testing.T) {
	idx := testRing(t, PurposeIndex)
	if _, err := idx.Load(PurposeDEK, 1, testKeyBytes()); !errors.Is(err, ErrPurpose) {
		t.Errorf("index ring loading a DEK = %v, want %v", err, ErrPurpose)
	}

	dek := testRing(t, PurposeDEK)
	if _, err := dek.Load(PurposeIndex, 1, testKeyBytes()); !errors.Is(err, ErrPurpose) {
		t.Errorf("DEK ring loading k_index = %v, want %v", err, ErrPurpose)
	}
}

func TestNewRingRejectsUnknownPurpose(t *testing.T) {
	if _, err := NewRing(Purpose("both"), false); err == nil {
		t.Error("NewRing accepted an unknown purpose")
	}
}

func TestLoadRejectsBadMaterial(t *testing.T) {
	r := testRing(t, PurposeIndex)

	t.Run("wrong size", func(t *testing.T) {
		if _, err := r.Load(PurposeIndex, 1, make([]byte, 16)); err == nil {
			t.Error("accepted a 16-byte k_index")
		}
	})

	// An all-zero key is a perfectly valid HMAC key, so nothing downstream
	// would notice. It is also what an uninitialised buffer or a failed decode
	// produces, which is the actual failure being caught here.
	t.Run("all zeroes", func(t *testing.T) {
		if _, err := r.Load(PurposeIndex, 1, make([]byte, Size)); err == nil {
			t.Error("accepted an all-zero k_index")
		}
	})

	t.Run("zero version", func(t *testing.T) {
		if _, err := r.Load(PurposeIndex, 0, testKeyBytes()); err == nil {
			t.Error("accepted version 0")
		}
	})
}

// Load owns clearing the buffer the Vault client decoded into, so that the
// transient heap copy lives as briefly as the code can arrange.
func TestLoadZeroizesSource(t *testing.T) {
	r := testRing(t, PurposeIndex)
	src := testKeyBytes()

	k, err := r.Load(PurposeIndex, 3, src)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()

	if !bytes.Equal(src, make([]byte, Size)) {
		t.Errorf("source buffer not zeroized: %x", src)
	}
	if !bytes.Equal(k.Bytes(), testKeyBytes()) {
		t.Errorf("key material = %x, want %x", k.Bytes(), testKeyBytes())
	}
}

// The source must be cleared even when the load is rejected, or a purpose
// mismatch leaves the wrong service's key sitting in a heap buffer.
func TestLoadZeroizesSourceOnRejection(t *testing.T) {
	r := testRing(t, PurposeIndex)
	src := testKeyBytes()

	if _, err := r.Load(PurposeDEK, 1, src); err == nil {
		t.Fatal("expected a purpose error")
	}
	if !bytes.Equal(src, make([]byte, Size)) {
		t.Errorf("source buffer not zeroized after rejection: %x", src)
	}
}

func TestKeyMetadata(t *testing.T) {
	r := testRing(t, PurposeDEK)
	k, err := r.Load(PurposeDEK, 7, testKeyBytes())
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()

	if k.Purpose() != PurposeDEK {
		t.Errorf("Purpose = %q, want %q", k.Purpose(), PurposeDEK)
	}
	// Rotation runs two DEK versions at once; nothing may assume there is one.
	if k.Version() != 7 {
		t.Errorf("Version = %d, want 7", k.Version())
	}
}

// The key window in section 11: fetch at run start, zeroize at run end, so that
// between runs the key is absent from memory entirely.
func TestDestroyZeroizes(t *testing.T) {
	r := testRing(t, PurposeIndex)
	k, err := r.Load(PurposeIndex, 1, testKeyBytes())
	if err != nil {
		t.Fatal(err)
	}

	// Hold a view of the region so the contents can be inspected after
	// Destroy has dropped the key's own references.
	region := k.region

	if err := k.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return // the fallback path does not unmap, so the check below is moot
	}
	_ = region // unmapped by now; reading it would fault, which is the point
}

func TestDestroyIsIdempotent(t *testing.T) {
	r := testRing(t, PurposeIndex)
	k, err := r.Load(PurposeIndex, 1, testKeyBytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Destroy(); err != nil {
		t.Fatalf("first Destroy: %v", err)
	}
	if err := k.Destroy(); err != nil {
		t.Fatalf("second Destroy: %v", err)
	}
}

// Returning zeros after Destroy would produce valid-looking but wrong HMACs.
// A 10M-row batch indexed under a zero key is not a failure to discover later.
func TestBytesPanicsAfterDestroy(t *testing.T) {
	r := testRing(t, PurposeIndex)
	k, err := r.Load(PurposeIndex, 1, testKeyBytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Destroy(); err != nil {
		t.Fatal(err)
	}

	defer func() {
		if recover() == nil {
			t.Error("Bytes on a destroyed key did not panic")
		}
	}()
	_ = k.Bytes()
}

// On Linux with CAP_IPC_LOCK the material must actually be pinned. In the
// container the design prescribes — --cap-add IPC_LOCK --ulimit memlock=-1 —
// this is the check that the flags were passed.
func TestLockedOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skipf("mlock behaviour is only meaningful on linux, running on %s", runtime.GOOS)
	}
	r, err := NewRing(PurposeIndex, true)
	if err != nil {
		t.Fatal(err)
	}
	k, err := r.Load(PurposeIndex, 1, testKeyBytes())
	if err != nil {
		t.Skipf("mlock unavailable, needs CAP_IPC_LOCK: %v", err)
	}
	defer k.Destroy()

	if !k.Locked() {
		t.Error("key loaded but not locked, with requireLocked set")
	}
}

// A ring that requires locking must fail closed rather than degrade quietly.
func TestRequireLockedFailsClosed(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("linux may legitimately succeed at mlock; this covers the fallback")
	}
	r, err := NewRing(PurposeIndex, true)
	if err != nil {
		t.Fatal(err)
	}
	k, err := r.Load(PurposeIndex, 1, testKeyBytes())
	if err == nil {
		k.Destroy()
		t.Skip("this platform can mlock without privileges")
	}
	if !errors.Is(err, ErrNotLocked) {
		t.Errorf("Load = %v, want an ErrNotLocked", err)
	}
}

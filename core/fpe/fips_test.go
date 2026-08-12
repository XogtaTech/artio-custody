package fpe

import (
	"strings"
	"testing"
)

// TestFIPSDefaultsToUnvalidated is the important one. A build that has not been
// told it is validated must say so: the failure mode this guards against is a
// deployment believing it holds a certificate it does not, which is worse than
// knowing it holds none — the second can compensate, the first cannot.
func TestFIPSDefaultsToUnvalidated(t *testing.T) {
	if FIPSValidated() {
		t.Error("an ordinary build reports itself FIPS-validated; only -ldflags should set that")
	}
}

// TestAlgorithmsSeparatesApprovedFromValidated guards the distinction the whole
// posture rests on: being on the NIST approved list is not the same as this
// build carrying a certificate.
func TestAlgorithmsSeparatesApprovedFromValidated(t *testing.T) {
	algs := Algorithms()
	if len(algs) == 0 {
		t.Fatal("no algorithms reported")
	}
	for _, a := range algs {
		if a.Name == "" || a.Spec == "" || a.Use == "" {
			t.Errorf("%+v: incomplete entry; a manifest reader cannot act on this", a)
		}
		if !a.Approved {
			t.Errorf("%s (%s) is not on the approved list and should not be in use", a.Name, a.Spec)
		}
		// Primitives track the Go module; FF1 tracks our own boundary.
		want := ModuleEnabled()
		if a.Name == "FF1" {
			want = FIPSValidated()
		}
		if a.Validated != want {
			t.Errorf("%s: Validated=%v, want %v", a.Name, a.Validated, want)
		}
	}
}

// TestAlgorithmsCoversWhatWeActuallyUse catches the drift where a new primitive
// is introduced and the manifest keeps reporting the old list.
func TestAlgorithmsCoversWhatWeActuallyUse(t *testing.T) {
	want := []string{"AES", "FF1", "SHA-256"}
	got := Algorithms()
	for _, w := range want {
		found := false
		for _, a := range got {
			if a.Name == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s is used by this package but absent from Algorithms()", w)
		}
	}
}

// TestNoGCMSIVClaimed documents a platform-level finding in the place it would
// most easily be violated. AES-GCM-SIV is not on the FIPS approved list — it was
// submitted to NIST in 2019 and remains unapproved — so it must never appear in
// an approved-algorithm report. See ~/Desktop/Snook/fips-posture.md §1.
func TestNoGCMSIVClaimed(t *testing.T) {
	for _, a := range Algorithms() {
		if strings.Contains(strings.ToUpper(a.Name), "SIV") && a.Approved {
			t.Errorf("%s reported as FIPS-approved; GCM-SIV is not on the approved list", a.Name)
		}
	}
}

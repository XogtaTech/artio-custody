package main

import "testing"

// The digest an approval names an export by is vaultsvc.ExportDigest's; the
// same vector is checked there (vaultsvc TestExportDigestVector).
func TestExportDigestVector(t *testing.T) {
	got := exportDigest([]string{"00000000000000AA", "00000000000000bb"})
	if want := "a84bdab1144cfe9c1b783a11776096b294d89ed29746e01a74ece384d2f04567"; got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
}

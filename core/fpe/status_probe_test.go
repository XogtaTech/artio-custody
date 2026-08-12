package fpe

import "testing"

// TestReportStatus is a probe rather than an assertion: it prints what this
// build actually reports, so `go test -run TestReportStatus -v` answers "is this
// binary running against the validated module?" without anyone reading code.
//
// Run it both ways to see the distinction the two flags exist to express:
//
//	go test -run TestReportStatus -v ./fpe/
//	GOFIPS140=v1.0.0 go test -run TestReportStatus -v ./fpe/
func TestReportStatus(t *testing.T) {
	t.Logf("ModuleEnabled (Go Cryptographic Module, CMVP #5247) = %v", ModuleEnabled())
	t.Logf("FIPSValidated (this FF1 inside a validated boundary) = %v", FIPSValidated())
	t.Logf("SelfTestStatus = %v", SelfTestStatus())
	for _, a := range Algorithms() {
		t.Logf("  %-8s %-18s approved=%v validated=%v — %s", a.Name, a.Spec, a.Approved, a.Validated, a.Use)
	}
}

package manifest

import "testing"

// Healthcare fixtures — shared verbatim with the Python flow suite and
// parq's contract tests. The golden constants below were produced by the
// flow suite; if this test fails, cross-language fingerprint parity is
// broken, which breaks drift detection platform-wide.
var patientFields = []Field{
	{Name: "PATIENT_ID", Type: "integer", Nullable: false},
	{Name: "MEMBER_ID", Type: "varchar(20)", Nullable: false},
	{Name: "FIRST_NAME", Type: "varchar(50)", Nullable: true},
	{Name: "LAST_NAME", Type: "varchar(50)", Nullable: true},
	{Name: "DOB", Type: "date", Nullable: true},
	{Name: "GENDER", Type: "char(1)", Nullable: true},
	{Name: "PLAN_CODE", Type: "varchar(10)", Nullable: true},
	{Name: "UPDATED_TS", Type: "timestamp", Nullable: true},
}

const patientGolden = "sha256:0dd4aa35e0f2100a9939ea982fcec21d554d25aa18c6c838b3cd665b50ce55ec"

func TestFingerprintGoldenParity(t *testing.T) {
	if got := Fingerprint(patientFields); got != patientGolden {
		t.Fatalf("fingerprint parity broken:\n got %s\nwant %s", got, patientGolden)
	}
}

func TestFingerprintOrderIndependent(t *testing.T) {
	rev := make([]Field, len(patientFields))
	for i, f := range patientFields {
		rev[len(patientFields)-1-i] = f
	}
	if Fingerprint(rev) != Fingerprint(patientFields) {
		t.Fatal("fingerprint depends on field order")
	}
}

func TestFingerprintDriftSensitivity(t *testing.T) {
	base := Fingerprint(patientFields)
	widened := append([]Field(nil), patientFields...)
	widened[1].Type = "varchar(24)" // MEMBER_ID widened
	if Fingerprint(widened) == base {
		t.Fatal("type change not detected")
	}
	nullflip := append([]Field(nil), patientFields...)
	nullflip[0].Nullable = true // PATIENT_ID nullable flip
	if Fingerprint(nullflip) == base {
		t.Fatal("nullability change not detected")
	}
	added := append(append([]Field(nil), patientFields...),
		Field{Name: "RISK_SCORE", Type: "decimal(5,2)", Nullable: true})
	if Fingerprint(added) == base {
		t.Fatal("added column not detected")
	}
}

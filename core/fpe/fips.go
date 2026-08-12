package fpe

// FIPSValidated reports whether this build is a validated one.
//
// It is false, and it is a build tag rather than a runtime probe, because that
// is what the question actually is. A FIPS certificate attaches to a specific
// module build running in a specific operational environment — not to source
// code. The same source compiled by a customer on an unlisted platform is not
// covered by anyone's certificate, so the source cannot answer the question and
// must not pretend to.
//
// Set it at link time for a validated build:
//
//	go build -ldflags "-X pci.internal/tokenization/core/fpe.validatedBuild=true"
//
// # Why this is here at all
//
// So that no operator has to guess, and so that no manifest can claim FIPS
// without something having asserted it. The evidence pack states the posture per
// run; this is what it reads. A deployment that believes it is validated and is
// not is worse off than one that knows it is not — the second can compensate,
// the first cannot.
//
// # What being validated would mean here
//
// FF1 is an approved mode under SP 800-38G, and the pathway for FPE has
// historically been CAVP validation of the underlying AES plus vendor
// affirmation to SP 800-38G rather than a dedicated FPE certificate. So a
// validated build means: a validated AES underneath, the affirmation
// documentation in place, and this binary built for an operational environment
// the certificate names. All three, or the answer is no.
func FIPSValidated() bool { return validatedBuild == "true" }

// validatedBuild is set via -ldflags on validated builds only. It is a string
// rather than a bool because -X can only set strings.
var validatedBuild = "false"

// Algorithms reports the cryptographic algorithms this package uses and their
// FIPS approval status, for inclusion in a run manifest.
//
// The point of returning this rather than documenting it is that the manifest
// should carry what the code actually did, not what a document said it would.
func Algorithms() []Algorithm {
	return []Algorithm{
		{
			Name:      "AES",
			Spec:      "FIPS 197",
			Use:       "block cipher underlying FF1",
			Approved:  true,
			Validated: FIPSValidated(),
		},
		{
			Name:      "FF1",
			Spec:      "NIST SP 800-38G",
			Use:       "format-preserving encryption of pii-class columns",
			Approved:  true,
			Validated: FIPSValidated(),
		},
		{
			Name:      "SHA-256",
			Spec:      "FIPS 180-4",
			Use:       "tweak derivation (public input, not keyed)",
			Approved:  true,
			Validated: FIPSValidated(),
		},
	}
}

// Algorithm is one cryptographic algorithm and its status.
//
// Approved and Validated are deliberately separate fields. An algorithm can be
// on the approved list while this particular build of it carries no certificate,
// and conflating the two is how "FIPS" ends up asserted on the strength of
// having read a NIST publication.
type Algorithm struct {
	Name      string `json:"name"`
	Spec      string `json:"spec"`
	Use       string `json:"use"`
	Approved  bool   `json:"approved"`  // the algorithm is on the FIPS approved list
	Validated bool   `json:"validated"` // this build carries a certificate
}

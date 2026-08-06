// Package fault provides injection points at the transaction boundaries where
// a crash could leave state the platform cannot recover from.
//
// # Why a build tag rather than a runtime flag
//
// Section 9 describes the failure this exists to test:
//
//	P->>P: assign token T for PAN
//	P->>C: emit T in output file
//	Note over P,D: WAL has not reached DR yet
//	P--xD: primary dies
//	Note over D: DR has no record of T. That card can never be detokenized.
//
// Testing that requires the ability to fail the process at a chosen instant.
// That ability is also a way to make a production system fail at a chosen
// instant, so it must not exist in a production binary — not disabled by a
// flag, not gated behind a config value someone can set, not present at all.
//
// A build tag gives that. Without `-tags faultinject` this file is the whole
// package: Point returns nil, the compiler inlines it away, and there is no
// registry, no map, and no way to reach one. The injection machinery only
// exists in a binary someone deliberately built to break.
//
// Fault point names are declared here rather than in the injecting file so that
// the set is enumerable, and so a test cannot silently arm a point that no
// longer exists.
package fault

// Fault point names. Each marks a boundary where the process could die and
// leave something behind.
const (
	// AfterVaultStore is between sealing a PAN into the vault and recording
	// its token in pan_index.
	//
	// The ordering here is load-bearing. A crash at this point leaves a vault
	// row with no index entry, which is a wasted token — harmless, because
	// nothing references it. The reverse ordering would leave an index entry
	// with no vault row, which is the orphan in section 9: a token in a
	// caller's hands that can never be detokenized, and "not recoverable by
	// backfill" because the PAN was never stored anywhere else.
	AfterVaultStore = "batch.after-vault-store"

	// AfterAssign is between the pan_index commit and publishing the mappings
	// to the in-memory delta. A crash here leaves durable, correct mappings
	// that the running process has not yet indexed.
	AfterAssign = "batch.after-assign"

	// BeforeEmit is after every insert has committed and replicated, and
	// before the tokens are returned to the caller. This is the last instant
	// at which nothing has been released.
	BeforeEmit = "batch.before-emit"

	// MidPartitions fires partway through the parallel per-partition inserts,
	// so some partitions have committed and others have not. Section 11 says
	// this is "not a corruption, it is a resumable one" — this is what proves
	// it.
	MidPartitions = "batch.mid-partitions"

	// VaultAfterSeal is between producing the ciphertext and writing it.
	VaultAfterSeal = "vault.after-seal"

	// RotateMidBuild fires partway through the rotation crypto pass.
	RotateMidBuild = "rotate.mid-build"

	// RotateAfterSwap is between the table rename and the smoke test, the
	// window in which section 10.1 still expects rollback to be instant.
	RotateAfterSwap = "rotate.after-swap"
)

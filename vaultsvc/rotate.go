package vaultsvc

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/vaultsvc/vaultstore"
)

// DEK rotation, from section 10.
//
//	Vault provisions DEK_v1 and DEK_v2; the vault service streams its own
//	table, decrypting under v1 and re-encrypting under v2. The index does not
//	move, tokens do not move, downstream sees nothing, and it runs online.
//
// It is contained but no longer free. The design is explicit about what
// Vault-as-keystore costs here:
//
//	plaintext PAN now passes through our process during the rewrite, where a
//	server-side rewrap would have kept it inside Vault. Treat DEK rotation with
//	the same controls as the k_index recompute — run it on the crypto node that
//	already holds the DEK, stream one row at a time, zeroize, never stage to
//	disk.
//
// So this streams in bounded batches, holds one plaintext at a time in a
// reused buffer, zeroes it between rows, and writes nothing to disk. The only
// place a PAN exists is a ten-byte packed buffer inside the loop below.

// RotateOptions parameterises a re-encrypt.
type RotateOptions struct {
	// From is the DEK version to migrate away from. Zero means every version
	// that is not To.
	From int

	// To is the version to write. It must be loaded in the keyset, and it
	// becomes the current version for new writes only when the caller says so
	// — rotation does not flip it as a side effect.
	To int

	// BatchSize bounds how many rows are read and rewritten at once. It also
	// bounds how many ciphertexts sit in memory; plaintext is always one row.
	BatchSize int

	// Workers splits the token space into that many ranges, processed
	// concurrently. Section 11's pattern: partition by token range, no shared
	// state.
	Workers int

	// Settled is asked before the first row and after the last: whether a commit is
	// confirmed by a standby that will still have it after a failover. It is required. A
	// failover to another one would bring rows back under the DEK that is about to go.
	Settled func(context.Context) error
}

func (o RotateOptions) settled(ctx context.Context) error {
	if o.Settled == nil {
		return errors.New("vaultsvc: nothing says whether the standby can be trusted (RotateOptions.Settled)")
	}
	if err := o.Settled(ctx); err != nil {
		return fmt.Errorf("vaultsvc: DEK rotation: %w", err)
	}
	return nil
}

// RotateStats reports what a rotation did.
type RotateStats struct {
	Rewritten int64
	Batches   int64
	Duration  time.Duration

	// Remaining counts rows still under a version other than To, after the
	// pass. Non-zero means the rotation is not complete — which matters,
	// because the old DEK cannot be retired until it reaches zero.
	Remaining map[int]int64
}

// Rotate re-encrypts the vault under a new DEK version.
//
// Safe to interrupt and resume: it filters on dek_version, so a second run
// picks up only what the first did not finish. Rows already under To are not
// re-read.
func (v *Vault) Rotate(ctx context.Context, principal string, opts RotateOptions) (RotateStats, error) {
	start := time.Now()
	stats := RotateStats{}

	if opts.To == 0 {
		return stats, fmt.Errorf("vaultsvc: rotation needs a target DEK version")
	}
	if opts.From == opts.To {
		return stats, fmt.Errorf("vaultsvc: rotation source and target are both v%d", opts.To)
	}
	if _, err := v.ks.aead(opts.To); err != nil {
		return stats, fmt.Errorf("vaultsvc: target %w", err)
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 5000
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
	}

	if err := opts.settled(ctx); err != nil {
		return stats, err
	}
	target, err := v.ks.aead(opts.To)
	if err != nil {
		return stats, err
	}

	v.log.Info("DEK rotation starting",
		"from", opts.From, "to", opts.To,
		"workers", opts.Workers, "batch_size", opts.BatchSize,
		"principal", principal)

	var (
		mu        sync.Mutex
		rewritten int64
		batches   int64
		firstErr  error
		wg        sync.WaitGroup
	)

	// Partition the token space into equal ranges. Tokens are uniformly
	// random, so equal ranges carry equal work; index.PartitionLowerBound
	// computes the same even division the shards and the schema use.
	for w := 0; w < opts.Workers; w++ {
		lo := tokenBound(w, opts.Workers)
		var hi []byte
		if w < opts.Workers-1 {
			hi = tokenBound(w+1, opts.Workers)
		}

		wg.Add(1)
		go func(lo, hi []byte) {
			defer wg.Done()

			// One packed buffer per worker, reused across every row and
			// zeroed after each. This is the "stream one row at a time,
			// zeroize" control.
			var packed [pan.PackedLen]byte
			defer clear(packed[:])

			err := v.store.ScanRange(ctx, lo, hi, opts.From, opts.BatchSize, func(rows []vaultstore.Row) error {
				out := make([]vaultstore.Row, 0, len(rows))

				for _, row := range rows {
					if row.DEKVersion == opts.To {
						continue
					}
					source, err := v.ks.aead(row.DEKVersion)
					if err != nil {
						return err
					}

					nonce := row.Token.Nonce()
					pt, err := source.Open(nil, nonce[:], row.CT, nil)
					if err != nil {
						return fmt.Errorf("vaultsvc: rotation: token %v failed to "+
							"authenticate under DEK v%d: %w", row.Token, row.DEKVersion, err)
					}
					copy(packed[:], pt)
					clear(pt)

					// Same nonce, new key. The token never moves — section 10
					// is explicit that tokens are immutable for life, and the
					// nonce is the token.
					out = append(out, vaultstore.Row{
						Token:      row.Token,
						CT:         target.Seal(nil, nonce[:], packed[:], nil),
						DEKVersion: opts.To,
					})
					clear(packed[:])
				}

				if len(out) == 0 {
					return nil
				}
				if err := v.store.Rewrite(ctx, out); err != nil {
					return err
				}

				mu.Lock()
				rewritten += int64(len(out))
				batches++
				mu.Unlock()
				return nil
			})

			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}(lo, hi)
	}
	wg.Wait()

	stats.Rewritten = rewritten
	stats.Batches = batches
	stats.Duration = time.Since(start)

	v.audit.Record(ctx, AuditEvent{
		Time: start, Principal: principal, Capability: CapRotate,
		Requested: int(rewritten), Returned: int(rewritten),
		DEKVersion: opts.To, Duration: stats.Duration, Err: errString(firstErr),
	})
	if firstErr != nil {
		return stats, firstErr
	}

	// The old DEK cannot be retired until nothing references it. Reporting
	// this rather than assuming completion matters because section 10.1 warns
	// that dropping a version the oldest backup still needs makes that backup
	// genuinely unrecoverable rather than merely slow to recover.
	if err := opts.settled(ctx); err != nil {
		return stats, err
	}
	counts, err := v.store.CountByDEKVersion(ctx)
	if err != nil {
		return stats, err
	}
	stats.Remaining = make(map[int]int64)
	for ver, n := range counts {
		if ver != opts.To {
			stats.Remaining[ver] = n
		}
	}

	v.log.Info("DEK rotation finished",
		"rewritten", stats.Rewritten,
		"duration", stats.Duration,
		"remaining_under_old_versions", stats.Remaining)

	return stats, nil
}

// tokenBound returns the lower bound of range i of n over the token space.
//
// Reuses the index partitioning arithmetic so that the token space is divided
// exactly the way pan_hmac is, and the vault table's own range partitions line
// up with the ranges a rotation walks.
func tokenBound(i, n int) []byte {
	k := index.PartitionLowerBound(i, n)
	out := make([]byte, token.Len)
	copy(out, k[:token.Len])
	return out
}

// errSampleFull stops a verify scan once it has opened enough rows.
var errSampleFull = fmt.Errorf("vaultsvc: sample full")

// VerifyVersion opens up to sample rows held under version and reports how
// many authenticated. It is the gate after a rotation: Rotate checks each row
// under the version it leaves, and this checks rows under the version it
// wrote, with the key that will read them from now on.
//
// Each plaintext is zeroed as soon as it has authenticated; nothing is kept. A row that fails to authenticate is an error naming its
// token, and the count up to it is returned. A version holding fewer rows than
// sample is checked in full.
func (v *Vault) VerifyVersion(ctx context.Context, principal string, version, sample int) (int, error) {
	if sample <= 0 {
		return 0, fmt.Errorf("vaultsvc: verify needs a sample size above zero")
	}
	aead, err := v.ks.aead(version)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	checked := 0
	err = v.store.ScanRange(ctx, tokenBound(0, 1), nil, version, min(sample, 5000), func(rows []vaultstore.Row) error {
		for _, row := range rows {
			nonce := row.Token.Nonce()
			pt, err := aead.Open(nil, nonce[:], row.CT, nil)
			if err != nil {
				return fmt.Errorf("vaultsvc: verify: token %v failed to authenticate under DEK v%d: %w",
					row.Token, version, err)
			}
			clear(pt)
			checked++
			if checked >= sample {
				return errSampleFull
			}
		}
		return nil
	})
	if errors.Is(err, errSampleFull) {
		err = nil
	}
	v.audit.Record(ctx, AuditEvent{
		Time: start, Principal: principal, Capability: CapRotate,
		Requested: sample, Returned: checked,
		DEKVersion: version, Duration: time.Since(start), Err: errString(err),
	})
	return checked, err
}

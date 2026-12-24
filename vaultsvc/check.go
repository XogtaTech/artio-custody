package vaultsvc

import (
	"context"
	"fmt"
)

// DEKCheck is what CheckDEKs learned about one DEK version.
type DEKCheck struct {
	Version int
	// Rows is how many rows recorded under the version were tried. Zero, when
	// Sampled, means there are none.
	Rows, Opened int
	// Sampled is false when the sample did not finish in time: nothing is
	// known about this version, and the caller must say so.
	Sampled bool
}

// CheckDEKs tries each loaded DEK on up to five rows recorded under its
// version, and fails if one opens none of them: a KMS vouches for a wrapped
// key being intact, not for it being the key that sealed this table. No card
// number leaves the function; each is zeroed once it has authenticated.
func (v *Vault) CheckDEKs(ctx context.Context) ([]DEKCheck, error) {
	var out []DEKCheck
	for _, version := range v.ks.Versions() {
		aead, err := v.ks.aead(version)
		if err != nil {
			return out, err
		}
		rows, ok, err := v.store.SampleVersion(ctx, version)
		if err != nil {
			return out, err
		}
		c := DEKCheck{Version: version, Rows: len(rows), Sampled: ok}
		for _, row := range rows {
			nonce := row.Token.Nonce()
			if pt, err := aead.Open(nil, nonce[:], row.CT, nil); err == nil {
				clear(pt)
				c.Opened++
			}
		}
		out = append(out, c)
		if c.Rows > 0 && c.Opened == 0 {
			return out, fmt.Errorf("vaultsvc: DEK v%d opens none of %d rows recorded under it: it is not the key that sealed them",
				version, c.Rows)
		}
	}
	return out, nil
}

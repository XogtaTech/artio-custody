package vaultsvc

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
)

// MaySeal is an error if the DEK for new cards was retired, and every one of them would be
// refused: its key is being removed, and this service was not told of the newer one. The
// error is for anyone who asks whether the service is ready, so the version is in the log.
func (v *Vault) MaySeal(ctx context.Context) error {
	current := v.ks.Current()
	k, err := keyversions.Find(ctx, v.store.Pool(), keyversions.DEK, current)
	if err != nil {
		return err
	}
	if k != nil && k.Retired {
		if v.saidRetired.Swap(int64(current)) != int64(current) {
			v.log.Error("the DEK that new cards are sealed under here was retired, and every new card is refused: start this service with a newer one (-current-dek)", "version", current)
		}
		return errors.New("the DEK for new cards was retired; see the log")
	}
	return nil
}

// ErrMissingDEK means the database has had a DEK that this process does not hold.
var ErrMissingDEK = errors.New("vaultsvc: a DEK of this vault is missing here")

// CompareDEKs is an error if a DEK is not the one the database knows by its number.
func (v *Vault) CompareDEKs(ctx context.Context) error {
	for _, version := range v.ks.Versions() {
		if err := keyversions.Compare(ctx, v.store.Pool(), keyversions.DEK, version, v.ks.check(version), false); err != nil {
			return err
		}
	}
	return nil
}

// RecordDEKs compares each DEK with what the database knows by its number, and records one
// it does not know, before any use and once CheckDEKs has tried it on rows. On a standby
// it compares alone.
func (v *Vault) RecordDEKs(ctx context.Context) error {
	for _, version := range v.ks.Versions() {
		if err := keyversions.Note(ctx, v.store.Pool(), keyversions.DEK, version, v.ks.check(version)); err != nil {
			return err
		}
	}
	return nil
}

// UseNewestUsed makes the newest loaded DEK that was ever written under the one for new
// cards. A key that a rotation has just added is loaded, and is not used before somebody
// says so. Without any that was used, the newest loaded stays.
func (v *Vault) UseNewestUsed(ctx context.Context) error {
	all, err := keyversions.All(ctx, v.store.Pool(), keyversions.DEK)
	if err != nil {
		return err
	}
	have := v.ks.Versions()
	for _, k := range slices.Backward(all) {
		if k.Used && !k.Retired && slices.Contains(have, k.Version) {
			return v.ks.SetCurrent(k.Version)
		}
	}
	return nil
}

// MissingDEKs is ErrMissingDEK if a card can be under a DEK that is not loaded: one that was
// in use and never retired, when every one there is should be here, or any that a row is
// found under. Of a large table it reads for a moment only.
func (v *Vault) MissingDEKs(ctx context.Context, all bool) error {
	known, err := keyversions.All(ctx, v.store.Pool(), keyversions.DEK)
	if err != nil {
		return err
	}
	have := v.ks.Versions()
	var absent []int
	for _, k := range known {
		if slices.Contains(have, k.Version) {
			continue
		}
		if all && k.Used && !k.Retired {
			return fmt.Errorf("%w: v%d was in use and was not removed. The keys are an older copy that was put back", ErrMissingDEK, k.Version)
		}
		absent = append(absent, k.Version)
	}
	if len(absent) == 0 {
		return nil
	}
	under, _, err := v.store.UnderAny(ctx, absent)
	if err != nil {
		return err
	}
	if under != 0 {
		return fmt.Errorf("%w: cards are sealed under v%d", ErrMissingDEK, under)
	}
	return nil
}

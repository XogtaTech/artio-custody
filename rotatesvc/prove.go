package rotatesvc

import (
	"context"
	"errors"
	"fmt"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
)

// ErrOtherIndexKey means cards in an index are not where the k_index would put them.
var ErrOtherIndexKey = errors.New("rotatesvc: this is not the k_index the index was built with")

// Hash is index values for card numbers under one k_index, wherever that is.
type Hash func(pans [][]byte) ([]index.Key, error)

// Proof is what Prove read.
type Proof struct{ Cards, Same int }

// Prove compares a k_index with cards of an index, and records its check value once all
// of them are where it puts them. It is how a database gets the check that has cards and
// none: one from before the check, or one that was dumped and restored, whose tables have
// new oids. hash need not hold the key: it can ask the hmacsvc that runs, and what is
// proved is then the key that is served.
//
// version is the number of the key that hash used, asked for after it; nil records none.
//
// The cards are taken from all over the index, and the newest as well, where a service
// that ran on the wrong key left its rows. Some that are right and some that are not is
// an index of two keys: it has cards with two tokens, and nothing is recorded.
func (r *Rotator) Prove(ctx context.Context, table string, n int, hash Hash, version func() int) (Proof, error) {
	var p Proof
	if err := r.settled(ctx); err != nil {
		return p, err
	}
	if table != r.cfg.V1Table && table != r.cfg.V2Table && table != r.cfg.V1Table+"_v1" {
		return p, fmt.Errorf("rotatesvc: %q is no index of this vault", table)
	}
	// Evenly through the values, which are uniform, by the primary key; and the last ones.
	rows, err := r.pool.Query(ctx, fmt.Sprintf(`
		WITH picked AS (
			SELECT c.* FROM generate_series(0, 255) at, LATERAL (
				SELECT token_id, token, pan_hmac FROM %[1]s
				WHERE pan_hmac >= decode(lpad(to_hex(at), 2, '0') || repeat('0', 22), 'hex')
				ORDER BY pan_hmac LIMIT $1) c
			UNION
			(SELECT token_id, token, pan_hmac FROM %[1]s ORDER BY token_id DESC LIMIT $2))
		SELECT p.token_id, p.token, p.pan_hmac, v.pan_ct, v.dek_version
		FROM picked p LEFT JOIN %[2]s v ON v.token = p.token`, table, r.cfg.VaultTable), max(1, n/512), max(1, n/2))
	if err != nil {
		return p, fmt.Errorf("rotatesvc: reading cards of %s: %w", table, err)
	}
	defer rows.Close()
	var want []index.Key
	var cards [][]byte
	defer func() {
		for _, c := range cards {
			pan.Zero(c)
		}
	}()
	for rows.Next() {
		var id int64
		var tok, stored, ct []byte
		var version *int32
		if err := rows.Scan(&id, &tok, &stored, &ct, &version); err != nil {
			return p, err
		}
		card, err := r.cardOfRow(id, tok, ct, version)
		if err != nil {
			return p, err
		}
		var k index.Key
		copy(k[:], stored)
		cards, want = append(cards, card), append(want, k)
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	rows.Close()
	got, err := hash(append(cards[:len(cards):len(cards)], index.CheckPAN))
	if err != nil {
		return p, fmt.Errorf("rotatesvc: asking for the cards' index values: %w", err)
	}
	if len(got) != len(cards)+1 {
		return p, errors.New("rotatesvc: not an index value for each card")
	}
	p.Cards = len(cards)
	for i := range want {
		if got[i] == want[i] {
			p.Same++
		}
	}
	switch {
	case p.Same == p.Cards:
	case p.Same == 0:
		return p, fmt.Errorf("%w: none of %d cards of %s is where it puts them", ErrOtherIndexKey, p.Cards, table)
	default:
		return p, fmt.Errorf("%w alone: it puts %d of %d cards of %s elsewhere. The index has cards under two keys, and such a card can have two tokens",
			ErrOtherIndexKey, p.Cards-p.Same, p.Cards, table)
	}
	check := got[len(got)-1]
	if version != nil {
		if err := keyversions.Record(ctx, r.pool, keyversions.Index, version(), check[:], true); err != nil {
			return p, err
		}
	}
	tag, err := r.pool.Exec(ctx, `INSERT INTO index_key_check (generation, check_hmac) SELECT $1::regclass::oid, $2
		WHERE NOT EXISTS (SELECT 1 FROM key_version k WHERE k.kind = 'k_index' AND k.check_value = $2 AND k.retired)
		ON CONFLICT (generation) DO UPDATE SET check_hmac = EXCLUDED.check_hmac, recorded_at = now()`, table, check[:])
	if err != nil {
		return p, fmt.Errorf("rotatesvc: recording the check (a database from before it needs `tok-schemagen -key-custody`): %w", err)
	}
	if tag.RowsAffected() == 0 {
		return p, fmt.Errorf("%w: the k_index of %s", keyversions.ErrRetired, table)
	}
	return p, nil
}

// cardOfRow opens a row's card. The caller clears it.
func (r *Rotator) cardOfRow(id int64, rawTok, ct []byte, dekVersion *int32) ([]byte, error) {
	var tok token.Token
	copy(tok[:], rawTok)
	if ct == nil || dekVersion == nil {
		return nil, fmt.Errorf("%w: token_id %d (token %v)", ErrOrphanedMapping, id, tok)
	}
	aead, err := r.dek.aead(int(*dekVersion))
	if err != nil {
		return nil, err
	}
	nonce := tok.Nonce()
	pt, err := aead.Open(nil, nonce[:], ct, nil)
	if err != nil {
		return nil, fmt.Errorf("rotatesvc: token_id %d failed to authenticate under DEK v%d: %w", id, *dekVersion, err)
	}
	var packed [pan.PackedLen]byte
	defer clear(packed[:])
	copy(packed[:], pt)
	clear(pt)
	card, err := pan.Unpack(make([]byte, 0, pan.MaxLen), &packed)
	if err != nil {
		return nil, fmt.Errorf("rotatesvc: token_id %d: %w", id, err)
	}
	return card, nil
}

package rotatesvc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
)

// ErrOtherIndexKey means cards in an index are not where the k_index would put them.
var ErrOtherIndexKey = errors.New("rotatesvc: this is not the k_index the index was built with")

// Hash is index values for card numbers under one k_index, wherever that is.
type Hash func(pans [][]byte) ([]index.Key, error)

// Proof is what Prove read: cards, and how many of them are where the k_index puts them.
type Proof struct{ Cards, Same int }

// AlongIDs is how many cards Prove takes evenly along token_id. A service on the wrong key
// leaves its rows next to each other there, so a run that spans more than one part in this
// many of all ids is always met.
const AlongIDs = 512

// Version is the number of the key that a Hash used, asked for after it.
type Version func() int

// Prove compares a k_index with cards of an index, and records its check value once all
// of them are where it puts them. It is how a database gets the check that has cards and
// none: one from before the check, or one that was dumped and restored, whose tables have
// new oids. hash need not hold the key: it can ask the hmacsvc that runs, and what is
// proved is then the key that is served.
//
// About n cards are taken, half from all over the index and half the newest, and AlongIDs
// evenly along token_id. A key that passes is the one the index was built with. That no
// other card is under another key it does not show: fewer than a sample meets can be, and
// ProveAll reads them all. Some that are right and some that are not is an index of two
// keys: it can have cards with two tokens, and nothing is recorded.
func (r *Rotator) Prove(ctx context.Context, table string, n int, hash Hash, version Version) (Proof, error) {
	var p Proof
	if err := r.isIndex(table); err != nil {
		return p, err
	}
	// Evenly through the values, which are uniform, by the primary key; the last ones; and
	// evenly through the ids.
	rows, err := r.cardsOf(ctx, table, `
			SELECT c.* FROM generate_series(0, 255) at, LATERAL (
				SELECT token_id, token, pan_hmac FROM %[1]s
				WHERE pan_hmac >= decode(lpad(to_hex(at), 2, '0') || repeat('0', 22), 'hex')
				ORDER BY pan_hmac LIMIT $1) c
			UNION
			(SELECT token_id, token, pan_hmac FROM %[1]s ORDER BY token_id DESC LIMIT $2)
			UNION
			SELECT c.* FROM (SELECT min(token_id) lo, max(token_id) hi FROM %[1]s) b, generate_series(0, $3 - 1) at, LATERAL (
				SELECT token_id, token, pan_hmac FROM %[1]s
				WHERE token_id >= b.lo + ((b.hi - b.lo)::numeric * at / $3)::bigint
				ORDER BY token_id LIMIT 1) c`, max(1, n/512), max(1, n/2), AlongIDs)
	if err != nil {
		return p, err
	}
	check, _, err := r.compare(rows, hash, &p)
	if err != nil {
		return p, err
	}
	return p, r.record(ctx, table, p, version(), check)
}

// Misplaced is a row that is not where the k_index puts its card: it was written under
// another key. Other is the row that has the same card under this one, if there is one.
// The card has two tokens then.
type Misplaced struct {
	Row, Other Row
}

// Row is a row of an index. ID is zero for none.
type Row struct {
	ID    int64
	Token token.Token
	At    time.Time
}

// ProveAll is Prove with every card there is. found is called with each that is misplaced,
// in the order they were written. It reads the vault too, and takes as long as a build.
func (r *Rotator) ProveAll(ctx context.Context, table string, hash Hash, version Version, found func(Misplaced) error) (Proof, error) {
	var p Proof
	if err := r.isIndex(table); err != nil {
		return p, err
	}
	var check index.Key
	for last := int64(-1 << 63); ; {
		rows, err := r.cardsOf(ctx, table, `SELECT token_id, token, pan_hmac FROM %[1]s WHERE token_id > $1 ORDER BY token_id LIMIT $2`, last, r.cfg.BatchSize)
		if err != nil {
			return p, err
		}
		before := p.Cards
		var wrong []misplaced
		if check, wrong, err = r.compare(rows, hash, &p); err != nil {
			return p, err
		}
		if p.Cards == before {
			break
		}
		last = rows[len(rows)-1].id
		if err := r.report(ctx, table, wrong, found); err != nil {
			return p, err
		}
	}
	return p, r.record(ctx, table, p, version(), check)
}

func (r *Rotator) isIndex(table string) error {
	if table != r.cfg.V1Table && table != r.cfg.V2Table && table != r.cfg.V1Table+"_v1" {
		return fmt.Errorf("rotatesvc: %q is no index of this vault", table)
	}
	return nil
}

type cardRow struct {
	id   int64
	want index.Key
	card []byte
}

// misplaced is a row and the value its card has under the key.
type misplaced struct {
	id    int64
	under index.Key
}

// cardsOf opens the cards of the rows that pick selects, in the order of their ids. compare
// clears them.
func (r *Rotator) cardsOf(ctx context.Context, table, pick string, args ...any) (out []cardRow, err error) {
	defer func() {
		if err != nil {
			clearCards(out)
		}
	}()
	rows, err := r.pool.Query(ctx, fmt.Sprintf(`WITH picked AS (`+pick+`)
		SELECT p.token_id, p.token, p.pan_hmac, v.pan_ct, v.dek_version
		FROM picked p LEFT JOIN %[2]s v ON v.token = p.token ORDER BY p.token_id`, table, r.cfg.VaultTable), args...)
	if err != nil {
		return nil, fmt.Errorf("rotatesvc: reading cards of %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var c cardRow
		var tok, stored, ct []byte
		var version *int32
		if err := rows.Scan(&c.id, &tok, &stored, &ct, &version); err != nil {
			return out, err
		}
		if c.card, err = r.cardOfRow(c.id, tok, ct, version); err != nil {
			return out, err
		}
		copy(c.want[:], stored)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("rotatesvc: reading cards of %s: %w", table, err)
	}
	return out, nil
}

func clearCards(rows []cardRow) {
	for _, c := range rows {
		pan.Zero(c.card)
	}
}

// compare asks for the values of the cards, counts them, and returns those that are elsewhere
// and the key's check value.
func (r *Rotator) compare(rows []cardRow, hash Hash, p *Proof) (check index.Key, wrong []misplaced, err error) {
	defer clearCards(rows)
	cards := make([][]byte, 0, len(rows)+1)
	for _, c := range rows {
		cards = append(cards, c.card)
	}
	got, err := hash(append(cards, index.CheckPAN))
	if err != nil {
		return check, nil, fmt.Errorf("rotatesvc: asking for the cards' index values: %w", err)
	}
	if len(got) != len(rows)+1 {
		return check, nil, errors.New("rotatesvc: not an index value for each card")
	}
	for i, c := range rows {
		p.Cards++
		if got[i] == c.want {
			p.Same++
		} else {
			wrong = append(wrong, misplaced{c.id, got[i]})
		}
	}
	return got[len(rows)], wrong, nil
}

// report gives found the misplaced rows, each with the row that has its card under the key.
func (r *Rotator) report(ctx context.Context, table string, wrong []misplaced, found func(Misplaced) error) error {
	if len(wrong) == 0 || found == nil {
		return nil
	}
	ids, under := make([]int64, len(wrong)), make([][]byte, len(wrong))
	for i, w := range wrong {
		ids[i], under[i] = w.id, w.under[:]
	}
	rows, err := r.pool.Query(ctx, fmt.Sprintf(`
		SELECT a.token_id, a.token, a.created_at, coalesce(b.token_id, 0), b.token, coalesce(b.created_at, a.created_at)
		FROM unnest($1::bigint[], $2::bytea[]) w(id, under)
		JOIN %[1]s a ON a.token_id = w.id LEFT JOIN %[1]s b ON b.pan_hmac = w.under ORDER BY a.token_id`, table), ids, under)
	if err != nil {
		return fmt.Errorf("rotatesvc: looking for the cards' other rows: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var m Misplaced
		var tok, other []byte
		if err := rows.Scan(&m.Row.ID, &tok, &m.Row.At, &m.Other.ID, &other, &m.Other.At); err != nil {
			return err
		}
		copy(m.Row.Token[:], tok)
		copy(m.Other.Token[:], other)
		if err := found(m); err != nil {
			return err
		}
	}
	return rows.Err()
}

// record writes the check of a key that is proved, and that its number is this key's.
func (r *Rotator) record(ctx context.Context, table string, p Proof, version int, check index.Key) error {
	switch {
	case p.Same == p.Cards:
	case p.Same == 0:
		return fmt.Errorf("%w: none of %d cards of %s is where it puts them", ErrOtherIndexKey, p.Cards, table)
	default:
		return fmt.Errorf("%w alone: it puts %d of %d cards of %s elsewhere. The index has cards under two keys, and such a card can have two tokens",
			ErrOtherIndexKey, p.Cards-p.Same, p.Cards, table)
	}
	if err := r.settled(ctx); err != nil {
		return err
	}
	if err := keyversions.Record(ctx, r.pool, keyversions.Index, version, check[:], true); err != nil {
		return err
	}
	tag, err := r.pool.Exec(ctx, `INSERT INTO index_key_check (generation, check_hmac) SELECT $1::regclass::oid, $2
		WHERE NOT EXISTS (SELECT 1 FROM key_version k WHERE k.kind = 'k_index' AND k.check_value = $2 AND k.retired)
		ON CONFLICT (generation) DO UPDATE SET check_hmac = EXCLUDED.check_hmac, recorded_at = now()`, table, check[:])
	if err != nil {
		return fmt.Errorf("rotatesvc: recording the check (a database from before it needs `tok-schemagen -key-custody`): %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: the k_index of %s", keyversions.ErrRetired, table)
	}
	return nil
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

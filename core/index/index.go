// Package index computes pan_hmac, the deterministic lookup key.
//
//	pan_hmac = HMAC-SHA256(k_index, PAN) truncated to 96 bits
//
// Deterministic so that the same PAN always finds its existing mapping;
// one-way so that holding the index reveals nothing without k_index. Section 2
// of the design is emphatic that this is a keyed hash and not a cipher: a
// deterministic encryption such as FPE or AES-SIV would give determinism plus
// reversibility, putting a decryptable PAN column inside the highest-volume
// service.
//
// # Truncation
//
// 96 bits gives a collision probability around 1.6e-12 at 500M rows. Two cards
// sharing a pan_hmac would share a token, so this is a correctness bound rather
// than a security margin. 64 bits would give roughly 0.7% — about one collision
// per 140 corpora of this size, which is to say: certain, eventually.
package index

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"math/bits"

	"github.com/xogtatech/artio-custody/core/keys"
)

// Len is the stored width of pan_hmac in bytes.
const Len = 12

// Key is a pan_hmac value.
type Key [Len]byte

// String renders the key as hex. Unlike a PAN this is safe to log: it is
// one-way, and without k_index it is not testable against candidate PANs.
func (k Key) String() string { return hex.EncodeToString(k[:]) }

// Compare orders keys bytewise, which is the order shards are sorted in and the
// order the merge scan walks. It matches Postgres's bytea collation, so a sort
// done here and an ORDER BY there agree.
func (k Key) Compare(other Key) int {
	for i := range k {
		if k[i] != other[i] {
			if k[i] < other[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Partition maps the key onto one of n non-overlapping ranges.
//
// This is the routing in section 8: exact and arithmetic, not probabilistic.
// Because HMAC output is uniform, multiplying the leading 64 bits by n and
// taking the high word divides the space into n equal ranges without a modulo
// bias and without a division.
//
// Crucially the same function decides both the parquet shard and the Postgres
// partition — the schema range-partitions on pan_hmac at these exact
// boundaries rather than using PARTITION BY HASH, whose internal hash we could
// not reproduce. That alignment is what lets a worker sort its slice once and
// then write to exactly one partition.
func (k Key) Partition(n int) int {
	if n <= 1 {
		return 0
	}
	hi, _ := bits.Mul64(binary.BigEndian.Uint64(k[:8]), uint64(n))
	return int(hi) // #nosec G115 -- the high word of key*n is below n, the partition count
}

// PartitionLowerBound returns the first Key belonging to partition i of n, with
// the trailing bytes zero.
//
// The schema generator uses it to emit Postgres range bounds that agree with
// Partition by construction rather than by careful reading. TestPartitionBounds
// checks the two against each other across the whole key space.
func PartitionLowerBound(i, n int) Key {
	var k Key
	if n <= 1 || i <= 0 {
		return k
	}

	// The smallest v with (v*n)>>64 == i is ceil(i * 2^64 / n). The numerator
	// needs 128 bits, so divide the pair (i, 0) — valid because i < n, which
	// is exactly Div64's precondition.
	quo, rem := bits.Div64(uint64(i), 0, uint64(n))
	if rem != 0 {
		quo++
	}
	binary.BigEndian.PutUint64(k[:8], quo)
	return k
}

// Hasher computes pan_hmac under one k_index version.
//
// It is NOT safe for concurrent use — it carries the HMAC state between calls
// to avoid re-deriving the key schedule per row. The HMAC pass is
// embarrassingly parallel, so give each worker its own Hasher via Clone.
type Hasher struct {
	mac     hash.Hash
	version int
	sum     [sha256.Size]byte
	key     *keys.Key
}

// NewHasher binds a Hasher to a k_index. It refuses any other key, which is the
// type-level half of the capability split: a service holding only a DEK cannot
// construct one of these.
func NewHasher(k *keys.Key) (*Hasher, error) {
	if k.Purpose() != keys.PurposeIndex {
		return nil, fmt.Errorf("index: hasher needs %q, got %q",
			keys.PurposeIndex, k.Purpose())
	}
	return &Hasher{
		mac:     hmac.New(sha256.New, k.Bytes()),
		version: k.Version(),
		key:     k,
	}, nil
}

// Clone returns an independent Hasher over the same key, for one worker.
func (h *Hasher) Clone() *Hasher {
	return &Hasher{
		mac:     hmac.New(sha256.New, h.key.Bytes()),
		version: h.version,
		key:     h.key,
	}
}

// Version reports which k_index version this Hasher computes under. During
// rotation both versions run at once and every value must be attributed to one.
func (h *Hasher) Version() int { return h.version }

// Sum computes pan_hmac for a PAN. The PAN is not retained and not validated —
// callers validate at ingest, and repeating it per row on the hot path buys
// nothing.
func (h *Hasher) Sum(pan []byte) Key {
	var k Key
	h.SumInto(&k, pan)
	return k
}

// SumInto is Sum writing through a pointer, for filling a preallocated slice of
// keys without the compiler having to prove the return value does not escape.
func (h *Hasher) SumInto(dst *Key, pan []byte) {
	h.mac.Reset()
	h.mac.Write(pan)
	sum := h.mac.Sum(h.sum[:0])
	copy(dst[:], sum[:Len])
}

// SumBatch fills dst with the pan_hmac of each PAN in pans. It is the shape the
// HMAC service speaks over its socket: a batch in, a batch out, no per-row call
// overhead.
func (h *Hasher) SumBatch(dst []Key, pans [][]byte) error {
	if len(dst) != len(pans) {
		return fmt.Errorf("index: dst has %d slots for %d PANs", len(dst), len(pans))
	}
	for i, p := range pans {
		h.SumInto(&dst[i], p)
	}
	return nil
}

// CheckPAN is no card: twelve zeros. Its value under k_index tells one k_index from
// another without a card number: it is what a database keeps to know the key its index was
// built with (index_key_check in core/pg), and what a process that began with one key is
// held to (hmacwire). It says no more about k_index than any row of the index does.
var CheckPAN = []byte("000000000000")

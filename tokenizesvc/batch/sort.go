package batch

import (
	"slices"

	"github.com/xogtatech/artio-custody/core/index"
)

// sortSlotsByKey orders a partition's slots by their pan_hmac.
//
// Two things depend on this, and section 5 names both:
//
//   - The merge scan needs a sorted batch. That is the whole reason the file
//     path needs no random-access index and stays O(batch) rather than
//     O(corpus).
//   - Inserting in key order turns scattered B-tree leaf writes into
//     near-sequential ones. Both index keys are uniformly random by
//     construction, so this is the only locality available.
//
// Sorting within a partition rather than globally is section 11's
// partition-then-sort: because shards are non-overlapping hash ranges, bucketing
// by prefix first gives parallelism and correctly ordered output together, with
// no merge step afterwards.
func sortSlotsByKey(slots []int32, keys []index.Key) {
	slices.SortFunc(slots, func(a, b int32) int {
		return keys[a].Compare(keys[b])
	})
}

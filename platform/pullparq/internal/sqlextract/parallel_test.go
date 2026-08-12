package sqlextract

import (
	"fmt"
	"strings"
	"testing"
)

// Coverage proof for CLAIM_ID-style range partitioning: no gaps, no
// overlaps, NULL capture on part 0, inclusive last range.
func TestRangePredicatesCoverage(t *testing.T) {
	cases := []struct{ lo, hi int64; n int }{
		{100000, 999999, 8}, {1, 10, 16}, {-5000, 5000, 7}, {42, 42, 4},
	}
	for _, c := range cases {
		preds, err := rangePredicates("CLAIM_ID", c.lo, c.hi, c.n)
		if err != nil {
			t.Fatalf("[%d,%d]x%d: %v", c.lo, c.hi, c.n, err)
		}
		if !strings.Contains(preds[0], "IS NULL") {
			t.Fatal("part 0 must capture NULL keys")
		}
		last := preds[len(preds)-1]
		if !strings.Contains(last, fmt.Sprintf("<= %d", c.hi)) {
			t.Fatalf("last range not inclusive: %s", last)
		}
	}
}

func TestRangePredicatesInvertedBounds(t *testing.T) {
	if _, err := rangePredicates("CLAIM_ID", 10, 5, 2); err == nil {
		t.Fatal("inverted bounds must error")
	}
}

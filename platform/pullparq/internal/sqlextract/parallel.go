// Parallel partitioned extraction: Spark-JDBC-style numeric range
// partitioning, one worker per partition, each on its own connection with
// its own Arrow builder and Parquet part file. Multicore where it counts —
// the Arrow build + Snappy encode per worker is the CPU side; the extra
// connections are the throughput side.
//
// HONEST CAVEAT (inherent to parallel JDBC everywhere, Spark included):
// N workers = N independent transactions, so there is NO single consistent
// snapshot. Extracting a table that is being modified can miss or
// duplicate rows across range boundaries. Extract from quiesced/stable
// sources, or partition on an immutable key, when exactness matters.
package sqlextract

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/xogtatech/pullparq/internal/manifest"
)

// PartResult is one worker's output, recorded per part in the manifest.
type PartResult struct {
	Path  string
	Rows  int
	Query string
}

// ExtractParallel splits query into parts ranges over partCol and runs
// them concurrently, writing part-NNNNN.parquet files under outDir.
// Returns total rows, per-part results (index-ordered), and the manifest
// field list (from the first completed part; all parts share the query
// shape, hence the schema).
//
// partCol must be a numeric (integer) column of the query's result. Rows
// where partCol IS NULL are captured by worker 0's predicate.
func ExtractParallel(db *sql.DB, query, partCol, outDir string, parts, batchSize int) (int, []PartResult, []manifest.Field, error) {
	if parts < 1 {
		return 0, nil, nil, fmt.Errorf("parts must be >= 1")
	}
	if partCol == "" {
		return 0, nil, nil, fmt.Errorf("parallel extraction requires a partition column")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return 0, nil, nil, err
	}

	lo, hi, empty, err := bounds(db, query, partCol)
	if err != nil {
		return 0, nil, nil, err
	}
	if empty {
		// No non-NULL partition values: a single worker with the NULL
		// predicate still captures any all-NULL rows.
		parts = 1
	}
	preds, err := rangePredicates(partCol, lo, hi, parts)
	if err != nil {
		return 0, nil, nil, err
	}

	// One connection per worker; cap the pool accordingly.
	db.SetMaxOpenConns(parts)
	db.SetMaxIdleConns(parts)

	results := make([]PartResult, len(preds))
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		fields   []manifest.Field
		total    int
	)
	for i, pred := range preds {
		wg.Add(1)
		go func(i int, pred string) {
			defer wg.Done()
			partPath := filepath.Join(outDir, fmt.Sprintf("part-%05d.parquet", i))
			// Wrap the base query so the predicate applies to its result
			// shape — works identically for -query and -from-table.
			q := fmt.Sprintf("SELECT * FROM (%s) pullparq_t WHERE %s", query, pred)
			rows, err := db.Query(q)
			if err != nil {
				setErr(&mu, &firstErr, fmt.Errorf("part %d query: %w", i, err))
				return
			}
			defer rows.Close()
			n, f, err := writeRows(rows, partPath, batchSize)
			if err != nil {
				setErr(&mu, &firstErr, fmt.Errorf("part %d: %w", i, err))
				return
			}
			mu.Lock()
			results[i] = PartResult{Path: partPath, Rows: n, Query: q}
			total += n
			if fields == nil {
				fields = f
			}
			mu.Unlock()
		}(i, pred)
	}
	wg.Wait()
	if firstErr != nil {
		return total, results, fields, firstErr
	}
	return total, results, fields, nil
}

func setErr(mu *sync.Mutex, dst *error, err error) {
	mu.Lock()
	if *dst == nil {
		*dst = err
	}
	mu.Unlock()
}

// bounds fetches MIN/MAX of the partition column over the query's result.
// empty=true when the column is NULL for every row (or zero rows).
func bounds(db *sql.DB, query, partCol string) (lo, hi int64, empty bool, err error) {
	q := fmt.Sprintf("SELECT MIN(%s), MAX(%s) FROM (%s) pullparq_b", partCol, partCol, query)
	var nlo, nhi sql.NullInt64
	if err := db.QueryRow(q).Scan(&nlo, &nhi); err != nil {
		return 0, 0, false, fmt.Errorf("partition bounds: %w", err)
	}
	if !nlo.Valid || !nhi.Valid {
		return 0, 0, true, nil
	}
	return nlo.Int64, nhi.Int64, false, nil
}

// rangePredicates splits [lo, hi] into n contiguous ranges. Part 0 also
// captures NULL partition keys; the last range is inclusive of hi.
func rangePredicates(col string, lo, hi int64, n int) ([]string, error) {
	if hi < lo {
		return nil, fmt.Errorf("partition bounds inverted: min=%d max=%d", lo, hi)
	}
	span := hi - lo
	if span < 0 { // int64 overflow (min extremely negative, max extremely positive)
		return nil, fmt.Errorf("partition range too wide for int64 arithmetic; narrow the query or choose another column")
	}
	if int64(n) > span+1 {
		n = int(span + 1) // more parts than distinct possible values is pointless
	}
	width := span / int64(n)
	preds := make([]string, n)
	start := lo
	for i := 0; i < n; i++ {
		end := start + width
		last := i == n-1
		var p string
		if last {
			p = fmt.Sprintf("(%s >= %d AND %s <= %d)", col, start, col, hi)
		} else {
			p = fmt.Sprintf("(%s >= %d AND %s < %d)", col, start, col, end+1)
			start = end + 1
		}
		if i == 0 {
			p = fmt.Sprintf("(%s OR %s IS NULL)", p, col)
		}
		preds[i] = p
	}
	return preds, nil
}

// MaxValue returns MAX(col) over the query's result as its exact textual
// form (valid=false when the result is empty or all-NULL). Used to pin the
// watermark upper bound BEFORE extraction begins.
func MaxValue(db *sql.DB, query, col string) (string, bool, error) {
	q := fmt.Sprintf("SELECT MAX(%s) FROM (%s) pullparq_w", col, query)
	var v sql.NullString
	if err := db.QueryRow(q).Scan(&v); err != nil {
		return "", false, fmt.Errorf("max(%s): %w", col, err)
	}
	return v.String, v.Valid, nil
}

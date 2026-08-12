// The generic sql command: raw extraction from any supported engine via
// database/sql, serial or range-partitioned parallel, with optional
// watermark-bounded incremental extraction. DB2 is the one driver behind a
// build tag (CGO); everything else is pure Go and always available.
package main

import (
	"database/sql"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/xogtatech/pullparq/internal/manifest"
	"github.com/xogtatech/pullparq/internal/sqlextract"
)

// friendly name -> database/sql driver name.
var driverMap = map[string]string{
	"postgres": "pgx", "postgresql": "pgx",
	"mysql": "mysql", "mariadb": "mysql",
	"sqlserver": "sqlserver", "mssql": "sqlserver",
	"oracle": "oracle",
	"db2":    "go_ibm_db",
	"sybase": "tds", "ase": "tds",
	"odbc": "odbc", // generic escape hatch (Teradata, Netezza, ...) — build tag odbcsql
}

func runSQL(args []string) int {
	fs := flag.NewFlagSet("sql", flag.ExitOnError)
	driver := fs.String("driver", "", "postgres | mysql | sqlserver | oracle | db2")
	dsn := fs.String("dsn", "", "connection string; ${ENV_VARS} are expanded, so keep passwords in the environment")
	query := fs.String("query", "", "extraction SQL (source-side predicates welcome)")
	tableFlag := fs.String("from-table", "", "shorthand: SELECT * FROM <table>")
	out := fs.String("out", "", "output Parquet path (a directory when -parallel > 1)")
	label := fs.String("table", "", "table label for the manifest")
	prev := fs.String("prev-manifest", "", "previous manifest (hash chain)")
	manifestPath := fs.String("manifest", "", "manifest output path (default: <out>.manifest.json)")
	batch := fs.Int("batch", 10000, "rows per Parquet write batch")
	parallel := fs.Int("parallel", 1, "parallel range-partitioned readers (requires -partition-column)")
	partCol := fs.String("partition-column", "", "numeric column to range-partition on")
	wmCol := fs.String("watermark-column", "", "monotonic non-NULL column; bounds this run at its current MAX and records it in the manifest")
	since := fs.String("since-manifest", "", "previous manifest whose recorded watermark becomes this run's lower bound (exclusive)")
	_ = fs.Parse(args)

	if *driver == "" || *dsn == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "sql requires -driver, -dsn and -out")
		return 2
	}
	if (*query == "") == (*tableFlag == "") {
		fmt.Fprintln(os.Stderr, "sql requires exactly one of -query or -from-table")
		return 2
	}
	if strings.EqualFold(*driver, "teradata") {
		fmt.Fprintln(os.Stderr, `no viable pure-Go Teradata driver exists (the vendor's GoSQL
driver is an unsupported Go plugin locked to Go 1.14.6). Options:
  - online:  -driver odbc with the Teradata ODBC driver (build with -tags odbcsql)
  - bulk:    FastExport/TPT export files decoded via the copyparq path (roadmap)`)
		return 2
	}
	drv, ok := driverMap[strings.ToLower(*driver)]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown driver %q (supported: postgres, mysql, sqlserver, oracle, db2, sybase, odbc)\n", *driver)
		return 2
	}
	if drv == "odbc" && !odbcAvailable {
		fmt.Fprintln(os.Stderr, "this binary was built without ODBC support; rebuild with: go build -tags odbcsql ./cmd/pullparq (requires unixODBC/system ODBC + the engine's ODBC driver)")
		return 2
	}
	if drv == "go_ibm_db" && !db2Available {
		fmt.Fprintln(os.Stderr, "this binary was built without DB2 support; rebuild with: go build -tags db2sql ./cmd/pullparq")
		return 2
	}
	if *manifestPath == "" {
		*manifestPath = *out + ".manifest.json"
	}

	q := *query
	if q == "" {
		q = "SELECT * FROM " + *tableFlag
		if *label == "" {
			*label = *tableFlag
		}
	}

	db, err := sql.Open(drv, os.ExpandEnv(*dsn))
	if err != nil {
		fmt.Fprintf(os.Stderr, "open: %v\n", err)
		return 1
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		fmt.Fprintf(os.Stderr, "connect: %v\n", err)
		return 1
	}

	// ── Watermark bounds (incremental extraction) ────────────────────
	// Lower bound comes from a previous manifest's recorded watermark
	// (exclusive); upper bound is this run's MAX, computed BEFORE the
	// extract so rows arriving mid-run fall into the NEXT window.
	var lower, upper string
	var haveLower, haveUpper bool
	effCol := *wmCol
	if *since != "" {
		pm, err := manifest.Load(*since)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read since-manifest: %v\n", err)
			return 1
		}
		if pm.Watermark == nil {
			fmt.Fprintf(os.Stderr, "since-manifest %s records no watermark\n", *since)
			return 1
		}
		if effCol == "" {
			effCol = pm.Watermark.Column
		} else if !strings.EqualFold(effCol, pm.Watermark.Column) {
			fmt.Fprintf(os.Stderr, "watermark column mismatch: -watermark-column %s vs manifest %s\n", effCol, pm.Watermark.Column)
			return 1
		}
		lower, haveLower = pm.Watermark.Value, true
	}
	if effCol != "" {
		v, valid, err := sqlextract.MaxValue(db, q, effCol)
		if err != nil {
			fmt.Fprintf(os.Stderr, "watermark max: %v\n", err)
			return 1
		}
		if valid {
			upper, haveUpper = v, true
		} else if haveLower {
			fmt.Fprintln(os.Stderr, "no rows at or below any watermark; nothing to extract")
		}
	}
	effQ := q
	if haveLower || haveUpper {
		var conds []string
		if haveLower {
			conds = append(conds, fmt.Sprintf("%s > '%s'", effCol, sqlEscape(lower)))
		}
		if haveUpper {
			conds = append(conds, fmt.Sprintf("%s <= '%s'", effCol, sqlEscape(upper)))
		}
		effQ = fmt.Sprintf("SELECT * FROM (%s) pullparq_w WHERE %s", q, strings.Join(conds, " AND "))
	}

	m := manifest.New("sql", *label)
	m.Source.Driver = strings.ToLower(*driver)
	m.Source.DSN = sanitizeDSN(*dsn) // pre-expansion form, secrets masked
	m.Source.Query = effQ
	if haveUpper {
		m.Watermark = &manifest.Watermark{Column: effCol, Value: upper}
	}

	finish := func(rows int, parts []manifest.Part, fields []manifest.Field, sumBytes int64, combined string) int {
		m.Schema.Fields = fields
		m.Schema.Fingerprint = manifest.Fingerprint(fields)
		m.Output.Path, m.Output.Bytes, m.Output.Rows, m.Output.SHA256 = *out, sumBytes, rows, combined
		m.Output.Parts = parts
		if err := m.Finalize(*manifestPath, *prev); err != nil {
			fmt.Fprintf(os.Stderr, "write manifest: %v\n", err)
			return 1
		}
		fmt.Printf("pullparq: %d rows -> %s (%d bytes)\nmanifest: %s\n", rows, *out, sumBytes, *manifestPath)
		return 0
	}

	if *parallel > 1 {
		if *manifestPath == *out+".manifest.json" {
			*manifestPath = filepath.Join(*out, "manifest.json")
		}
		total, parts, fields, err := sqlextract.ExtractParallel(db, effQ, *partCol, *out, *parallel, *batch)
		if err != nil {
			fmt.Fprintf(os.Stderr, "extract: %v\n", err)
			return 1
		}
		var mparts []manifest.Part
		var sum int64
		for _, p := range parts {
			digest, size, err := manifest.FileSHA256(p.Path)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hash part: %v\n", err)
				return 1
			}
			mparts = append(mparts, manifest.Part{Path: p.Path, Bytes: size, SHA256: digest, Rows: p.Rows, Query: p.Query})
			sum += size
		}
		return finish(total, mparts, fields, sum, manifest.CombinedDigest(mparts))
	}

	rows, fields, err := sqlextract.Extract(db, effQ, *out, *batch)
	if err != nil {
		fmt.Fprintf(os.Stderr, "extract: %v\n", err)
		return 1
	}
	digest, size, err := manifest.FileSHA256(*out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hash output: %v\n", err)
		return 1
	}
	return finish(rows, nil, fields, size, digest)
}

func sqlEscape(s string) string { return strings.ReplaceAll(s, "'", "''") }

var (
	dsnKV  = regexp.MustCompile(`(?i)(password|pwd)\s*=\s*[^;\s]*`)
	dsnURL = regexp.MustCompile(`://([^:/@]+):([^@]+)@`)
)

// sanitizeDSN masks credentials before the DSN enters the manifest —
// key/value forms (PWD=..., password=...) and URL userinfo (user:pass@).
func sanitizeDSN(dsn string) string {
	out := dsnKV.ReplaceAllString(dsn, "$1=***")
	out = dsnURL.ReplaceAllString(out, "://$1:***@")
	return out
}

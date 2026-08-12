// The snapshot command: full-table extraction via each engine's native
// bulk path — server-side single-snapshot semantics instead of N wire
// reads. v1 engines:
//
//   postgres   COPY (query) TO STDOUT (FORMAT binary) through pgx's
//              protocol-level CopyTo, decoded to Parquet by pgcopy.
//              One statement = one consistent snapshot.
//   sqlserver  CETAS (CREATE EXTERNAL TABLE AS SELECT): the ENGINE
//              exports Parquet server-side to object storage; pullparq
//              orchestrates the statement and manifests the result.
//              Requires SQL Server 2022+/Synapse with PolyBase and a
//              DBA-provisioned external DATA_SOURCE + Parquet FILE_FORMAT.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/stdlib"

	"github.com/xogtatech/pullparq/internal/manifest"
	"github.com/xogtatech/pullparq/internal/pgcopy"
)

func runSnapshot(args []string) int {
	fs := flag.NewFlagSet("snapshot", flag.ExitOnError)
	driver := fs.String("driver", "", "postgres | sqlserver")
	dsn := fs.String("dsn", "", "connection string; ${ENV_VARS} expanded")
	query := fs.String("query", "", "snapshot SQL")
	tableFlag := fs.String("from-table", "", "shorthand: SELECT * FROM <table>")
	out := fs.String("out", "", "output Parquet path (postgres)")
	location := fs.String("location", "", "external location path for CETAS output (sqlserver)")
	dataSource := fs.String("data-source", "", "pre-provisioned EXTERNAL DATA SOURCE name (sqlserver)")
	fileFormat := fs.String("file-format", "", "pre-provisioned Parquet EXTERNAL FILE FORMAT name (sqlserver)")
	keepExternal := fs.Bool("keep-external-table", false, "keep the CETAS external table object (default drops metadata; files always remain)")
	label := fs.String("table", "", "table label for the manifest")
	prev := fs.String("prev-manifest", "", "previous manifest (hash chain)")
	manifestPath := fs.String("manifest", "", "manifest output path")
	batch := fs.Int("batch", 10000, "rows per Parquet write batch (postgres)")
	_ = fs.Parse(args)

	if *driver == "" || *dsn == "" {
		fmt.Fprintln(os.Stderr, "snapshot requires -driver and -dsn")
		return 2
	}
	if (*query == "") == (*tableFlag == "") {
		fmt.Fprintln(os.Stderr, "snapshot requires exactly one of -query or -from-table")
		return 2
	}
	q := *query
	if q == "" {
		q = "SELECT * FROM " + *tableFlag
		if *label == "" {
			*label = *tableFlag
		}
	}

	switch strings.ToLower(*driver) {
	case "postgres", "postgresql":
		if *out == "" {
			fmt.Fprintln(os.Stderr, "postgres snapshot requires -out")
			return 2
		}
		if *manifestPath == "" {
			*manifestPath = *out + ".manifest.json"
		}
		return snapshotPostgres(*dsn, q, *out, *label, *prev, *manifestPath, *batch)
	case "sqlserver", "mssql":
		if *location == "" || *dataSource == "" || *fileFormat == "" {
			fmt.Fprintln(os.Stderr, "sqlserver snapshot requires -location, -data-source and -file-format")
			return 2
		}
		if *manifestPath == "" {
			*manifestPath = "snapshot.manifest.json"
		}
		return snapshotCETAS(*dsn, q, *location, *dataSource, *fileFormat, *keepExternal, *label, *prev, *manifestPath)
	default:
		fmt.Fprintf(os.Stderr, "snapshot: unsupported driver %q (postgres, sqlserver)\n", *driver)
		return 2
	}
}

// ── Postgres: COPY binary → pgcopy → Parquet ──────────────────────────

func snapshotPostgres(dsn, q, out, label, prev, manifestPath string, batch int) int {
	db, err := sql.Open("pgx", os.ExpandEnv(dsn))
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		return 1
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		return 1
	}

	// Preflight: LIMIT 0 for column names + PG type names (the binary
	// COPY stream carries neither).
	pre, err := db.QueryContext(ctx, "SELECT * FROM ("+q+") pullparq_s LIMIT 0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "preflight:", err)
		return 1
	}
	cts, err := pre.ColumnTypes()
	if err != nil {
		pre.Close()
		fmt.Fprintln(os.Stderr, "preflight types:", err)
		return 1
	}
	cols := make([]pgcopy.Column, len(cts))
	for i, ct := range cts {
		cols[i] = pgcopy.Column{Name: ct.Name(), PGType: ct.DatabaseTypeName()}
	}
	pre.Close()

	m := manifest.New("snapshot", label)
	m.Source.Driver = "postgres"
	m.Source.DSN = sanitizeDSN(dsn)
	m.Source.Query = q

	// COPY through the pgx protocol connection, streamed into the decoder.
	pr, pw := io.Pipe()
	copyErr := make(chan error, 1)
	go func() {
		defer pw.Close()
		conn, err := db.Conn(ctx)
		if err != nil {
			copyErr <- err
			return
		}
		defer conn.Close()
		// SEAM: reaching the pgx protocol conn from database/sql. pgx/v5
		// stdlib: driverConn is *stdlib.Conn; .Conn() -> *pgx.Conn;
		// .PgConn().CopyTo(ctx, w, sql) streams the COPY payload.
		copyErr <- conn.Raw(func(driverConn any) error {
			pgxConn := driverConn.(*stdlib.Conn).Conn()
			_, err := pgxConn.PgConn().CopyTo(ctx, pw,
				"COPY (SELECT * FROM ("+q+") pullparq_c) TO STDOUT (FORMAT binary)")
			return err
		})
	}()

	rows, fields, derr := pgcopy.Decode(pr, cols, out, batch)
	cerr := <-copyErr
	if derr != nil {
		fmt.Fprintln(os.Stderr, "decode:", derr)
		return 1
	}
	if cerr != nil {
		fmt.Fprintln(os.Stderr, "copy:", cerr)
		return 1
	}

	m.Schema.Fields = fields
	m.Schema.Fingerprint = manifest.Fingerprint(fields)
	digest, size, err := manifest.FileSHA256(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hash output:", err)
		return 1
	}
	m.Output.Path, m.Output.Bytes, m.Output.SHA256, m.Output.Rows = out, size, digest, rows
	if err := m.Finalize(manifestPath, prev); err != nil {
		fmt.Fprintln(os.Stderr, "write manifest:", err)
		return 1
	}
	fmt.Printf("pullparq snapshot: %d rows -> %s (%d bytes)\nmanifest: %s\n", rows, out, size, manifestPath)
	return 0
}

// ── SQL Server: CETAS orchestration ───────────────────────────────────

func snapshotCETAS(dsn, q, location, dataSource, fileFormat string, keep bool, label, prev, manifestPath string) int {
	db, err := sql.Open("sqlserver", os.ExpandEnv(dsn))
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		return 1
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		return 1
	}

	tmp := "pullparq_snap_" + randToken(6)
	cetas := fmt.Sprintf(
		"CREATE EXTERNAL TABLE [%s] WITH (LOCATION = '%s', DATA_SOURCE = [%s], FILE_FORMAT = [%s]) AS %s",
		tmp, strings.ReplaceAll(location, "'", "''"), dataSource, fileFormat, q)

	res, err := db.ExecContext(ctx, cetas)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cetas:", err)
		return 1
	}
	rows := int64(-1)
	if n, err := res.RowsAffected(); err == nil {
		rows = n
	}
	if !keep {
		if _, err := db.ExecContext(ctx, fmt.Sprintf("DROP EXTERNAL TABLE [%s]", tmp)); err != nil {
			fmt.Fprintf(os.Stderr, "warning: drop external table %s: %v (files are unaffected)\n", tmp, err)
		}
	}

	m := manifest.New("snapshot", label)
	m.Source.Driver = "sqlserver"
	m.Source.DSN = sanitizeDSN(dsn)
	m.Source.Query = q
	m.Output.Path = location
	m.Output.ExternalLocation = location
	if rows >= 0 {
		m.Output.Rows = int(rows)
	}
	// External outputs: the engine wrote the files server-side, so no
	// client-side digests. pushparq append can register them directly;
	// per-file digests are a documented gap of the CETAS path.
	if err := m.Finalize(manifestPath, prev); err != nil {
		fmt.Fprintln(os.Stderr, "write manifest:", err)
		return 1
	}
	fmt.Printf("pullparq snapshot (CETAS): engine exported to %s (rows: %d)\nmanifest: %s\n", location, rows, manifestPath)
	return 0
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

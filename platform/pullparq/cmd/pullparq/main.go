// pullparq: raw database extraction to Parquet with chain-of-custody
// manifests. See README.md.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/XogtaTech/gomainframe/db2"
	"github.com/xogtatech/copyparq/config"
	"github.com/xogtatech/copyparq/convert"

	"github.com/xogtatech/pullparq/internal/manifest"
)

func usage() {
	fmt.Fprintf(os.Stderr, `pullparq — raw extraction to Parquet with manifests

Usage:
  pullparq unload -loadcard <file.ctl> -data <file.dat> -out <file.parquet> [options]
  pullparq sql    -driver <postgres|mysql|sqlserver|oracle|db2> -dsn <dsn> -out <path> (-query <sql> | -from-table <t>)
  pullparq snapshot -driver <postgres|sqlserver> -dsn <dsn> (-query <sql> | -from-table <t>) ...
  pullparq verify -manifest <file.manifest.json> [-prev-manifest <file>]

unload options:
  -loadcard string      DB2 UNLOAD LOAD control card (SYSPUNCH) — the schema source
  -data string          the UNLOAD dataset (EBCDIC binary)
  -out string           output Parquet path
  -code-page string     EBCDIC code page (default cp037)
  -table string         table label recorded in the manifest
  -prev-manifest string previous manifest path, links the hash chain
  -manifest string      manifest output path (default: <out>.manifest.json)
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "unload":
		os.Exit(runUnload(os.Args[2:]))
	case "sql":
		os.Exit(runSQL(os.Args[2:]))
	case "snapshot":
		os.Exit(runSnapshot(os.Args[2:]))
	case "verify":
		os.Exit(runVerify(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func runUnload(args []string) int {
	fs := flag.NewFlagSet("unload", flag.ExitOnError)
	loadcard := fs.String("loadcard", "", "LOAD control card path")
	data := fs.String("data", "", "UNLOAD dataset path")
	out := fs.String("out", "", "output Parquet path")
	codePage := fs.String("code-page", "cp037", "EBCDIC code page")
	table := fs.String("table", "", "table label for the manifest")
	prev := fs.String("prev-manifest", "", "previous manifest (hash chain)")
	manifestPath := fs.String("manifest", "", "manifest output path")
	_ = fs.Parse(args)

	if *loadcard == "" || *data == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "unload requires -loadcard, -data and -out")
		return 2
	}
	if *manifestPath == "" {
		*manifestPath = *out + ".manifest.json"
	}

	m := manifest.New("db2-unload", *table)

	// Schema: parse the LOAD card once for the manifest's field list and
	// fingerprint. (convert.RunDB2Files parses it again internally; a
	// single parse is a later optimization, correctness first.)
	cardText, err := os.ReadFile(*loadcard)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read loadcard: %v\n", err)
		return 1
	}
	root, err := db2.Parse(string(cardText))
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse loadcard: %v\n", err)
		return 1
	}
	m.Schema.Fields = manifest.FieldsFromNode(root)
	m.Schema.Fingerprint = manifest.Fingerprint(m.Schema.Fields)

	// Source identity (hash inputs BEFORE conversion so the manifest
	// records exactly what was consumed).
	if m.Source.LoadcardSHA256, _, err = manifest.FileSHA256(*loadcard); err != nil {
		fmt.Fprintf(os.Stderr, "hash loadcard: %v\n", err)
		return 1
	}
	m.Source.LoadcardPath = *loadcard
	if m.Source.DataSHA256, _, err = manifest.FileSHA256(*data); err != nil {
		fmt.Fprintf(os.Stderr, "hash data: %v\n", err)
		return 1
	}
	m.Source.DataPath = *data

	// Decode via the copyparq engine.
	cfg := config.Config{EBCDICCodePage: *codePage}
	rows, err := convert.RunDB2Files(*loadcard, *data, *out, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "convert: %v\n", err)
		return 1
	}

	// Output identity.
	digest, size, err := manifest.FileSHA256(*out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hash output: %v\n", err)
		return 1
	}
	m.Output.Path, m.Output.Bytes, m.Output.SHA256, m.Output.Rows = *out, size, digest, rows

	if err := m.Finalize(*manifestPath, *prev); err != nil {
		fmt.Fprintf(os.Stderr, "write manifest: %v\n", err)
		return 1
	}
	fmt.Printf("pullparq: %d rows -> %s (%d bytes)\nmanifest: %s\n", rows, *out, size, *manifestPath)
	return 0
}

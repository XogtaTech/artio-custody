// parq: contract-driven orchestration for the xogtatech data tools.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/xogtatech/parq/internal/contract"
	"github.com/xogtatech/parq/internal/governance"
	"github.com/xogtatech/parq/internal/runner"
	"github.com/xogtatech/parq/internal/scaffold"
)

func usage() {
	fmt.Fprintf(os.Stderr, `parq — contract-driven pipeline orchestration

Usage:
  parq scaffold -from-manifest <extract.manifest.json> [-name <n>] [-o <dir>]
  parq validate <contract.yaml>
	parq run <contract.yaml> [-incremental] [-state <dir>] [-bin-dir <dir>]
					 [-raaga-context <context.json>] [-evidence-out <bundle.json>]
  parq status [-state <dir>]
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scaffold":
		os.Exit(runScaffold(os.Args[2:]))
	case "validate":
		os.Exit(runValidate(os.Args[2:]))
	case "run":
		os.Exit(runRun(os.Args[2:]))
	case "status":
		os.Exit(runStatus(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func runScaffold(args []string) int {
	fs := flag.NewFlagSet("scaffold", flag.ExitOnError)
	fromManifest := fs.String("from-manifest", "", "pullparq manifest to scaffold from")
	name := fs.String("name", "", "contract name (default: manifest table label)")
	outDir := fs.String("o", "contracts", "output directory")
	_ = fs.Parse(args)
	if *fromManifest == "" {
		fmt.Fprintln(os.Stderr, "scaffold requires -from-manifest (from-source and from-loadcard: roadmap)")
		return 2
	}
	yamlText, err := scaffold.FromManifest(*fromManifest, *name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scaffold:", err)
		return 1
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// Derive final name from the generated YAML's name line if -name empty.
	n := *name
	if n == "" {
		for _, line := range []byte(yamlText) {
			_ = line
		}
		// name is always line 2: "name: <n>"
		var scan string
		fmt.Sscanf(yamlText, "contract: 1\nname: %s", &scan)
		n = scan
	}
	path := filepath.Join(*outDir, n+".yaml")
	if _, err := os.Stat(path); err == nil {
		fmt.Fprintf(os.Stderr, "refusing to overwrite existing %s\n", path)
		return 1
	}
	if err := os.WriteFile(path, []byte(yamlText), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("parq: scaffolded %s (fill the TODOs, then: parq validate %s)\n", path, path)
	return 0
}

func runValidate(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "validate requires a contract path")
		return 2
	}
	c, err := contract.Load(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid:", err)
		return 1
	}
	fmt.Printf("valid: %s\n  flow: %s\n  load: %s\n  fields: %d\n  fingerprint: %s\n",
		c.Name, c.Flow(), c.Destination.Load.Mode, len(c.Schema.Fields), c.Fingerprint())
	return 0
}

func runRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	incr := fs.Bool("incremental", false, "watermark continuation from the latest run")
	stateDir := fs.String("state", "state", "state directory")
	binDir := fs.String("bin-dir", "", "directory holding pullparq/cloudcopy/pushparq (default: PATH)")
	raagaContextPath := fs.String("raaga-context", "", "Raaga execution context JSON")
	evidenceOut := fs.String("evidence-out", "", "Raaga evidence bundle path (default: run directory)")
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) < 1 {
		fmt.Fprintln(os.Stderr, "run requires a contract path")
		return 2
	}
	c, err := contract.Load(rest[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var raagaContext *governance.Context
	if *raagaContextPath != "" {
		raagaContext, err = governance.LoadContext(*raagaContextPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	} else if *evidenceOut != "" {
		fmt.Fprintln(os.Stderr, "-evidence-out requires -raaga-context")
		return 2
	}
	if err := runner.Run(c, rest[0], runner.Options{
		StateDir: *stateDir, BinDir: *binDir, Incremental: *incr,
		Raaga: raagaContext, EvidenceOut: *evidenceOut,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "run failed:", err)
		return 1
	}
	return 0
}

func runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	stateDir := fs.String("state", "state", "state directory")
	_ = fs.Parse(args)
	entries, err := os.ReadDir(*stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "no state at %s\n", *stateDir)
		return 1
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		runs, _ := os.ReadDir(filepath.Join(*stateDir, n, "runs"))
		last := "(no runs)"
		if len(runs) > 0 {
			last = runs[len(runs)-1].Name()
		}
		fmt.Printf("%-30s last run: %s (%d total)\n", n, last, len(runs))
	}
	return 0
}

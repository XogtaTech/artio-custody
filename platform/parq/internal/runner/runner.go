// Package runner turns a contract into tool invocations, chains their
// manifests, keeps filesystem state, checks drift and history-scoped DQ,
// and emits the run manifest — the chain-of-custody root for the run.
package runner

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/parq/internal/contract"
	"github.com/xogtatech/parq/internal/governance"
)

// Options for one run.
type Options struct {
	StateDir    string // default ./state
	BinDir      string // "" => PATH
	Incremental bool   // watermark continuation via latest run
	Raaga       *governance.Context
	EvidenceOut string
}

// stepRecord is one executed step in the run manifest.
type stepRecord struct {
	Name         string   `json:"name"`
	Argv         []string `json:"argv"` // secrets never appear (env-passed)
	ManifestPath string   `json:"manifest_path,omitempty"`
	ManifestSHA  string   `json:"manifest_sha256,omitempty"`
	ExitCode     int      `json:"exit_code"`
	StartedAt    string   `json:"started_at"`
	CompletedAt  string   `json:"completed_at"`
}

// runManifest is the chain-of-custody root document for one run.
type runManifest struct {
	Tool             string              `json:"tool"`
	NativeRunID      string              `json:"native_run_id"`
	OpenLineageRunID string              `json:"openlineage_run_id"`
	Contract         string              `json:"contract"`
	ContractSHA256   string              `json:"contract_sha256"`
	Flow             string              `json:"flow"`
	Fingerprint      string              `json:"contract_fingerprint"`
	Steps            []stepRecord        `json:"steps"`
	DQ               []dqResult          `json:"dq,omitempty"`
	Outcome          string              `json:"outcome"`
	StartedAt        string              `json:"started_at"`
	CompletedAt      string              `json:"completed_at"`
	SelfSHA256       string              `json:"self_sha256"`
	Labels           map[string]string   `json:"labels,omitempty"`
	Raaga            *governance.Context `json:"raaga,omitempty"`
}

type dqResult struct {
	Check   string `json:"check"`
	Verdict string `json:"verdict"` // pass | warn | fail
	Detail  string `json:"detail,omitempty"`
}

// extractManifest is the subset of a pullparq manifest the runner reads.
type extractManifest struct {
	Output struct {
		Path string `json:"path"`
		Rows int    `json:"rows"`
	} `json:"output"`
	Schema struct {
		Fields      []contract.Field `json:"fields"`
		Fingerprint string           `json:"fingerprint"`
	} `json:"schema"`
	Watermark *struct {
		Column string `json:"column"`
		Value  string `json:"value"`
	} `json:"watermark"`
}

// Run executes a contract.
func Run(c *contract.Contract, contractPath string, opts Options) error {
	if opts.StateDir == "" {
		opts.StateDir = "state"
	}
	started := time.Now().UTC()
	ts := started.Format("20060102T150405.000000000Z")
	seed := sha256.Sum256([]byte(c.Name + "|" + started.Format(time.RFC3339Nano)))
	runID := "parq-" + hex.EncodeToString(seed[:12])
	openLineageRunID, err := newUUID()
	if err != nil {
		return fmt.Errorf("generate OpenLineage run ID: %w", err)
	}
	runDir := filepath.Join(opts.StateDir, c.Name, "runs", ts)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	latestLink := filepath.Join(opts.StateDir, c.Name, "latest")

	cSHA, err := fileSHA256(contractPath)
	if err != nil {
		return fmt.Errorf("hash contract: %w", err)
	}
	rm := &runManifest{
		Tool: "parq", NativeRunID: runID, OpenLineageRunID: openLineageRunID,
		Contract: c.Name, ContractSHA256: cSHA,
		Flow: c.Flow(), Fingerprint: c.Fingerprint(), Labels: c.Labels,
		StartedAt: started.Format(time.RFC3339Nano), Raaga: opts.Raaga,
	}
	fail := func(err error) error {
		rm.Outcome = "failed"
		if writeErr := writeRunManifest(rm, runDir); writeErr != nil {
			return fmt.Errorf("%w; write run manifest: %v", err, writeErr)
		}
		if evidenceErr := writeGovernanceBundle(c, rm, opts, runDir); evidenceErr != nil {
			return fmt.Errorf("%w; write Raaga evidence: %v", err, evidenceErr)
		}
		return err
	}

	flow := c.Flow()
	var extractM *extractManifest
	extractManifestPath := filepath.Join(runDir, "extract.manifest.json")

	// ── extract step ──────────────────────────────────────────────
	if flow == contract.FlowExtractIngest || flow == contract.FlowExtractTransferIngest {
		argv, env, err := extractArgv(c, extractManifestPath, runDir, opts)
		if err != nil {
			return fail(err)
		}
		if err := execStep(rm, "extract", bin(opts, "pullparq"), argv, env); err != nil {
			_ = attachStepManifest(extractManifestPath, "extract", rm)
			return fail(err)
		}
		if extractM, err = loadExtractManifest(extractManifestPath, rm); err != nil {
			return fail(err)
		}
		// Drift detection: run evidence vs contract declaration.
		if err := driftCheck(c, extractM); err != nil {
			return fail(err)
		}
		// History-scoped DQ.
		if res, err := historyDQ(c, extractM, latestLink); err != nil {
			rm.DQ = append(rm.DQ, res...)
			return fail(err)
		} else {
			rm.DQ = append(rm.DQ, res...)
		}
	}

	// ── transfer step ─────────────────────────────────────────────
	if flow == contract.FlowExtractTransferIngest || flow == contract.FlowTransferIngest {
		src := c.Source.Path // transfer-ingest: pre-existing files
		if extractM != nil {
			src = extractM.Output.Path
		}
		transferManifestPath := filepath.Join(runDir, "manifest_"+runID+".json")
		argv, env, err := transferArgv(c, src, runDir, runID)
		if err != nil {
			return fail(err)
		}
		if err := execStep(rm, "transfer", bin(opts, "cloudcopy"), argv, env); err != nil {
			_ = attachStepManifest(transferManifestPath, "transfer", rm)
			return fail(err)
		}
		if err := attachStepManifest(transferManifestPath, "transfer", rm); err != nil {
			return fail(err)
		}
	}

	// ── ingest step ───────────────────────────────────────────────
	ingestManifestPath := filepath.Join(runDir, "ingest.manifest.json")
	inputManifest := extractManifestPath
	if extractM == nil {
		// Transfer-ingest and ingest-only have no extract step. V1 requires
		// one for schema verification — files kind carries it alongside.
		alt := c.Source.Path + ".manifest.json"
		if _, err := os.Stat(alt); err == nil {
			inputManifest = alt
		} else {
			return fail(fmt.Errorf("flow %s requires a manifest next to source files (%s)", flow, alt))
		}
	}
	argv, env, err := ingestArgv(c, inputManifest, ingestManifestPath)
	if err != nil {
		return fail(err)
	}
	if err := execStep(rm, "ingest", bin(opts, "pushparq"), argv, env); err != nil {
		_ = attachStepManifest(ingestManifestPath, "ingest", rm)
		return fail(err)
	}
	if err := attachStepManifest(ingestManifestPath, "ingest", rm); err != nil {
		return fail(err)
	}

	// ── success: run manifest + latest link ───────────────────────
	rm.Outcome = "succeeded"
	if err := writeRunManifest(rm, runDir); err != nil {
		return err
	}
	if err := writeGovernanceBundle(c, rm, opts, runDir); err != nil {
		return err
	}
	_ = os.Remove(latestLink)
	if err := os.Symlink(filepath.Join("runs", ts), latestLink); err != nil {
		// non-fatal (e.g. filesystems without symlinks): record a pointer file
		_ = os.WriteFile(latestLink, []byte(filepath.Join("runs", ts)+"\n"), 0o644)
	}
	fmt.Printf("parq: run succeeded — %s\n", runDir)
	return nil
}

// ── argv builders ─────────────────────────────────────────────────────

func extractArgv(c *contract.Contract, manifestOut, runDir string, opts Options) ([]string, []string, error) {
	dsn, err := contract.ResolveRef(c.Source.DSNRef)
	if err != nil {
		return nil, nil, err
	}
	// DSN passes via env: pullparq expands ${PARQ_DSN} itself — never argv.
	env := []string{"PARQ_DSN=" + dsn}
	out := filepath.Join(runDir, "extract.parquet")
	if c.Extract.Parallel > 1 {
		out = filepath.Join(runDir, "extract") // directory in parallel mode
	}
	var argv []string
	switch c.Source.Kind {
	case "sql":
		argv = []string{"sql", "-driver", c.Source.Engine, "-dsn", "${PARQ_DSN}", "-out", out}
		if c.Source.Query != "" {
			argv = append(argv, "-query", c.Source.Query)
		} else {
			argv = append(argv, "-from-table", c.Source.Table)
		}
		if c.Extract.Parallel > 1 {
			argv = append(argv, "-parallel", strconv.Itoa(c.Extract.Parallel),
				"-partition-column", c.Extract.PartitionColumn)
		}
		if c.Extract.WatermarkColumn != "" {
			argv = append(argv, "-watermark-column", c.Extract.WatermarkColumn)
			if opts.Incremental {
				prev, err := latestExtractManifest(filepath.Dir(filepath.Dir(runDir)))
				if err != nil {
					return nil, nil, fmt.Errorf("incremental: %w", err)
				}
				argv = append(argv, "-since-manifest", prev)
			}
		}
	case "snapshot":
		argv = []string{"snapshot", "-driver", c.Source.Engine, "-dsn", "${PARQ_DSN}", "-out", out}
		if c.Source.Query != "" {
			argv = append(argv, "-query", c.Source.Query)
		} else {
			argv = append(argv, "-from-table", c.Source.Table)
		}
	case "unload":
		argv = []string{"unload", "-loadcard", c.Source.Loadcard, "-data", c.Source.Data,
			"-out", out, "-code-page", c.Source.CodePage}
	default:
		return nil, nil, fmt.Errorf("flow requires extract but source.kind is %s", c.Source.Kind)
	}
	argv = append(argv, "-table", c.Name, "-manifest", manifestOut)
	return argv, env, nil
}

// transferArgv builds the cloudcopy invocation.
// SEAM: cloudcopy flag spellings — true these up against `cloudcopy
// --help`; kept in one place deliberately.
func transferArgv(c *contract.Contract, src, runDir, runID string) ([]string, []string, error) {
	t := c.Transfer
	argv := []string{
		"--provider", t.Provider,
		"--bucket", t.Bucket,
		"--dest-path", t.DestPath,
		"--source", src,
		"--log-dir", runDir,
		"--job-id", runID,
	}
	if t.Backend != "" {
		argv = append(argv, "--backend", t.Backend)
	}
	// auth_ref vault: paths pass through to cloudcopy's native Vault
	// resolution; env:/file: refs resolve here into cloudcopy's env.
	var env []string
	if strings.HasPrefix(t.AuthRef, "vault:") {
		argv = append(argv, "--vault-secret-path", strings.TrimPrefix(t.AuthRef, "vault:"))
	} else if t.AuthRef != "" {
		v, err := contract.ResolveRef(t.AuthRef)
		if err != nil {
			return nil, nil, err
		}
		env = append(env, "CLOUDCOPY_AUTH="+v)
	}
	return argv, env, nil
}

func ingestArgv(c *contract.Contract, inputManifest, manifestOut string) ([]string, []string, error) {
	props, err := contract.ResolveRef(c.Destination.Catalog.PropsRef)
	if err != nil && c.Destination.Catalog.PropsRef != "" {
		return nil, nil, err
	}
	env := []string{}
	common := []string{
		"-table-format", c.Destination.Format,
		"-catalog-provider", c.Destination.Catalog.Provider,
		"-catalog-uri", c.Destination.Catalog.URI,
		"-table", c.Destination.Table,
		"-input-manifest", inputManifest,
		"-ingest-manifest", manifestOut,
	}
	if props != "" {
		env = append(env, "PUSHPARQ_CATALOG_PROPS="+props)
	}
	var argv []string
	switch c.Destination.Load.Mode {
	case "append":
		if c.Destination.LandedPrefix == "" {
			return nil, nil, fmt.Errorf("load mode append requires destination.landed_prefix (until pushparq append -local lands)")
		}
		argv = append([]string{"append", "-object-prefix", c.Destination.LandedPrefix}, common...)
	case "upsert":
		argv = append([]string{"upsert", "-key", strings.Join(c.Destination.Load.Keys, ",")}, common...)
	case "scd2":
		return nil, nil, fmt.Errorf("load mode scd2: pushparq scd2 mode is designed but not yet built (enhancement list)")
	}
	return argv, env, nil
}

// ── execution ─────────────────────────────────────────────────────────

func bin(opts Options, name string) string {
	if opts.BinDir == "" {
		return name
	}
	return filepath.Join(opts.BinDir, name)
}

func execStep(rm *runManifest, name, binPath string, argv, extraEnv []string) error {
	rec := stepRecord{Name: name, Argv: append([]string{binPath}, argv...),
		StartedAt: time.Now().UTC().Format(time.RFC3339)}
	cmd := exec.Command(binPath, argv...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), extraEnv...)
	err := cmd.Run()
	rec.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			rec.ExitCode = ee.ExitCode()
		} else {
			rec.ExitCode = -1
		}
		rm.Steps = append(rm.Steps, rec)
		return fmt.Errorf("step %s: %w", name, err)
	}
	rm.Steps = append(rm.Steps, rec)
	return nil
}

func loadExtractManifest(path string, rm *runManifest) (*extractManifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("extract manifest missing: %w", err)
	}
	var m extractManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse extract manifest: %w", err)
	}
	if err := attachStepManifest(path, "extract", rm); err != nil {
		return nil, err
	}
	return &m, nil
}

func attachStepManifest(path, stepName string, rm *runManifest) error {
	digest, err := fileSHA256(path)
	if err != nil {
		return fmt.Errorf("%s manifest missing: %w", stepName, err)
	}
	for i := range rm.Steps {
		if rm.Steps[i].Name == stepName {
			rm.Steps[i].ManifestPath = path
			rm.Steps[i].ManifestSHA = digest
			return nil
		}
	}
	return fmt.Errorf("%s step record missing", stepName)
}

// ── drift + history DQ ────────────────────────────────────────────────

func driftCheck(c *contract.Contract, m *extractManifest) error {
	switch c.Policy.SchemaCheck {
	case "fingerprint":
		if m.Schema.Fingerprint != c.Fingerprint() {
			return fmt.Errorf("SCHEMA DRIFT: run fingerprint %s != contract %s\n%s",
				m.Schema.Fingerprint, c.Fingerprint(), fieldDiff(c, m))
		}
	case "names":
		want := c.NameSet()
		var extra []string
		got := map[string]bool{}
		for _, f := range m.Schema.Fields {
			u := strings.ToUpper(f.Name)
			got[u] = true
			if !want[u] {
				extra = append(extra, f.Name)
			}
		}
		var missing []string
		for n := range want {
			if !got[n] {
				missing = append(missing, n)
			}
		}
		if len(extra)+len(missing) > 0 {
			return fmt.Errorf("SCHEMA DRIFT (names): new columns %v, missing columns %v", extra, missing)
		}
	}
	return nil
}

func fieldDiff(c *contract.Contract, m *extractManifest) string {
	cf := map[string]contract.Field{}
	for _, f := range c.Schema.Fields {
		cf[strings.ToUpper(f.Name)] = f
	}
	var b strings.Builder
	seen := map[string]bool{}
	for _, f := range m.Schema.Fields {
		u := strings.ToUpper(f.Name)
		seen[u] = true
		if want, ok := cf[u]; !ok {
			fmt.Fprintf(&b, "  + %s %s nullable=%t (new in source)\n", f.Name, f.Type, f.Nullable)
		} else if want.Type != f.Type || want.Nullable != f.Nullable {
			fmt.Fprintf(&b, "  ~ %s: contract(%s,%t) run(%s,%t)\n", f.Name, want.Type, want.Nullable, f.Type, f.Nullable)
		}
	}
	for u, f := range cf {
		if !seen[u] {
			fmt.Fprintf(&b, "  - %s %s (in contract, absent from source)\n", f.Name, f.Type)
		}
	}
	return b.String()
}

func historyDQ(c *contract.Contract, m *extractManifest, latestLink string) ([]dqResult, error) {
	var out []dqResult
	for _, r := range c.DQ.Rules {
		if r.Check != "row_count_delta_pct_max" {
			continue // batch-tier rules run inside pushparq
		}
		prevPath, err := latestExtractManifest(filepath.Dir(latestLink))
		if err != nil {
			out = append(out, dqResult{Check: r.Check, Verdict: "pass", Detail: "no prior run"})
			continue
		}
		b, err := os.ReadFile(prevPath)
		if err != nil {
			out = append(out, dqResult{Check: r.Check, Verdict: "pass", Detail: "prior manifest unreadable"})
			continue
		}
		var prev extractManifest
		if json.Unmarshal(b, &prev) != nil || prev.Output.Rows == 0 {
			out = append(out, dqResult{Check: r.Check, Verdict: "pass", Detail: "no prior row count"})
			continue
		}
		deltaPct := 100.0 * float64(abs(m.Output.Rows-prev.Output.Rows)) / float64(prev.Output.Rows)
		if r.Value != nil && deltaPct > *r.Value {
			res := dqResult{Check: r.Check, Verdict: "fail",
				Detail: fmt.Sprintf("rows %d vs prior %d: delta %.1f%% > %.1f%%", m.Output.Rows, prev.Output.Rows, deltaPct, *r.Value)}
			if r.OnFail == "warn" {
				res.Verdict = "warn"
				out = append(out, res)
				continue
			}
			out = append(out, res)
			return out, fmt.Errorf("DQ %s failed: %s", r.Check, res.Detail)
		}
		out = append(out, dqResult{Check: r.Check, Verdict: "pass",
			Detail: fmt.Sprintf("delta %.1f%%", deltaPct)})
	}
	return out, nil
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// latestExtractManifest resolves state/<name>/latest → its run dir's
// extract manifest.
func latestExtractManifest(contractStateDir string) (string, error) {
	link := filepath.Join(contractStateDir, "latest")
	target, err := os.Readlink(link)
	if err != nil {
		// pointer-file fallback
		b, ferr := os.ReadFile(link)
		if ferr != nil {
			return "", fmt.Errorf("no previous run (latest missing)")
		}
		target = strings.TrimSpace(string(b))
	}
	p := filepath.Join(contractStateDir, target, "extract.manifest.json")
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("previous run has no extract manifest")
	}
	return p, nil
}

// ── run manifest ──────────────────────────────────────────────────────

func writeRunManifest(rm *runManifest, runDir string) error {
	rm.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	rm.SelfSHA256 = ""
	pre, err := json.MarshalIndent(rm, "", "  ")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(pre)
	rm.SelfSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	final, err := json.MarshalIndent(rm, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(runDir, "run.json"), append(final, '\n'), 0o644)
}

func writeGovernanceBundle(c *contract.Contract, rm *runManifest, opts Options, runDir string) error {
	if opts.Raaga == nil {
		return nil
	}
	path := opts.EvidenceOut
	if path == "" {
		path = filepath.Join(runDir, "raaga-evidence.json")
	}
	steps := make([]governance.Step, 0, len(rm.Steps))
	for _, step := range rm.Steps {
		steps = append(steps, governance.Step{
			Name: step.Name, ExitCode: step.ExitCode,
			CompletedAt: step.CompletedAt, ManifestPath: step.ManifestPath,
		})
	}
	return governance.Write(path, opts.Raaga, governance.Run{
		NativeRunID: rm.NativeRunID, OpenLineageRunID: rm.OpenLineageRunID,
		JobName: c.Name, Outcome: rm.Outcome,
		StartedAt: rm.StartedAt, CompletedAt: rm.CompletedAt,
		SchemaFingerprint: rm.Fingerprint,
		RunManifestPath:   filepath.Join(runDir, "run.json"), Steps: steps,
		Inputs:  []governance.LineageDataset{lineageDataset(sourceLineageRef(c), c.Schema.Fields)},
		Outputs: []governance.LineageDataset{lineageDataset(destinationLineageRef(c), c.Schema.Fields)},
	})
}

func sourceLineageRef(c *contract.Contract) contract.LineageRef {
	if c.Source.Lineage.Namespace != "" {
		return c.Source.Lineage
	}
	switch c.Source.Kind {
	case "sql", "snapshot":
		name := c.Source.Table
		if name == "" {
			sum := sha256.Sum256([]byte(c.Source.Query))
			name = "query/" + hex.EncodeToString(sum[:12])
		}
		sourceID := sha256.Sum256([]byte(c.Source.DSNRef))
		return contract.LineageRef{
			Namespace: "urn:xogta:source:" + c.Source.Engine + ":" + hex.EncodeToString(sourceID[:12]),
			Name:      name,
		}
	case "unload":
		return fileLineageRef(c.Source.Data)
	default:
		return fileLineageRef(c.Source.Path)
	}
}

func destinationLineageRef(c *contract.Contract) contract.LineageRef {
	if c.Destination.Lineage.Namespace != "" {
		return c.Destination.Lineage
	}
	return contract.LineageRef{Namespace: c.Destination.Catalog.URI, Name: c.Destination.Table}
}

func fileLineageRef(path string) contract.LineageRef {
	absolute, err := filepath.Abs(path)
	if err != nil {
		absolute = path
	}
	return contract.LineageRef{
		Namespace: "file://" + filepath.ToSlash(filepath.Dir(absolute)),
		Name:      filepath.Base(absolute),
	}
}

func lineageDataset(ref contract.LineageRef, fields []contract.Field) governance.LineageDataset {
	lineageFields := make([]governance.LineageField, 0, len(fields))
	for _, field := range fields {
		lineageFields = append(lineageFields, governance.LineageField{Name: field.Name, Type: field.Type})
	}
	return governance.LineageDataset{Namespace: ref.Namespace, Name: ref.Name, Fields: lineageFields}
}

func newUUID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}

func fileSHA256(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

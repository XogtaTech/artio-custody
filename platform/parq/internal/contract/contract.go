// Package contract defines the per-JOB pipeline contract: source, schema,
// load semantics, DQ rules, policy. Contracts are YAML files in git;
// everything needed during every runtime lives here, per-run outcomes
// live in manifests.
package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Field struct {
	Name     string `yaml:"name" json:"name"`
	Type     string `yaml:"type" json:"type"`
	Nullable bool   `yaml:"nullable" json:"nullable"`
}

type LineageRef struct {
	Namespace string `yaml:"namespace" json:"namespace"`
	Name      string `yaml:"name" json:"name"`
}

type Source struct {
	Kind     string     `yaml:"kind"`   // sql | snapshot | unload | files
	Engine   string     `yaml:"engine"` // sql/snapshot kinds
	DSNRef   string     `yaml:"dsn_ref"`
	Table    string     `yaml:"table"`
	Query    string     `yaml:"query"`
	Loadcard string     `yaml:"loadcard"`  // unload kind
	Data     string     `yaml:"data"`      // unload kind
	CodePage string     `yaml:"code_page"` // unload kind
	Path     string     `yaml:"path"`      // files kind
	Lineage  LineageRef `yaml:"lineage"`
}

type Extract struct {
	Parallel        int    `yaml:"parallel"`
	PartitionColumn string `yaml:"partition_column"`
	WatermarkColumn string `yaml:"watermark_column"`
}

type Transfer struct {
	Provider string `yaml:"provider"`
	Bucket   string `yaml:"bucket"`
	DestPath string `yaml:"dest_path"`
	Backend  string `yaml:"backend"`
	AuthRef  string `yaml:"auth_ref"`
}

type SCD2 struct {
	EffectiveFrom     string   `yaml:"effective_from"`
	EffectiveToColumn string   `yaml:"effective_to_column"`
	CurrentFlagColumn string   `yaml:"current_flag_column"`
	EndOfTime         string   `yaml:"end_of_time"`
	TrackColumns      []string `yaml:"track_columns"`
}

type LoadSpec struct {
	Mode string   `yaml:"mode"` // append | upsert | scd2
	Keys []string `yaml:"keys"`
	SCD2 *SCD2    `yaml:"scd2"`
}

type Catalog struct {
	Provider string `yaml:"provider"`
	Type     string `yaml:"type"` // deprecated alias for provider
	URI      string `yaml:"uri"`
	PropsRef string `yaml:"props_ref"`
}

type Destination struct {
	Format       string     `yaml:"format"`
	Catalog      Catalog    `yaml:"catalog"`
	Table        string     `yaml:"table"`
	Load         LoadSpec   `yaml:"load"`
	LandedPrefix string     `yaml:"landed_prefix"`
	Lineage      LineageRef `yaml:"lineage"`
}

type Policy struct {
	SchemaCheck string `yaml:"schema_check"` // fingerprint | names
	OnDrift     string `yaml:"on_drift"`     // fail (v1)
}

type Rule struct {
	Check   string   `yaml:"check"`
	Column  string   `yaml:"column"`
	Columns []string `yaml:"columns"`
	Values  []string `yaml:"values"`
	Pattern string   `yaml:"pattern"`
	Min     *float64 `yaml:"min"`
	Max     *float64 `yaml:"max"`
	Value   *float64 `yaml:"value"`
	Scope   string   `yaml:"scope"`
	OnFail  string   `yaml:"on_fail"` // fail | warn
}

type DQ struct {
	Rules []Rule `yaml:"rules"`
}

type RunSpec struct {
	Flow string `yaml:"flow"`
}

const (
	FlowExtractIngest         = "extract-ingest"
	FlowExtractTransferIngest = "extract-transfer-ingest"
	FlowTransferIngest        = "transfer-ingest"
	FlowIngestOnly            = "ingest-only"
)

type Schema struct {
	Fields []Field `yaml:"fields"`
}

type Contract struct {
	Version     int               `yaml:"contract"`
	Name        string            `yaml:"name"`
	Labels      map[string]string `yaml:"labels"`
	Source      Source            `yaml:"source"`
	Extract     Extract           `yaml:"extract"`
	Schema      Schema            `yaml:"schema"`
	Transfer    *Transfer         `yaml:"transfer"`
	Destination Destination       `yaml:"destination"`
	Policy      Policy            `yaml:"policy"`
	DQ          DQ                `yaml:"dq"`
	Run         RunSpec           `yaml:"run"`
}

// Load reads, defaults, and validates a contract file.
func Load(path string) (*Contract, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Contract
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse contract %s: %w", path, err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("contract %s: %w", path, err)
	}
	return &c, nil
}

func (c *Contract) applyDefaults() {
	if c.Policy.SchemaCheck == "" {
		c.Policy.SchemaCheck = "fingerprint"
	}
	if c.Policy.OnDrift == "" {
		c.Policy.OnDrift = "fail"
	}
	if c.Destination.Load.Mode == "" {
		c.Destination.Load.Mode = "append"
	}
	if c.Source.CodePage == "" && c.Source.Kind == "unload" {
		c.Source.CodePage = "cp037"
	}
	if c.Destination.Format == "" {
		c.Destination.Format = "iceberg"
	}
	if c.Destination.Catalog.Provider == "" {
		c.Destination.Catalog.Provider = c.Destination.Catalog.Type
	}
	if c.Destination.Catalog.Provider == "" {
		c.Destination.Catalog.Provider = "rest"
	}
	if c.Destination.Catalog.Type == "" {
		c.Destination.Catalog.Type = c.Destination.Catalog.Provider
	}
	for i := range c.DQ.Rules {
		if c.DQ.Rules[i].OnFail == "" {
			c.DQ.Rules[i].OnFail = "fail"
		}
	}
	if s := c.Destination.Load.SCD2; s != nil {
		if s.EffectiveToColumn == "" {
			s.EffectiveToColumn = "EFFECTIVE_TO"
		}
		if s.EndOfTime == "" {
			s.EndOfTime = "9999-12-31T00:00:00"
		}
	}
}

var validChecks = map[string]bool{
	"not_null": true, "accepted_range": true, "accepted_values": true,
	"matches_pattern": true, "max_length": true,
	"unique": true, "row_count_min": true, "row_count_delta_pct_max": true,
}

// AggregateChecks is the closed aggregate tier.
var AggregateChecks = map[string]bool{
	"unique": true, "row_count_min": true, "row_count_delta_pct_max": true,
}

func (c *Contract) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("contract: %d unsupported (want 1)", c.Version)
	}
	if c.Name == "" {
		return fmt.Errorf("name is required")
	}
	if err := validateLineageRef("source.lineage", c.Source.Lineage); err != nil {
		return err
	}
	if err := validateLineageRef("destination.lineage", c.Destination.Lineage); err != nil {
		return err
	}
	switch c.Source.Kind {
	case "sql", "snapshot":
		if c.Source.Engine == "" || c.Source.DSNRef == "" {
			return fmt.Errorf("source kind %s requires engine and dsn_ref", c.Source.Kind)
		}
		if (c.Source.Table == "") == (c.Source.Query == "") {
			return fmt.Errorf("source requires exactly one of table or query")
		}
	case "unload":
		if c.Source.Loadcard == "" || c.Source.Data == "" {
			return fmt.Errorf("source kind unload requires loadcard and data")
		}
	case "files":
		if c.Source.Path == "" {
			return fmt.Errorf("source kind files requires path")
		}
	default:
		return fmt.Errorf("source.kind %q invalid (sql|snapshot|unload|files)", c.Source.Kind)
	}
	if len(c.Schema.Fields) == 0 {
		return fmt.Errorf("schema.fields is required (scaffold generates it)")
	}
	if c.Destination.Table == "" || c.Destination.Catalog.URI == "" {
		return fmt.Errorf("destination requires catalog.uri and table")
	}
	if c.Destination.Catalog.Type != "" && c.Destination.Catalog.Provider != "" &&
		c.Destination.Catalog.Type != c.Destination.Catalog.Provider {
		return fmt.Errorf("destination.catalog.type and provider conflict")
	}
	switch c.Destination.Format {
	case "iceberg":
		switch c.Destination.Catalog.Provider {
		case "rest", "polaris", "unity", "glue", "sql", "hive":
		default:
			return fmt.Errorf("catalog provider %q does not support iceberg", c.Destination.Catalog.Provider)
		}
	case "delta":
		switch c.Destination.Catalog.Provider {
		case "path", "unity":
		default:
			return fmt.Errorf("catalog provider %q does not support delta", c.Destination.Catalog.Provider)
		}
	default:
		return fmt.Errorf("destination.format %q invalid (iceberg|delta)", c.Destination.Format)
	}
	switch m := c.Destination.Load.Mode; m {
	case "append":
	case "upsert":
		if len(c.Destination.Load.Keys) == 0 {
			return fmt.Errorf("load mode upsert requires keys")
		}
	case "scd2":
		if len(c.Destination.Load.Keys) == 0 {
			return fmt.Errorf("load mode scd2 requires keys")
		}
		if c.Destination.Load.SCD2 == nil || c.Destination.Load.SCD2.EffectiveFrom == "" {
			return fmt.Errorf("load mode scd2 requires scd2.effective_from")
		}
	default:
		return fmt.Errorf("load.mode %q invalid (append|upsert|scd2)", m)
	}
	if c.Destination.Format == "delta" && c.Destination.Load.Mode != "append" {
		return fmt.Errorf("delta currently supports append load mode only")
	}
	switch c.Policy.SchemaCheck {
	case "fingerprint", "names":
	default:
		return fmt.Errorf("policy.schema_check %q invalid (fingerprint|names)", c.Policy.SchemaCheck)
	}
	for i, r := range c.DQ.Rules {
		if !validChecks[r.Check] {
			return fmt.Errorf("dq rule %d: unknown check %q", i, r.Check)
		}
		if r.OnFail != "fail" && r.OnFail != "warn" {
			return fmt.Errorf("dq rule %d: on_fail %q invalid (fail|warn)", i, r.OnFail)
		}
	}
	if f := c.Run.Flow; f != "" {
		switch f {
		case FlowExtractIngest, FlowExtractTransferIngest, FlowTransferIngest, FlowIngestOnly,
			"direct", "ingest":
		default:
			return fmt.Errorf("run.flow %q invalid", f)
		}
	}
	flow := c.Flow()
	if flow == FlowExtractTransferIngest || flow == FlowTransferIngest {
		if c.Transfer == nil {
			return fmt.Errorf("run.flow %s requires transfer configuration", flow)
		}
		if c.Transfer.Provider == "" || c.Transfer.Bucket == "" || c.Transfer.DestPath == "" {
			return fmt.Errorf("transfer requires provider, bucket and dest_path")
		}
	}
	if (flow == FlowTransferIngest || flow == FlowIngestOnly) && c.Source.Kind != "files" {
		return fmt.Errorf("run.flow %s requires source.kind files", flow)
	}
	if (flow == FlowExtractIngest || flow == FlowExtractTransferIngest) && c.Source.Kind == "files" {
		return fmt.Errorf("run.flow %s requires a connected source kind", flow)
	}
	refs := []string{c.Source.DSNRef, c.Destination.Catalog.PropsRef}
	if c.Transfer != nil {
		refs = append(refs, c.Transfer.AuthRef)
	}
	for _, ref := range refs {
		if ref != "" && !strings.HasPrefix(ref, "env:") &&
			!strings.HasPrefix(ref, "file:") && !strings.HasPrefix(ref, "vault:") {
			return fmt.Errorf("ref %q must start with env:, file: or vault:", ref)
		}
	}
	return nil
}

func validateLineageRef(path string, ref LineageRef) error {
	if (ref.Namespace == "") != (ref.Name == "") {
		return fmt.Errorf("%s requires both namespace and name", path)
	}
	return nil
}

// Flow returns the effective flow (explicit or inferred).
func (c *Contract) Flow() string {
	switch c.Run.Flow {
	case "direct":
		return FlowExtractIngest
	case "ingest":
		return FlowIngestOnly
	case FlowExtractIngest, FlowExtractTransferIngest, FlowTransferIngest, FlowIngestOnly:
		return c.Run.Flow
	}
	if c.Source.Kind == "files" {
		if c.Transfer != nil {
			return FlowTransferIngest
		}
		return FlowIngestOnly
	}
	if c.Transfer == nil {
		return FlowExtractIngest
	}
	return FlowExtractTransferIngest
}

// Fingerprint computes the schema fingerprint. VERBATIM port of
// pullparq's manifest.Fingerprint — the two MUST agree byte-for-byte or
// drift detection false-positives: sha256 over json.Marshal of sorted
// [NAME_UPPER, type, "true"/"false"] triples.
func (c *Contract) Fingerprint() string {
	canon := make([][3]string, 0, len(c.Schema.Fields))
	for _, f := range c.Schema.Fields {
		canon = append(canon, [3]string{
			strings.ToUpper(f.Name), f.Type, fmt.Sprintf("%t", f.Nullable),
		})
	}
	sort.Slice(canon, func(i, j int) bool {
		if canon[i][0] != canon[j][0] {
			return canon[i][0] < canon[j][0]
		}
		return canon[i][1] < canon[j][1]
	})
	blob, _ := json.Marshal(canon)
	sum := sha256.Sum256(blob)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NameSet returns upper-cased field names (schema_check: names mode).
func (c *Contract) NameSet() map[string]bool {
	out := make(map[string]bool, len(c.Schema.Fields))
	for _, f := range c.Schema.Fields {
		out[strings.ToUpper(f.Name)] = true
	}
	return out
}

// ResolveRef resolves env:/file: refs to a value. vault: refs are passed
// through to tools that resolve them natively (cloudcopy); resolving them
// here returns an error directing accordingly.
func ResolveRef(ref string) (string, error) {
	switch {
	case ref == "":
		return "", nil
	case strings.HasPrefix(ref, "env:"):
		v := os.Getenv(strings.TrimPrefix(ref, "env:"))
		if v == "" {
			return "", fmt.Errorf("ref %s: environment variable empty or unset", ref)
		}
		return v, nil
	case strings.HasPrefix(ref, "file:"):
		b, err := os.ReadFile(strings.TrimPrefix(ref, "file:"))
		if err != nil {
			return "", fmt.Errorf("ref %s: %w", ref, err)
		}
		return strings.TrimSpace(string(b)), nil
	case strings.HasPrefix(ref, "vault:"):
		return "", fmt.Errorf("ref %s: vault refs are resolved by the invoked tool, not parq", ref)
	default:
		return "", fmt.Errorf("ref %q: unknown scheme", ref)
	}
}

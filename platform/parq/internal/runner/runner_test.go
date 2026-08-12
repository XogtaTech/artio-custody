package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/xogtatech/parq/internal/contract"
	"github.com/xogtatech/parq/internal/governance"
)

func TestRequestedFlowMatrix(t *testing.T) {
	tests := []struct {
		name      string
		flow      string
		wantSteps []string
	}{
		{name: "extract transfer ingest", flow: contract.FlowExtractTransferIngest, wantSteps: []string{"extract", "transfer", "ingest"}},
		{name: "transfer ingest", flow: contract.FlowTransferIngest, wantSteps: []string{"transfer", "ingest"}},
		{name: "ingest only", flow: contract.FlowIngestOnly, wantSteps: []string{"ingest"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runRequestedFlow(t, test.flow, test.wantSteps)
		})
	}
}

func TestIngestArgvCarriesFormatAndCatalogProvider(t *testing.T) {
	t.Setenv("CATALOG_PROPS", "warehouse=analytics")
	c := testContract(contract.FlowIngestOnly, "/land/input.parquet")
	c.Destination.Format = "iceberg"
	c.Destination.Catalog = contract.Catalog{
		Provider: "polaris", Type: "polaris", URI: "https://polaris.example/api/catalog",
		PropsRef: "env:CATALOG_PROPS",
	}

	argv, env, err := ingestArgv(c, "/run/input.manifest.json", "/run/ingest.manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	for flag, want := range map[string]string{
		"-table-format": "iceberg", "-catalog-provider": "polaris",
		"-catalog-uri": "https://polaris.example/api/catalog",
	} {
		if got := flagValue(argv, flag); got != want {
			t.Fatalf("%s=%q, want %q; argv=%v", flag, got, want, argv)
		}
	}
	if got := flagValue(argv, "-catalog-props"); got != "" {
		t.Fatalf("catalog properties leaked into argv: %v", argv)
	}
	if !reflect.DeepEqual(env, []string{"PUSHPARQ_CATALOG_PROPS=warehouse=analytics"}) {
		t.Fatalf("catalog environment=%v", env)
	}
}

func TestIngestArgvCarriesDeltaPathProvider(t *testing.T) {
	c := testContract(contract.FlowIngestOnly, "/table/part.parquet")
	c.Destination.Format = "delta"
	c.Destination.Catalog = contract.Catalog{Provider: "path", Type: "path", URI: "/table"}
	c.Destination.LandedPrefix = "/table/data"

	argv, _, err := ingestArgv(c, "/run/input.manifest.json", "/run/ingest.manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValue(argv, "-table-format"); got != "delta" {
		t.Fatalf("table format=%q, want delta", got)
	}
	if got := flagValue(argv, "-catalog-provider"); got != "path" {
		t.Fatalf("catalog provider=%q, want path", got)
	}
}

func runRequestedFlow(t *testing.T, flow string, wantSteps []string) {
	t.Helper()
	tempDir := t.TempDir()
	binDir := filepath.Join(tempDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	installFakeTools(t, binDir)

	inputPath := filepath.Join(tempDir, "input.parquet")
	if err := os.WriteFile(inputPath, []byte("parquet"), 0o640); err != nil {
		t.Fatal(err)
	}
	c := testContract(flow, inputPath)
	fingerprint := c.Fingerprint()
	writeExtractManifest(t, inputPath+".manifest.json", inputPath, fingerprint)
	t.Setenv("TEST_PARQ_FINGERPRINT", fingerprint)
	t.Setenv("TEST_PARQ_BINARY", os.Args[0])
	t.Setenv("TEST_DSN", "driver-secret")

	contractPath := filepath.Join(tempDir, "contract.yaml")
	if err := os.WriteFile(contractPath, []byte("contract: 1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	evidencePath := filepath.Join(tempDir, "raaga-evidence.json")
	err := Run(c, contractPath, Options{
		StateDir: filepath.Join(tempDir, "state"), BinDir: binDir,
		Raaga: &governance.Context{
			TenantID: "xogta", ProjectID: "finance", DatasetID: "raw.customer",
			CorrelationID: "correlation-1", EnvironmentID: "onprem-prod",
			IdentityAuditHandle: "sha256:identity", ComponentVersion: "0.1.0",
			DefinitionVersion: "git:abc123",
		},
		EvidenceOut: evidencePath,
	})
	if err != nil {
		t.Fatalf("run %s: %v", flow, err)
	}

	var bundle governance.Bundle
	data, err := os.ReadFile(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatal(err)
	}
	var gotSteps []string
	for _, event := range bundle.EvidenceEvents {
		gotSteps = append(gotSteps, strings.ToLower(event.OperationType))
		if event.Status != "SUCCEEDED" {
			t.Fatalf("event %s status = %s", event.EventID, event.Status)
		}
	}
	if !reflect.DeepEqual(gotSteps, wantSteps) {
		t.Fatalf("steps = %v, want %v", gotSteps, wantSteps)
	}
	if len(bundle.DatasetVersions) != 1 {
		t.Fatalf("dataset versions = %d, want 1", len(bundle.DatasetVersions))
	}
	if len(bundle.OpenLineageEvents) != 2 {
		t.Fatalf("OpenLineage events = %d, want START and COMPLETE", len(bundle.OpenLineageEvents))
	}
	start, complete := bundle.OpenLineageEvents[0], bundle.OpenLineageEvents[1]
	if start.EventType != "START" || complete.EventType != "COMPLETE" {
		t.Fatalf("OpenLineage event types = %s, %s", start.EventType, complete.EventType)
	}
	if start.Run.RunID != complete.Run.RunID || !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(start.Run.RunID) {
		t.Fatalf("invalid or unstable OpenLineage run ID %q / %q", start.Run.RunID, complete.Run.RunID)
	}
	if start.SchemaURL != governance.OpenLineageSchemaURL || start.Job.Name != c.Name || start.Job.Namespace != "urn:xogta:job:xogta:finance" {
		t.Fatalf("OpenLineage job = %+v schema=%q", start.Job, start.SchemaURL)
	}
	if len(start.Inputs) != 1 || len(start.Outputs) != 1 {
		t.Fatalf("OpenLineage datasets inputs=%d outputs=%d", len(start.Inputs), len(start.Outputs))
	}
	if start.Outputs[0].Namespace != c.Destination.Catalog.URI || start.Outputs[0].Name != c.Destination.Table {
		t.Fatalf("OpenLineage output = %+v", start.Outputs[0])
	}
	fields := start.Outputs[0].Facets.Schema.Fields
	if len(fields) != 1 || fields[0].Name != "CUSTOMER_ID" || fields[0].Type != "integer" {
		t.Fatalf("OpenLineage schema fields = %+v", fields)
	}
}

func testContract(flow, inputPath string) *contract.Contract {
	source := contract.Source{Kind: "files", Path: inputPath}
	if flow == contract.FlowExtractTransferIngest {
		source = contract.Source{Kind: "sql", Engine: "db2", DSNRef: "env:TEST_DSN", Table: "CUSTOMER"}
	}
	var transfer *contract.Transfer
	if flow != contract.FlowIngestOnly {
		transfer = &contract.Transfer{Provider: "aws", Bucket: "landing", DestPath: "customer"}
	}
	return &contract.Contract{
		Version: 1, Name: "customer", Source: source, Transfer: transfer,
		Schema: contract.Schema{Fields: []contract.Field{{Name: "CUSTOMER_ID", Type: "integer", Nullable: false}}},
		Destination: contract.Destination{
			Format:  "iceberg",
			Catalog: contract.Catalog{Provider: "rest", Type: "rest", URI: "https://catalog.example"},
			Table:   "raw.customer", LandedPrefix: "s3://landing/customer",
			Load: contract.LoadSpec{Mode: "append"},
		},
		Policy: contract.Policy{SchemaCheck: "fingerprint", OnDrift: "fail"},
		Run:    contract.RunSpec{Flow: flow},
	}
}

func installFakeTools(t *testing.T, binDir string) {
	t.Helper()
	for _, tool := range []string{"pullparq", "cloudcopy", "pushparq"} {
		path := filepath.Join(binDir, tool)
		script := fmt.Sprintf("#!/bin/sh\nTEST_PARQ_TOOL=%s exec \"$TEST_PARQ_BINARY\" -test.run=TestToolProcess -- \"$@\"\n", tool)
		if err := os.WriteFile(path, []byte(script), 0o750); err != nil {
			t.Fatal(err)
		}
	}
}

func TestToolProcess(t *testing.T) {
	tool := os.Getenv("TEST_PARQ_TOOL")
	if tool == "" {
		return
	}
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	if len(args) > 0 {
		args = args[1:]
	}
	switch tool {
	case "pullparq":
		output := flagValue(args, "-out")
		if err := os.WriteFile(output, []byte("parquet"), 0o640); err != nil {
			t.Fatal(err)
		}
		writeExtractManifest(t, flagValue(args, "-manifest"), output, os.Getenv("TEST_PARQ_FINGERPRINT"))
	case "cloudcopy":
		path := filepath.Join(flagValue(args, "--log-dir"), "manifest_"+flagValue(args, "--job-id")+".json")
		if err := os.WriteFile(path, []byte("{}\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	case "pushparq":
		if err := os.WriteFile(flagValue(args, "-ingest-manifest"), []byte("{}\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown fake tool %q", tool)
	}
	os.Exit(0)
}

func flagValue(args []string, name string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}

func writeExtractManifest(t *testing.T, path, output, fingerprint string) {
	t.Helper()
	manifest := map[string]any{
		"output": map[string]any{"path": output, "rows": 1},
		"schema": map[string]any{
			"fields":      []map[string]any{{"name": "CUSTOMER_ID", "type": "integer", "nullable": false}},
			"fingerprint": fingerprint,
		},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o640); err != nil {
		t.Fatal(err)
	}
}

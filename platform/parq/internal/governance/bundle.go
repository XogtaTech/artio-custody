package governance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	BundleSchemaVersion          = "1.1.0"
	OpenLineageSchemaURL         = "https://openlineage.io/spec/2-0-2/OpenLineage.json"
	OpenLineageSchemaFacetURL    = "https://openlineage.io/spec/facets/1-1-1/SchemaDatasetFacet.json"
	openLineageProducerNamespace = "https://xogtatech.com/openlineage/parq/"
)

type Context struct {
	TenantID            string `json:"tenant_id"`
	ProjectID           string `json:"project_id"`
	DatasetID           string `json:"dataset_id"`
	CorrelationID       string `json:"correlation_id"`
	CausationID         string `json:"causation_id,omitempty"`
	TraceID             string `json:"trace_id,omitempty"`
	EnvironmentID       string `json:"environment_id"`
	IdentityAuditHandle string `json:"identity_audit_handle"`
	ComponentVersion    string `json:"component_version"`
	DefinitionVersion   string `json:"definition_version"`
	RetentionClass      string `json:"retention_class,omitempty"`
	Classification      string `json:"classification,omitempty"`
}

func LoadContext(path string) (*Context, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Raaga context: %w", err)
	}
	var context Context
	if err := json.Unmarshal(data, &context); err != nil {
		return nil, fmt.Errorf("parse Raaga context: %w", err)
	}
	if err := context.Validate(); err != nil {
		return nil, err
	}
	return &context, nil
}

func (context *Context) Validate() error {
	required := map[string]string{
		"tenant_id":             context.TenantID,
		"project_id":            context.ProjectID,
		"dataset_id":            context.DatasetID,
		"correlation_id":        context.CorrelationID,
		"environment_id":        context.EnvironmentID,
		"identity_audit_handle": context.IdentityAuditHandle,
		"component_version":     context.ComponentVersion,
		"definition_version":    context.DefinitionVersion,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("Raaga context requires %s", name)
		}
	}
	if context.RetentionClass == "" {
		context.RetentionClass = "audit-7y"
	}
	if context.Classification == "" {
		context.Classification = "INTERNAL"
	}
	return nil
}

type Step struct {
	Name         string
	ExitCode     int
	CompletedAt  string
	ManifestPath string
}

type Run struct {
	NativeRunID       string
	OpenLineageRunID  string
	JobName           string
	Outcome           string
	StartedAt         string
	CompletedAt       string
	SchemaFingerprint string
	RunManifestPath   string
	Steps             []Step
	Inputs            []LineageDataset
	Outputs           []LineageDataset
}

type LineageDataset struct {
	Namespace string
	Name      string
	Fields    []LineageField
}

type LineageField struct {
	Name string
	Type string
}

type Artifact struct {
	ArtifactID        string `json:"artifact_id"`
	TenantID          string `json:"tenant_id"`
	Kind              string `json:"kind"`
	URI               string `json:"uri"`
	MediaType         string `json:"media_type"`
	DigestAlgorithm   string `json:"digest_algorithm"`
	DigestValue       string `json:"digest_value"`
	ProducerRunID     string `json:"producer_run_id"`
	RetentionClass    string `json:"retention_class"`
	CreatedAt         string `json:"created_at"`
	SizeBytes         int64  `json:"size_bytes"`
	SchemaFingerprint string `json:"schema_fingerprint,omitempty"`
	Classification    string `json:"classification"`
}

type DatasetVersion struct {
	DatasetVersionID  string `json:"dataset_version_id"`
	TenantID          string `json:"tenant_id"`
	ProducerRunID     string `json:"producer_run_id"`
	SchemaFingerprint string `json:"schema_fingerprint"`
	DefinitionVersion string `json:"definition_version"`
	CreatedAt         string `json:"created_at"`
}

type EvidenceEvent struct {
	EventID                   string   `json:"event_id"`
	TenantID                  string   `json:"tenant_id"`
	CorrelationID             string   `json:"correlation_id"`
	CausationID               string   `json:"causation_id,omitempty"`
	TraceID                   string   `json:"trace_id,omitempty"`
	ComponentName             string   `json:"component_name"`
	ComponentVersion          string   `json:"component_version"`
	NativeRunID               string   `json:"native_run_id"`
	EnvironmentID             string   `json:"environment_id"`
	IdentityAuditHandle       string   `json:"identity_audit_handle"`
	OperationType             string   `json:"operation_type"`
	Status                    string   `json:"status"`
	InputArtifactIDs          []string `json:"input_artifact_ids"`
	OutputArtifactIDs         []string `json:"output_artifact_ids"`
	ConsumedDatasetVersionIDs []string `json:"consumed_dataset_version_ids"`
	ProducedDatasetVersionIDs []string `json:"produced_dataset_version_ids"`
	NativeManifestArtifactID  string   `json:"native_manifest_artifact_id,omitempty"`
	ErrorCode                 string   `json:"error_code,omitempty"`
	ErrorCategory             string   `json:"error_category,omitempty"`
	Retryable                 *bool    `json:"retryable,omitempty"`
	OccurredAt                string   `json:"occurred_at"`
}

type OpenLineageRunEvent struct {
	EventTime string               `json:"eventTime"`
	EventType string               `json:"eventType"`
	Run       OpenLineageRun       `json:"run"`
	Job       OpenLineageJob       `json:"job"`
	Inputs    []OpenLineageDataset `json:"inputs"`
	Outputs   []OpenLineageDataset `json:"outputs"`
	Producer  string               `json:"producer"`
	SchemaURL string               `json:"schemaURL"`
}

type OpenLineageRun struct {
	RunID  string                     `json:"runId"`
	Facets map[string]json.RawMessage `json:"facets"`
}

type OpenLineageJob struct {
	Namespace string                     `json:"namespace"`
	Name      string                     `json:"name"`
	Facets    map[string]json.RawMessage `json:"facets"`
}

type OpenLineageDataset struct {
	Namespace string                   `json:"namespace"`
	Name      string                   `json:"name"`
	Facets    OpenLineageDatasetFacets `json:"facets"`
}

type OpenLineageDatasetFacets struct {
	Schema OpenLineageSchemaDatasetFacet `json:"schema"`
}

type OpenLineageSchemaDatasetFacet struct {
	Producer  string             `json:"_producer"`
	SchemaURL string             `json:"_schemaURL"`
	Fields    []OpenLineageField `json:"fields"`
}

type OpenLineageField struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

type Bundle struct {
	SchemaVersion     string                `json:"schema_version"`
	ProjectID         string                `json:"project_id"`
	DatasetID         string                `json:"dataset_id"`
	NativeRunID       string                `json:"native_run_id"`
	Artifacts         []Artifact            `json:"artifacts"`
	DatasetVersions   []DatasetVersion      `json:"dataset_versions"`
	EvidenceEvents    []EvidenceEvent       `json:"evidence_events"`
	OpenLineageEvents []OpenLineageRunEvent `json:"openlineage_events"`
}

func Write(path string, context *Context, run Run) error {
	if err := context.Validate(); err != nil {
		return err
	}
	bundle := Bundle{
		SchemaVersion: BundleSchemaVersion,
		ProjectID:     context.ProjectID,
		DatasetID:     context.DatasetID,
		NativeRunID:   run.NativeRunID,
		Artifacts:     []Artifact{}, DatasetVersions: []DatasetVersion{}, EvidenceEvents: []EvidenceEvent{},
		OpenLineageEvents: openLineageEvents(context, run),
	}

	runArtifact, err := artifactForFile(context, run.NativeRunID+":run-manifest", "run_manifest", run.RunManifestPath, run)
	if err != nil {
		return err
	}
	bundle.Artifacts = append(bundle.Artifacts, runArtifact)

	datasetVersionID := run.NativeRunID + ":dataset"
	if run.Outcome == "succeeded" {
		bundle.DatasetVersions = append(bundle.DatasetVersions, DatasetVersion{
			DatasetVersionID: datasetVersionID, TenantID: context.TenantID,
			ProducerRunID: run.NativeRunID, SchemaFingerprint: run.SchemaFingerprint,
			DefinitionVersion: context.DefinitionVersion, CreatedAt: runArtifact.CreatedAt,
		})
	}

	for _, step := range run.Steps {
		event := eventForStep(context, run.NativeRunID, step)
		if step.ManifestPath != "" {
			artifactID := run.NativeRunID + ":" + step.Name + "-manifest"
			artifact, err := artifactForFile(context, artifactID, step.Name+"_manifest", step.ManifestPath, run)
			if err != nil {
				return err
			}
			bundle.Artifacts = append(bundle.Artifacts, artifact)
			event.OutputArtifactIDs = append(event.OutputArtifactIDs, artifactID)
			event.NativeManifestArtifactID = artifactID
		}
		if step.Name == "ingest" && run.Outcome == "succeeded" {
			event.ProducedDatasetVersionIDs = append(event.ProducedDatasetVersionIDs, datasetVersionID)
			event.OutputArtifactIDs = append(event.OutputArtifactIDs, runArtifact.ArtifactID)
		}
		bundle.EvidenceEvents = append(bundle.EvidenceEvents, event)
	}

	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o640)
}

func openLineageEvents(context *Context, run Run) []OpenLineageRunEvent {
	if run.OpenLineageRunID == "" || run.JobName == "" {
		return []OpenLineageRunEvent{}
	}
	producer := openLineageProducerNamespace + context.ComponentVersion
	inputs := openLineageDatasets(run.Inputs, producer)
	outputs := openLineageDatasets(run.Outputs, producer)
	newEvent := func(eventType, eventTime string) OpenLineageRunEvent {
		return OpenLineageRunEvent{
			EventTime: eventTime, EventType: eventType,
			Run: OpenLineageRun{RunID: run.OpenLineageRunID, Facets: map[string]json.RawMessage{}},
			Job: OpenLineageJob{
				Namespace: "urn:xogta:job:" + context.TenantID + ":" + context.ProjectID,
				Name:      run.JobName, Facets: map[string]json.RawMessage{},
			},
			Inputs: inputs, Outputs: outputs, Producer: producer, SchemaURL: OpenLineageSchemaURL,
		}
	}
	terminalType := "COMPLETE"
	if run.Outcome != "succeeded" {
		terminalType = "FAIL"
	}
	return []OpenLineageRunEvent{
		newEvent("START", run.StartedAt),
		newEvent(terminalType, run.CompletedAt),
	}
}

func openLineageDatasets(datasets []LineageDataset, producer string) []OpenLineageDataset {
	out := make([]OpenLineageDataset, 0, len(datasets))
	for _, dataset := range datasets {
		fields := make([]OpenLineageField, 0, len(dataset.Fields))
		for _, field := range dataset.Fields {
			fields = append(fields, OpenLineageField{Name: field.Name, Type: field.Type})
		}
		out = append(out, OpenLineageDataset{
			Namespace: dataset.Namespace,
			Name:      dataset.Name,
			Facets: OpenLineageDatasetFacets{Schema: OpenLineageSchemaDatasetFacet{
				Producer: producer, SchemaURL: OpenLineageSchemaFacetURL, Fields: fields,
			}},
		})
	}
	return out
}

func artifactForFile(context *Context, artifactID, kind, path string, run Run) (Artifact, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Artifact{}, fmt.Errorf("read governance artifact %s: %w", path, err)
	}
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return Artifact{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return Artifact{}, err
	}
	digest := sha256.Sum256(data)
	return Artifact{
		ArtifactID: artifactID, TenantID: context.TenantID, Kind: kind,
		URI: "file://" + filepath.ToSlash(absolutePath), MediaType: "application/json",
		DigestAlgorithm: "SHA256", DigestValue: hex.EncodeToString(digest[:]),
		ProducerRunID: run.NativeRunID, RetentionClass: context.RetentionClass,
		CreatedAt: info.ModTime().UTC().Format(time.RFC3339Nano), SizeBytes: info.Size(),
		SchemaFingerprint: run.SchemaFingerprint, Classification: context.Classification,
	}, nil
}

func eventForStep(context *Context, runID string, step Step) EvidenceEvent {
	status := "SUCCEEDED"
	var retryable *bool
	event := EvidenceEvent{
		EventID: runID + ":" + step.Name, TenantID: context.TenantID,
		CorrelationID: context.CorrelationID, CausationID: context.CausationID,
		TraceID: context.TraceID, ComponentName: componentForStep(step.Name),
		ComponentVersion: context.ComponentVersion, NativeRunID: runID,
		EnvironmentID: context.EnvironmentID, IdentityAuditHandle: context.IdentityAuditHandle,
		OperationType: strings.ToUpper(step.Name), InputArtifactIDs: []string{},
		OutputArtifactIDs: []string{}, ConsumedDatasetVersionIDs: []string{},
		ProducedDatasetVersionIDs: []string{}, OccurredAt: step.CompletedAt,
	}
	if step.ExitCode != 0 {
		status = "FAILED"
		value := true
		retryable = &value
		event.ErrorCode = "PARQ_STEP_FAILED"
		event.ErrorCategory = strings.ToUpper(step.Name)
	}
	event.Status = status
	event.Retryable = retryable
	return event
}

func componentForStep(name string) string {
	switch name {
	case "extract":
		return "pullparq"
	case "transfer":
		return "cloudcopy"
	case "ingest":
		return "pushparq"
	default:
		return "parq"
	}
}

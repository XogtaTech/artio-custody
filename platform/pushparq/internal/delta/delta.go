// Package delta provides pushparq's append-only Delta table adapter.
package delta

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	deltago "github.com/rivian/delta-go"
	"github.com/rivian/delta-go/lock/filelock"
	"github.com/rivian/delta-go/lock/nillock"
	"github.com/rivian/delta-go/logstore/dynamodblogstore"
	"github.com/rivian/delta-go/state/filestate"
	"github.com/rivian/delta-go/storage"
	"github.com/rivian/delta-go/storage/filestore"
	"github.com/rivian/delta-go/storage/s3store"
)

type Handle struct {
	TableURI    string
	Table       *deltago.Table
	useLogStore bool
}

type SchemaField struct {
	Name     string
	Type     string
	Required bool
}

// Open loads an existing Delta table. Local tables use a filesystem lock. S3
// tables require a DynamoDB LogStore to preserve atomic multi-writer commits.
func Open(ctx context.Context, tableURI string, props map[string]string) (*Handle, error) {
	parsed, err := url.Parse(tableURI)
	if err != nil {
		return nil, fmt.Errorf("parse delta table URI: %w", err)
	}

	var table *deltago.Table
	useLogStore := false
	switch parsed.Scheme {
	case "", "file":
		path := tableURI
		if parsed.Scheme == "file" {
			path = parsed.Path
		}
		base := storage.NewPath(filepath.Clean(path))
		store := filestore.New(base)
		state := filestate.New(base, "_delta_log/_commit.state")
		lock := filelock.New(base, "_delta_log/_commit.lock", filelock.Options{Block: true})
		table = deltago.NewTable(store, lock, state)
	case "s3":
		logStoreTable := props["delta.log-store-table"]
		if logStoreTable == "" {
			return nil, fmt.Errorf("S3 Delta append requires catalog property delta.log-store-table")
		}
		var configOptions []func(*config.LoadOptions) error
		if region := props["region"]; region != "" {
			configOptions = append(configOptions, config.WithRegion(region))
		}
		awsConfig, err := config.LoadDefaultConfig(ctx, configOptions...)
		if err != nil {
			return nil, fmt.Errorf("load AWS configuration: %w", err)
		}
		store, err := s3store.New(s3.NewFromConfig(awsConfig), storage.NewPath(tableURI))
		if err != nil {
			return nil, fmt.Errorf("open Delta S3 store: %w", err)
		}
		logStore, err := dynamodblogstore.New(dynamodblogstore.Options{
			Client: dynamodb.NewFromConfig(awsConfig), TableName: logStoreTable,
		})
		if err != nil {
			return nil, fmt.Errorf("open Delta DynamoDB LogStore: %w", err)
		}
		table = deltago.NewTableWithLogStore(store, nillock.New(), logStore)
		useLogStore = true
	default:
		return nil, fmt.Errorf("Delta table URI scheme %q unsupported (file|s3)", parsed.Scheme)
	}

	if err := table.LoadVersion(nil); err != nil {
		return nil, fmt.Errorf("load Delta table %s: %w", tableURI, err)
	}
	return &Handle{TableURI: tableURI, Table: table, useLogStore: useLogStore}, nil
}

func (h *Handle) SchemaFields() ([]SchemaField, error) {
	if h.Table.State.CurrentMetadata == nil {
		return nil, fmt.Errorf("Delta table has no current metadata")
	}
	schema := h.Table.State.CurrentMetadata.Schema
	fields := make([]SchemaField, 0, len(schema.Fields))
	for _, field := range schema.Fields {
		fields = append(fields, SchemaField{
			Name: field.Name, Type: fmt.Sprint(field.Type), Required: !field.Nullable,
		})
	}
	return fields, nil
}

// Append commits Parquet files that already reside beneath the table root.
func (h *Handle) Append(paths []string, metadata map[string]any) (int64, error) {
	transaction := h.Table.CreateTransaction(deltago.NewTransactionOptions())
	for _, path := range paths {
		relative, err := relativePath(h.TableURI, path)
		if err != nil {
			return -1, err
		}
		add, _, err := deltago.NewAdd(h.Table.Store, storage.NewPath(relative), map[string]string{})
		if err != nil {
			return -1, fmt.Errorf("prepare Delta add %s: %w", path, err)
		}
		transaction.AddAction(add)
	}
	metadata["isBlindAppend"] = true
	transaction.SetAppMetadata(metadata)
	transaction.SetOperation(deltago.Write{Mode: deltago.Append})
	if h.useLogStore {
		return transaction.CommitLogStore()
	}
	return transaction.Commit()
}

func relativePath(tableURI, dataURI string) (string, error) {
	tableURL, err := url.Parse(tableURI)
	if err != nil {
		return "", err
	}
	dataURL, err := url.Parse(dataURI)
	if err != nil {
		return "", err
	}
	if tableURL.Scheme == "s3" {
		if dataURL.Scheme != "s3" || dataURL.Host != tableURL.Host {
			return "", fmt.Errorf("Delta data file %s is outside table %s", dataURI, tableURI)
		}
		tablePath := strings.TrimSuffix(tableURL.Path, "/") + "/"
		if !strings.HasPrefix(dataURL.Path, tablePath) {
			return "", fmt.Errorf("Delta data file %s is outside table %s", dataURI, tableURI)
		}
		return strings.TrimPrefix(dataURL.Path, tablePath), nil
	}

	tablePath := tableURI
	if tableURL.Scheme == "file" {
		tablePath = tableURL.Path
	}
	dataPath := dataURI
	if dataURL.Scheme == "file" {
		dataPath = dataURL.Path
	}
	relative, err := filepath.Rel(filepath.Clean(tablePath), filepath.Clean(dataPath))
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("Delta data file %s is outside table %s", dataURI, tableURI)
	}
	return filepath.ToSlash(relative), nil
}

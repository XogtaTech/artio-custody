//go:build odbcsql

package main

// Generic ODBC support (CGO + system ODBC + the engine's ODBC driver).
// The escape hatch for engines without viable pure-Go drivers — Teradata
// foremost. Build with:
//
//	go build -tags odbcsql ./cmd/pullparq
import _ "github.com/alexbrainman/odbc"

const odbcAvailable = true

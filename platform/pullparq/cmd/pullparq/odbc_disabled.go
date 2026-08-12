//go:build !odbcsql

package main

// Default builds stay pure-Go static. -driver odbc needs CGO + system
// ODBC; rebuild with: go build -tags odbcsql ./cmd/pullparq
const odbcAvailable = false

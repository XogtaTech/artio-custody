//go:build !db2sql

package main

// Default builds stay pure-Go static: no CGO, no clidriver. Rebuild with
//   go build -tags db2sql ./cmd/pullparq
// to enable -driver db2.
const db2Available = false

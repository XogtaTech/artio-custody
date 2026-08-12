//go:build db2sql

package main

// DB2 support compiled in (CGO + IBM clidriver via go_ibm_db).
import _ "github.com/ibmdb/go_ibm_db"

const db2Available = true

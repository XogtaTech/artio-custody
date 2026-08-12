package main

// Pure-Go database drivers, always compiled in — none needs CGO, so the
// default binary stays static.
import (
	_ "github.com/go-sql-driver/mysql"          // mysql / mariadb
	_ "github.com/jackc/pgx/v5/stdlib"          // postgres ("pgx")
	_ "github.com/microsoft/go-mssqldb"         // sqlserver
	_ "github.com/sijms/go-ora/v2"              // oracle
	_ "github.com/thda/tds"                     // sybase ase (TDS 5.0)
)

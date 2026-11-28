module github.com/xogtatech/artio-custody/tokenizesvc

go 1.26

toolchain go1.26.8

require (
	github.com/jackc/pgx/v5 v5.10.0
	github.com/xogtatech/artio-custody/core v0.0.0
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/sync v0.21.0 // indirect
	golang.org/x/text v0.39.0 // indirect
)

replace github.com/xogtatech/artio-custody/core => ../core

replace github.com/xogtatech/artio-custody/fileio => ../fileio

module pci.internal/tokenization/tokenizesvc

go 1.26

require pci.internal/tokenization/core v0.0.0

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.10.0 // indirect
	golang.org/x/text v0.29.0 // indirect
)

replace pci.internal/tokenization/core => ../core

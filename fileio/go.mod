module github.com/xogtatech/artio-custody/fileio

go 1.26.0

require (
	github.com/hamba/avro/v2 v2.31.0
	github.com/parquet-go/parquet-go v0.30.1
	github.com/xogtatech/artio-custody/core v1.2.0
	github.com/xogtatech/avroguard v0.1.0
)

require (
	github.com/andybalholm/brotli v1.2.7 // indirect
	github.com/go-viper/mapstructure/v2 v2.4.0 // indirect
	github.com/golang/snappy v1.0.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/json-iterator/go v1.1.12 // indirect
	github.com/klauspost/compress v1.20.2 // indirect
	github.com/modern-go/concurrent v0.0.0-20180306012644-bacd9c7ef1dd // indirect
	github.com/modern-go/reflect2 v1.0.2 // indirect
	github.com/parquet-go/bitpack v1.0.0 // indirect
	github.com/parquet-go/jsonlite v1.0.0 // indirect
	github.com/pierrec/lz4/v4 v4.1.21 // indirect
	github.com/stretchr/testify v1.11.1 // indirect
	github.com/twpayne/go-geom v1.6.1 // indirect
	golang.org/x/sys v0.50.0 // indirect
	google.golang.org/protobuf v1.34.2 // indirect
)

replace github.com/hamba/avro/v2 => github.com/xogtatech/avro/v2 v2.31.0-artio.2

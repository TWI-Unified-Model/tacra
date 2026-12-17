module github.com/TWI-Unified-Model/tacra/platform/azuretdx

go 1.26.5

replace github.com/TWI-Unified-Model/tacra/platform => ../

require (
	github.com/TWI-Unified-Model/tacra/platform v0.0.0-00010101000000-000000000000
	github.com/fxamacker/cbor/v2 v2.9.1
	github.com/google/go-sev-guest v0.15.0
	github.com/google/go-tdx-guest v0.3.2-0.20250814004405-ffb0869e6f4d
	github.com/google/go-tpm v0.9.8
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/google/go-configfs-tsm v0.3.3 // indirect
	github.com/google/logger v1.1.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/crypto v0.56.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

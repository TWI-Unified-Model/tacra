module github.com/TWI-Unified-Model/tacra/container

go 1.26.5

replace github.com/TWI-Unified-Model/tacra/constants => ../constants

require (
	github.com/TWI-Unified-Model/tacra/constants v0.0.0-20261225201214-0231fdaba354
	github.com/stretchr/testify v1.11.1
)

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

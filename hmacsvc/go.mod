module pci.internal/tokenization/hmacsvc

go 1.26

require pci.internal/tokenization/core v0.0.0

// The platform is on-prem and air-gapped; modules resolve from the workspace,
// never from a proxy. The replace keeps this module buildable standalone
// (outside go.work) for per-service CI and container builds.
replace pci.internal/tokenization/core => ../core

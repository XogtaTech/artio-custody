module github.com/xogtatech/snook-custody/hmacsvc

go 1.26

require github.com/xogtatech/snook-custody/core v0.0.0

// The platform is on-prem and air-gapped; modules resolve from the workspace,
// never from a proxy. The replace keeps this module buildable standalone
// (outside go.work) for per-service CI and container builds.
replace github.com/xogtatech/snook-custody/core => ../core

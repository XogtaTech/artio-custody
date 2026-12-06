module github.com/xogtatech/artio-custody/hmacsvc

go 1.26.11

require github.com/xogtatech/artio-custody/core v0.0.0

// The platform is on-prem and air-gapped; modules resolve from the workspace,
// never from a proxy. The replace keeps this module buildable standalone
// (outside go.work) for per-service CI and container builds.
replace github.com/xogtatech/artio-custody/core => ../core

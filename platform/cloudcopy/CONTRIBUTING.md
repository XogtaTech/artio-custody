# Contributing to cloudcopy

Thank you for contributing to the xogtatech open source ecosystem.

## Development setup

```bash
git clone https://github.com/xogtatech/cloudcopy
cd cloudcopy
./scripts/bootstrap.sh   # downloads deps, runs tests, builds native binary
```

## Adding a cloud provider

Each provider lives in `internal/provider/<name>/`. It must implement the
`provider.Provider` interface — six methods:

| Method | Purpose |
|---|---|
| `Name()` | Returns the provider's canonical `provider.Name` constant |
| `VaultFields()` | Lists KV v2 field names to fetch for a given auth method |
| `BuildCredentials()` | Assembles typed credentials from raw Vault data |
| `BuildDestURL()` | Constructs the destination URL for the transfer backend |
| `BuildManifestURL()` | Constructs the manifest trigger URL |
| `Env()` | Returns env vars to inject into the backend subprocess |
| `ValidateConfig()` | Checks provider-specific required fields |

Self-register in `init()`:
```go
func init() {
    provider.Register(provider.MyCloud, func() provider.Provider {
        return &MyCloudProvider{}
    })
}
```

Add a blank import in `cmd/cloudcopy/main.go` to trigger registration.

## Security requirements

Every credential field must be `[]byte`, never `string`. Call `creds.Zero()`
via `defer` immediately after obtaining credentials. Never log credential
values — `SecureLogger` redacts known patterns but defence-in-depth means
never constructing a string with a credential in the first place.

## Tests

- Aim for 100% line coverage on provider URL builders and credential extraction
- Use `net/http/httptest` for Vault mock — no external dependencies
- Use the `TestHelperProcess` subprocess pattern for backend tests
- Run `make test` before submitting

## Code style

- `go fmt` and `go vet` must pass
- `golangci-lint run ./...` must pass
- Copyright header on every new file:
  ```
  // Copyright (c) 2024 xogtatech.com — https://xogtatech.com
  // Licensed under the Apache License, Version 2.0
  ```

## Submitting changes

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/oracle-cloud-provider`
3. Make your changes with tests
4. Run `make ci` — all checks must pass
5. Open a pull request against `main`

## Reporting security issues

Please do **not** open public issues for security vulnerabilities.
Email security@xogtatech.com with a description and reproduction steps.

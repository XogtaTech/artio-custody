# cloudcopy

**xogtatech open source — [xogtatech.com](https://xogtatech.com)**

A single static binary that copies data to any major cloud storage platform,
with HashiCorp Vault credential management, pre-transfer SHA-256 checksumming,
and a manifest-as-trigger pattern for downstream consumers.

No JVM. No Python. No runtime dependencies. Just run the binary.

[![Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![xogtatech](https://img.shields.io/badge/by-xogtatech.com-navy)](https://xogtatech.com)

---

## Supported providers

| Provider | `--provider` | Backend | Auth methods |
|---|---|---|---|
| Azure Data Lake Storage Gen2 | `azure` | azcopy | `sas`, `service_principal` |
| Amazon S3 | `aws` | rclone | `access_key`, `iam_role` |
| Google Cloud Storage | `gcs` | rclone | `hmac`, `service_account` |
| MinIO / Wasabi / Backblaze B2 | `s3compat` | rclone | `access_key` |

---

## Quick start

```bash
# Download the right binary for your platform
curl -LO https://github.com/xogtatech/cloudcopy/releases/latest/download/cloudcopy-linux-amd64
chmod +x cloudcopy-linux-amd64

# Azure ADLS Gen2
./cloudcopy-linux-amd64 \
  --provider      azure \
  --bucket        myaccount/raw \
  --dest-path     /landing/2024 \
  --source        /data/exports \
  --auth-method   sas \
  --vault-addr    https://vault.internal:8200 \
  --vault-secret-path secret/data/cloudcopy/azure

# Amazon S3
./cloudcopy-linux-amd64 \
  --provider      aws \
  --bucket        my-s3-bucket \
  --region        us-east-1 \
  --source        /data/exports \
  --auth-method   access_key \
  --vault-secret-path secret/data/cloudcopy/aws

# Google Cloud Storage
./cloudcopy-linux-amd64 \
  --provider      gcs \
  --bucket        my-gcs-bucket \
  --source        /data/exports \
  --auth-method   service_account \
  --vault-secret-path secret/data/cloudcopy/gcs

# MinIO (S3-compatible)
./cloudcopy-linux-amd64 \
  --provider      s3compat \
  --bucket        my-minio-bucket \
  --endpoint      https://minio.internal:9000 \
  --source        /data/exports \
  --vault-secret-path secret/data/cloudcopy/minio
```

---

## Backends

| Backend | Binaries needed | Notes |
|---|---|---|
| `native` | **none** — cloud SDKs compiled in | The only backend on AIX; default there. Azure (SAS/SP), S3, s3compat, GCS via HMAC interop. No job-resume; GCS `service_account` not yet native (use rclone or hmac) |
| `azcopy` | azcopy on PATH | Azure only; job resume, tuned throughput |
| `rclone` | rclone on PATH | All providers |

Select with `--backend native|azcopy|rclone`. Default: `native` on AIX,
`azcopy` for Azure elsewhere, `rclone` otherwise. Azure SAS tokens used
with the native backend must be valid for the **Blob** endpoint.

## Platform binaries

| Binary | Platform | Notes |
|---|---|---|
| `cloudcopy-linux-amd64` | Linux x86-64 | ELF, statically linked. EDLR edge nodes, x86 servers |
| `cloudcopy-linux-arm64` | Linux ARM64 | ELF, statically linked. AKS Graviton |
| `cloudcopy-darwin-arm64` | macOS M1–M4 | Mach-O, native ARM64 |
| `cloudcopy-darwin-amd64` | macOS Intel | Mach-O |
| `cloudcopy-windows-amd64.exe` | Windows | PE |
| `cloudcopy-aix-ppc64` | AIX 7.x POWER | XCOFF, statically linked. DB2/EDW hosts — native backend only |

All binaries: `CGO_ENABLED=0` — zero shared library dependencies.

Verify on Linux:
```bash
ldd cloudcopy-linux-amd64   # → "not a dynamic executable"
file cloudcopy-linux-amd64  # → "statically linked"
```

---

## How it works

```
1.  Validate config
2.  Convert ABFSS → HTTPS (Azure only, no-op for others)
3.  Vault login     (AppRole / Token / Kubernetes)
4.  Fetch credentials from Vault KV v2
5.  Provider.BuildCredentials() assembles typed credentials
6.  SHA-256 all source files   (streaming, pre-transfer)
7.  Backend.Copy()             (azcopy or rclone, with retry)
8.  Write manifest locally     (bytes + files + per-file SHA-256 + files_hash)
9.  Provider.BuildManifestURL()
10. Backend.CopyFile()  → _manifests/manifest_<jobId>.json  ← downstream trigger
11. Revoke Vault token, zero all credential byte slices
12. Send webhook (optional, fires after manifest confirmed)
```

---

## Vault secret structure

### Azure SAS
```bash
vault kv put secret/cloudcopy/azure \
  sas_token="?sv=2024-..."
```

### Azure Service Principal
```bash
vault kv put secret/cloudcopy/azure \
  sp_tenant_id="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" \
  sp_client_id="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" \
  sp_client_secret="your-secret"
```

### AWS Access Key
```bash
vault kv put secret/cloudcopy/aws \
  aws_access_key_id="AKIAIOSFODNN7EXAMPLE" \
  aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  # aws_session_token optional (STS)
```

### GCS HMAC
```bash
vault kv put secret/cloudcopy/gcs \
  gcs_access_key_id="GOOG1EXAMPLE" \
  gcs_secret_access_key="gcs-secret"
```

### GCS Service Account JSON
```bash
vault kv put secret/cloudcopy/gcs \
  gcs_service_account_json=@/path/to/sa.json
```

### S3-compatible (MinIO, Wasabi, Backblaze)
```bash
vault kv put secret/cloudcopy/minio \
  s3_access_key_id="minioadmin" \
  s3_secret_access_key="minioadmin" \
  s3_endpoint="https://minio.internal:9000"  # optional — overridden by --endpoint
```

---

## Manifest trigger pattern

cloudcopy is designed for pipeline workflows. The manifest JSON file uploaded
to `_manifests/` is the data contract between the copy job and downstream
consumers. The manifest appears in cloud storage only after all data files
have landed.

```json
{
  "schema_version": "2.0",
  "job_id": "20240315_143022_12345",
  "status": "SUCCESS",
  "trigger_ready": true,
  "manifest_sha256": "e3b0c44298fc...",
  "checksum": {
    "algorithm": "SHA-256",
    "source_type": "LOCAL",
    "files_hash": "a665a45920...",
    "file_count": 3,
    "total_bytes": 4194304,
    "files": [
      { "path": "part-00000.parquet", "size_bytes": 1048576,
        "sha256": "2cf24dba...", "last_modified": "2024-03-15T10:30:00Z" }
    ]
  }
}
```

**Downstream validation** (three levels):
1. Check `trigger_ready == true`
2. Re-compute `files_hash` from the per-file entries — quick full-set check, no re-download
3. After downloading: compute SHA-256 of each file, compare to `checksum.files[i].sha256`

---

## All flags

### Provider
| Flag | Default | Description |
|---|---|---|
| `--provider` | `azure` | `azure` \| `aws` \| `gcs` \| `s3compat` |
| `--auth-method` | `sas` | Credential type in Vault |
| `--backend` | auto | `azcopy` (Azure) \| `rclone` (others) |
| `--backend-bin` | auto | Path to binary if not on PATH |

### Destination
| Flag | Default | Description |
|---|---|---|
| `--bucket` | *required* | Azure: `account/container` \| Others: bucket name |
| `--dest-path` | `/` | Path within bucket |
| `--region` | | AWS/GCS region (e.g. `us-east-1`) |
| `--endpoint` | | S3-compat endpoint (e.g. `https://minio.internal:9000`) |
| `--source` | *required* | Local path, HTTPS URL, or ABFSS URL |

### Vault
| Flag | Default | Description |
|---|---|---|
| `--vault-addr` | `http://127.0.0.1:8200` | Vault server URL |
| `--vault-auth-method` | `approle` | `token` \| `approle` \| `kubernetes` |
| `--vault-token` | | Static token |
| `--vault-role-id` | | AppRole role ID |
| `--vault-secret-id` | | AppRole secret ID |
| `--vault-k8s-role` | | Kubernetes role name |
| `--vault-secret-path` | *required* | KV v2 data path |
| `--vault-secret-key-prefix` | | Field prefix in secret |
| `--vault-namespace` | | Enterprise/HCP namespace |
| `--vault-skip-verify` | `false` | Skip TLS (dev only) |

### Transfer
| Flag | Default | Description |
|---|---|---|
| `--recursive` | `true` | Copy recursively |
| `--overwrite` | `ifSourceNewer` | `true` \| `false` \| `ifSourceNewer` |
| `--include-pattern` | | Semicolon-separated globs: `*.parquet;*.orc` |
| `--exclude-pattern` | | Semicolon-separated globs: `*.tmp;*.log` |
| `--include-after` | | ISO-8601 modified-after filter |
| `--include-before` | | ISO-8601 modified-before filter |
| `--block-size-mb` | `8` | Upload block size 1–100 MiB (azcopy only) |
| `--concurrency` | `AUTO` | Parallel transfers |
| `--cap-mbps` | `0` | Bandwidth cap (0=uncapped) |
| `--tier` | | `Hot` \| `Cool` \| `Archive` (Azure only) |
| `--put-md5` | `true` | Compute and store MD5 |

### Retry
| Flag | Default | Description |
|---|---|---|
| `--max-retries` | `5` | Retry attempts |
| `--retry-delay-sec` | `10` | Initial backoff (doubles each attempt) |

### Behaviour
| Flag | Default | Description |
|---|---|---|
| `--dry-run` | `false` | Preview without transferring |
| `--upload-manifest` | `true` | Upload manifest as trigger |
| `--delete-on-success` | `false` | Delete source after transfer |
| `--send-webhook` | `false` | POST manifest to webhook |
| `--webhook-url` | | Webhook endpoint |
| `--log-level` | `INFO` | `DEBUG` \| `INFO` \| `WARNING` \| `ERROR` \| `NONE` |
| `--log-dir` | `/var/log/cloudcopy` | Log and manifest directory |
| `--job-id` | auto | Custom job identifier |
| `--bypass-vault` | `false` | Read creds from env (dev only) |

---

## Dev without Vault

```bash
echo ".env.test" >> .gitignore   # ALWAYS first

# Azure
cat > .env.test << EOF
export BYPASS_VAULT=true
export SAS_TOKEN="?sv=2024-..."
EOF

source .env.test
./cloudcopy-darwin-arm64 \
  --bypass-vault \
  --provider azure \
  --bucket myaccount/raw \
  --source /tmp/testdata \
  --vault-secret-path secret/data/cloudcopy/azure

# AWS
export AWS_ACCESS_KEY_ID=AKID
export AWS_SECRET_ACCESS_KEY=SECRET
./cloudcopy-darwin-arm64 \
  --bypass-vault \
  --provider aws \
  --bucket my-bucket --region us-east-1 \
  --source /tmp/testdata \
  --vault-secret-path secret/data/cloudcopy/aws
```

---

## Build from source

Requires Go 1.22+.

```bash
# First-time setup
./scripts/bootstrap.sh

# All platforms
make all

# Single platform (for EDLR edge node)
make linux-amd64

# Verify static linking
make verify-static

# Full CI: test + coverage + lint + vuln + build
make ci
```

---

## Deploy to EDLR edge nodes

```bash
# Build Linux binary
make linux-amd64

# Deploy to one or more edge nodes
chmod +x scripts/deploy_edlr.sh
VAULT_ADDR=https://vault.internal:8200 \
VAULT_TOKEN=$TOKEN \
./scripts/deploy_edlr.sh edge01.edlr.internal edge02.edlr.internal

# Run as systemd service
sudo systemctl start cloudcopy@landing-daily
journalctl -u cloudcopy@landing-daily -f
```

---

## Project structure

```
cloudcopy/
├── cmd/cloudcopy/main.go              CLI entry point + pipeline
├── internal/
│   ├── provider/                      Cloud storage provider interface
│   │   ├── provider.go                Registry, Credentials, DestURL
│   │   ├── azure/azure.go             ADLS Gen2 — SAS / Service Principal
│   │   ├── aws/aws.go                 S3 — access key / IAM role
│   │   ├── gcs/gcs.go                 GCS — HMAC / service account JSON
│   │   └── s3compat/s3compat.go       MinIO, Wasabi, Backblaze — endpoint override
│   ├── backend/                       Transfer binary abstraction
│   │   ├── backend.go                 Registry, CopyResult
│   │   ├── azcopy/azcopy.go           Azure-optimised (azcopy binary)
│   │   └── rclone/rclone.go           Universal (rclone binary)
│   ├── config/config.go               Multi-cloud config + validation
│   ├── vault/                         HashiCorp Vault HTTP client
│   │   ├── client.go                  Login, FetchRawSecret, RevokeToken
│   │   └── credentials.go             []byte zeroing credential store
│   ├── transfer/                      Checksummer, manifest, retry
│   │   ├── checksummer.go             Streaming SHA-256, files_hash
│   │   ├── manifest.go                JSON manifest + self-SHA-256 + trigger_ready
│   │   ├── uploader.go                Manifest-as-trigger upload
│   │   ├── abfss.go                   ABFSS → HTTPS converter
│   │   └── retry.go                   Exponential backoff
│   └── logging/secure.go              Credential-redacting logger
├── scripts/
│   ├── bootstrap.sh                   First-time setup
│   ├── release.sh                     Cross-compile + checksum + archive
│   ├── deploy_edlr.sh                 EDLR edge node deployment
│   ├── vault/adls-copy.hcl            Vault policy HCL
│   └── systemd/adls-copy@.service     Systemd parameterised service
├── go.mod                             cobra only — all else is stdlib
├── Makefile
├── LICENSE                            Apache 2.0
└── README.md
```

---

## Adding a new provider

1. Create `internal/provider/<name>/<name>.go`
2. Implement `provider.Provider` interface (6 methods)
3. Register via `init()`:
   ```go
   func init() {
       provider.Register(provider.MyCloud, func() provider.Provider {
           return &MyCloudProvider{}
       })
   }
   ```
4. Add blank import to `cmd/cloudcopy/main.go`
5. Add Vault secret schema to README
6. Write tests — aim for 100% coverage of VaultFields, BuildCredentials, BuildDestURL, Env

---

## License

Apache 2.0 — see [LICENSE](LICENSE).

© 2024 [xogtatech.com](https://xogtatech.com)

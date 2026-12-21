// Command filetokenize is the file parser, separated from the engine.
//
// This is the security shape from the conversation around design section 4,
// taken one step past the document: the process that parses attacker-influenced
// parquet and avro holds nothing. It has no key, no lookup structure, no
// database — only the file it is reading and a client credential to the tokenize
// service's batch endpoint. A decoder bug here is a crash in a box with a file
// and an API token, not a compromise of the mappings.
//
//	file -> [parse] -> {row -> PAN} -> POST /v1/batch/tokenize -> {row -> token} -> [write] -> file
//
// The engine on the other end does the hashing, the shard merge-scan and the
// replication-gated assign. It never sees a parquet. This binary imports only
// fileio and the standard library, so the separation is enforced at the import
// graph, not merely by deployment.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/fileio"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "filetokenize:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		in             = flag.String("in", "", "input parquet/avro file")
		out            = flag.String("out", "", "output file; format must match -in")
		endpoint       = flag.String("endpoint", "", "tokenize service base URL, e.g. https://tok-tokenize:8081")
		panColumn      = flag.String("pan-column", "pan", "PAN column in the input")
		tokenColumn    = flag.String("token-column", "token", "token column in the output")
		batchRows      = flag.Int("batch", fileio.DefaultBatchRows, "rows per request to the engine")
		batchIDBase    = flag.Int64("batch-id-base", 0, "batch_id of the first batch")
		credential     = flag.String("credential", os.Getenv("TOKENIZE_BATCH_CREDENTIAL"), "bearer credential for the endpoint, inline; refused unless -allow-env-secrets, use -credential-file")
		credentialFile = flag.String("credential-file", os.Getenv("TOKENIZE_BATCH_CREDENTIAL_FILE"), "owner-only file holding the bearer credential")
		requireFiles   = flag.Bool(fileio.RequireSecretFilesFlag, false, fileio.RequireSecretFilesUsage)
		allowEnv       = flag.Bool(fileio.AllowEnvSecretsFlag, false, fileio.AllowEnvSecretsUsage)
		timeout        = flag.Duration("timeout", 5*time.Minute, "per-request timeout")
		// mTLS on the PAN hop. Plaintext (http://) is dev only.
		clientCert    = flag.String("client-cert", "", "client certificate for mTLS")
		clientKey     = flag.String("client-key", "", "client key for mTLS")
		caCert        = flag.String("ca-cert", "", "CA bundle pinning the engine's certificate")
		allowLoopback = flag.Bool(fileio.AllowLoopbackHTTPFlag, false, fileio.AllowLoopbackHTTPUsage)
	)
	flag.Parse()

	strict, err := fileio.SecretFilesRequired(*requireFiles, *allowEnv)
	if err != nil {
		return err
	}
	cred, warn, err := fileio.ResolveCredential("TOKENIZE_BATCH_CREDENTIAL", *credential, *credentialFile, strict)
	if err != nil {
		return err
	}
	if warn != "" {
		fmt.Fprintln(os.Stderr, "warning:", warn)
	}
	credential = &cred

	if *in == "" || *out == "" || *endpoint == "" {
		return errors.New("-in, -out and -endpoint are required")
	}
	loopbackHTTP, err := fileio.LoopbackHTTPAllowed(*allowLoopback)
	if err != nil {
		return err
	}
	plaintext, err := fileio.CheckEndpoint(*endpoint, loopbackHTTP)
	if err != nil {
		return err
	}
	if plaintext {
		fmt.Fprintln(os.Stderr, "warning:", fileio.PlaintextWarning)
	}
	inFmt := fileio.DetectFormat(*in)
	if inFmt == fileio.Unknown {
		return fmt.Errorf("cannot tell the format of %q (.parquet or .avro)", *in)
	}
	if fileio.DetectFormat(*out) != inFmt {
		return fmt.Errorf("input is %s but output %q is not", inFmt, *out)
	}

	// Refuses a malformed HTTPS_PROXY before any connection, and records on
	// stderr which proxy (redacted) the run used, or that it used none.
	if _, err := netproxy.Startup(slog.New(slog.NewTextHandler(os.Stderr, nil))); err != nil {
		return err
	}
	client, err := buildClient(*timeout, *clientCert, *clientKey, *caCert)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	inF, err := os.Open(*in)
	if err != nil {
		return err
	}
	defer inF.Close()
	info, err := inF.Stat()
	if err != nil {
		return err
	}

	// Temp file renamed on success, so a killed run never leaves a half-written
	// output for a downstream job to read.
	tmp := *out + ".partial"
	outF, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- -out plus .partial, the output the operator asked this CLI to write
	if err != nil {
		return err
	}

	url := *endpoint + "/v1/batch/tokenize"
	batchIdx := *batchIDBase
	// The transform callback POSTs each batch of PANs and maps the tokens back.
	// Null cells carry no PAN, so they are compacted out and left null on the way
	// back — the same discipline the in-process version used, now over the wire.
	fn := func(_ int64, pans [][]byte) ([]string, error) {
		result := make([]string, len(pans))
		real := make([]string, 0, len(pans))
		idx := make([]int, 0, len(pans))
		for i, p := range pans {
			if p != nil {
				real = append(real, string(p))
				idx = append(idx, i)
			}
		}
		if len(real) == 0 {
			return result, nil
		}
		tokens, err := postBatch(ctx, client, url, *credential, batchIdx, real)
		if err != nil {
			return nil, err
		}
		if len(tokens) != len(real) {
			return nil, fmt.Errorf("engine returned %d tokens for %d PANs", len(tokens), len(real))
		}
		for j, t := range tokens {
			result[idx[j]] = t
		}
		batchIdx++
		return result, nil
	}

	start := time.Now()
	var st fileio.Stats
	switch inFmt {
	case fileio.Parquet:
		st, err = fileio.TransformParquet(inF, info.Size(), outF, *panColumn, *tokenColumn, *batchRows, fn)
	case fileio.Avro:
		st, err = fileio.TransformAvro(inF, outF, *panColumn, *tokenColumn, *batchRows, fn)
	}
	if err != nil {
		outF.Close()
		os.Remove(tmp)
		return fmt.Errorf("tokenizing %s: %w", *in, err)
	}
	if err := outF.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, *out); err != nil {
		os.Remove(tmp)
		return err
	}

	fmt.Printf("tokenized in=%s out=%s format=%s rows=%d batches=%d duration=%s\n",
		*in, *out, inFmt, st.Rows, st.Batches, time.Since(start).Round(time.Millisecond))
	return nil
}

type batchRequest struct {
	PANs    []string `json:"pans"`
	BatchID int64    `json:"batch_id"`
}

type batchResponse struct {
	Tokens []string `json:"tokens"`
	Error  string   `json:"error"`
}

func postBatch(ctx context.Context, c *http.Client, url, cred string, batchID int64, pans []string) ([]string, error) {
	body, err := json.Marshal(batchRequest{PANs: pans, BatchID: batchID})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var out batchResponse
	// Bound the response; it is only tokens.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decoding engine response (status %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		if out.Error != "" {
			return nil, fmt.Errorf("engine returned %d: %s", resp.StatusCode, out.Error)
		}
		return nil, fmt.Errorf("engine returned %d", resp.StatusCode)
	}
	return out.Tokens, nil
}

func buildClient(timeout time.Duration, certFile, keyFile, caFile string) (*http.Client, error) {
	refuseRedirect := func(*http.Request, []*http.Request) error {
		return errors.New("filetokenize: endpoint redirects are not permitted")
	}
	// The same proxy rule with and without TLS flags: HTTPS_PROXY/NO_PROXY
	// honoured, host-local addresses always direct, a malformed proxy
	// refused. TLS runs end to end through the tunnel and is verified against
	// the endpoint's name, never the proxy's.
	tr, err := netproxy.Transport()
	if err != nil {
		return nil, err
	}
	if certFile == "" && keyFile == "" && caFile == "" {
		return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: refuseRedirect}, nil
	}
	// TLS 1.3, the version the Custody services require: it carries the
	// hybrid post-quantum key exchange.
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) // #nosec G304 -- -ca-cert, the CA bundle the operator names for the service connection
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: refuseRedirect,
	}, nil
}

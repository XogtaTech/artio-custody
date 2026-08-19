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
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pci.internal/tokenization/fileio"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "filetokenize:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		in          = flag.String("in", "", "input parquet/avro file")
		out         = flag.String("out", "", "output file; format must match -in")
		endpoint    = flag.String("endpoint", "", "tokenize service base URL, e.g. http://tok-tokenize:8081")
		panColumn   = flag.String("pan-column", "pan", "PAN column in the input")
		tokenColumn = flag.String("token-column", "token", "token column in the output")
		batchRows   = flag.Int("batch", fileio.DefaultBatchRows, "rows per request to the engine")
		batchIDBase = flag.Int64("batch-id-base", 0, "batch_id of the first batch")
		credential  = flag.String("credential", os.Getenv("TOKENIZE_BATCH_CREDENTIAL"), "bearer credential for the endpoint")
		timeout     = flag.Duration("timeout", 5*time.Minute, "per-request timeout")
		// A file is one pass with no resume, so a batch that fails discards
		// every batch before it. Resending is safe: the engine resolves a PAN it
		// has already seen to the token it already assigned.
		maxAttempts = flag.Int("max-attempts", 6, "tries per batch before giving up")
		retryBase   = flag.Duration("retry-base", time.Second, "first wait after a retryable failure")
		retryMax    = flag.Duration("retry-max", time.Minute, "longest wait between tries")
		// mTLS on the PAN hop. Plaintext (http://) is dev only.
		clientCert = flag.String("client-cert", "", "client certificate for mTLS")
		clientKey  = flag.String("client-key", "", "client key for mTLS")
		caCert     = flag.String("ca-cert", "", "CA bundle pinning the engine's certificate")
	)
	flag.Parse()

	if *in == "" || *out == "" || *endpoint == "" {
		return errors.New("-in, -out and -endpoint are required")
	}
	inFmt := fileio.DetectFormat(*in)
	if inFmt == fileio.Unknown {
		return fmt.Errorf("cannot tell the format of %q (.parquet or .avro)", *in)
	}
	if fileio.DetectFormat(*out) != inFmt {
		return fmt.Errorf("input is %s but output %q is not", inFmt, *out)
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
	outF, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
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
		tokens, err := postBatchRetrying(ctx, client, url, *credential, batchIdx, real,
			*maxAttempts, *retryBase, *retryMax)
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

	// Bounded; it is only tokens.
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
	if rerr != nil {
		return nil, &engineError{status: resp.StatusCode, msg: rerr.Error()}
	}

	// Status before body. A refusal is not obliged to be JSON — a proxy or a
	// load balancer returning 429 or 503 answers in HTML — and decoding first
	// reported those as "decoding engine response", which names the parser
	// rather than the rate limit and sends whoever reads it to the wrong place.
	if resp.StatusCode != http.StatusOK {
		e := &engineError{status: resp.StatusCode}
		var out batchResponse
		if json.Unmarshal(raw, &out) == nil && out.Error != "" {
			e.msg = out.Error
		} else {
			e.msg = strings.TrimSpace(string(raw))
			if len(e.msg) > 200 {
				e.msg = e.msg[:200]
			}
		}
		return nil, e
	}

	var out batchResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decoding engine response: %w", err)
	}
	return out.Tokens, nil
}

// engineError is a refusal from the engine, carrying the status so the caller
// can tell "not now" from "not ever".
type engineError struct {
	status int
	msg    string
}

func (e *engineError) Error() string {
	if e.msg == "" {
		return fmt.Sprintf("engine returned %d", e.status)
	}
	return fmt.Sprintf("engine returned %d: %s", e.status, e.msg)
}

// retryable reports whether the engine said "not now" rather than "not ever".
//
// 429 is the engine shedding load. 5xx under this workload is usually the
// assign path rather than a defect: assignment is gated on synchronous
// replication, so a standby that drops out blocks every commit until it comes
// back. Measured on a 50M-row file, the run spent 68% of its elapsed time in
// three stalls, the longest 255s, which ended one second after Postgres logged
// the standby rejoining.
//
// Retrying matters more here than it usually does because there is no resume.
// A file is one pass, so an error 4,900 batches into a 5,000-batch run discards
// the 49 million rows already tokenized. Resending a batch is safe: the engine
// resolves a PAN it has already seen to the token it already assigned, which is
// the property that makes the whole batch protocol idempotent.
func retryable(err error) bool {
	var e *engineError
	if errors.As(err, &e) {
		return e.status == http.StatusTooManyRequests || e.status >= 500
	}
	// A connection reset or a timeout is the same answer, arriving differently.
	return err != nil && !errors.Is(err, context.Canceled)
}

// postBatchRetrying sends one batch, waiting and trying again while the engine
// is saying "not now".
//
// The backoff is capped rather than unbounded: a stall long enough to exhaust
// this is an operational problem somebody has to see, and doubling forever
// would hide it as a run that never finishes. Every wait is reported, because a
// slow run with no explanation is the thing that took an hour to diagnose.
func postBatchRetrying(ctx context.Context, c *http.Client, url, cred string,
	batchID int64, pans []string, attempts int, base, max time.Duration) ([]string, error) {

	wait := base
	var err error
	for attempt := 1; ; attempt++ {
		var tokens []string
		tokens, err = postBatch(ctx, c, url, cred, batchID, pans)
		if err == nil {
			return tokens, nil
		}
		if attempt >= attempts || !retryable(err) {
			return nil, fmt.Errorf("batch %d after %d attempt(s): %w", batchID, attempt, err)
		}
		fmt.Fprintf(os.Stderr,
			"filetokenize: batch %d attempt %d failed (%v); waiting %s\n",
			batchID, attempt, err, wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		if wait *= 2; wait > max {
			wait = max
		}
	}
}

func buildClient(timeout time.Duration, certFile, keyFile, caFile string) (*http.Client, error) {
	if certFile == "" && keyFile == "" && caFile == "" {
		return &http.Client{Timeout: timeout}, nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}, nil
}

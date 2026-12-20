package gateway

import (
	"bytes"
	"log/slog"
	"net/http"
	"time"
)

// Fixed-floor response timing, from section 6 and residual risk 3.
//
// Existing PANs resolve from memory in under a millisecond; new ones pay a
// micro-batch window plus a synchronous commit, so 30 to 90. That gap is
// trivially measurable and it answers a question the platform must not answer:
// "is this card already known to you". A caller who can ask that for cards it
// holds learns which of them the business has seen.
//
// The design's answer is to split the endpoints and give the creating one a
// fixed floor:
//
//	/lookup    never creates; returns only for known PANs; full speed
//	/tokenize  may create; fixed-floor response time around 100 ms
//
// Only the creating endpoint pays, and it is the low-volume one.
//
// # Why this quantises rather than simply padding
//
// Padding to a floor works only while the work fits inside it. A batch that
// takes 130 ms against a 100 ms floor cannot be padded backwards, and returning
// at 130 leaks the overrun. So the response is delayed to the next multiple of
// the floor instead: 130 ms of work responds at 200. The observable becomes
// which bucket the request fell into rather than how long it actually took,
// which is a far coarser signal, and it degrades gracefully instead of failing
// open under load.
//
// # Everything on the endpoint is padded, not just the successes
//
// An error that returns immediately is its own oracle. A 503 for suspended
// assignment arrives fast while a 200 for a new PAN arrives slow, and the
// difference is again "did this create something". So the floor wraps the whole
// handler, including validation failures and upstream errors.

// paddedWriter buffers a response so it can be released on a schedule.
//
// The handler runs to completion and writes into this; nothing reaches the
// client until the floor has elapsed. Buffering is what makes the timing
// independent of the work, and it is affordable because this endpoint is the
// minority path — the file path in section 5 does the volume.
type paddedWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
	hijack bool
}

func newPaddedWriter() *paddedWriter {
	return &paddedWriter{header: make(http.Header), status: http.StatusOK}
}

func (w *paddedWriter) Header() http.Header { return w.header }

func (w *paddedWriter) Write(b []byte) (int, error) { return w.body.Write(b) }

func (w *paddedWriter) WriteHeader(status int) {
	if !w.hijack {
		w.status = status
		w.hijack = true
	}
}

// flushTo copies the buffered response to the real writer.
func (w *paddedWriter) flushTo(dst http.ResponseWriter) error {
	for k, vs := range w.header {
		for _, v := range vs {
			dst.Header().Add(k, v)
		}
	}
	dst.WriteHeader(w.status)
	_, err := dst.Write(w.body.Bytes()) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter -- replays the /tokenize handler's buffered JSON response, its own Content-Type included, after the timing floor
	return err
}

// FixedFloor wraps a handler so every response is released on a multiple of
// floor.
//
// A floor of zero disables padding and returns the handler unchanged, which is
// correct for /lookup — that endpoint cannot create, so there is no
// create-versus-resolve gap to hide.
func FixedFloor(floor time.Duration, log *slog.Logger, h http.Handler) http.Handler {
	if floor <= 0 {
		return h
	}
	if log == nil {
		log = slog.Default()
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		buf := newPaddedWriter()
		h.ServeHTTP(buf, r)

		elapsed := time.Since(start)
		target := quantise(elapsed, floor)

		if target > elapsed {
			select {
			case <-time.After(target - elapsed):
			case <-r.Context().Done():
				// The caller went away. Nothing to pad, and nothing to leak.
				return
			}
		}

		// An overrun is not a failure, but it is worth knowing about: the
		// bucket a request lands in is only a coarse signal while most
		// requests land in the first one.
		if elapsed > floor {
			log.Warn("tokenize exceeded the timing floor",
				"elapsed", elapsed, "floor", floor, "released_at", target,
				"path", r.URL.Path)
		}

		if err := buf.flushTo(w); err != nil {
			log.Debug("writing padded response", "error", err)
		}
	})
}

// quantise rounds elapsed up to the next positive multiple of floor.
//
// Exactly on a boundary still moves to the next multiple. A request that
// happens to take precisely 100 ms against a 100 ms floor would otherwise be
// released at its true completion time, which is the one case padding is
// supposed to hide.
func quantise(elapsed, floor time.Duration) time.Duration {
	if elapsed < floor {
		return floor
	}
	multiples := int64(elapsed/floor) + 1
	return time.Duration(multiples) * floor
}

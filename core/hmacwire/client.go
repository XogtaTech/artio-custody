package hmacwire

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/xogtatech/artio-custody/core/index"
)

// Client speaks to the HMAC service over a unix socket.
//
// One Client per worker. The connection is stateful and request/response is
// strictly ordered, so sharing one across goroutines would interleave frames;
// the mutex here makes that a wait rather than a corruption, but the batch
// paths give each worker its own.
type Client struct {
	mu sync.Mutex

	// socketPath is retained so the connection can be re-established. A client
	// that cannot redial is a client that works until the first idle timeout
	// and then fails forever — see Reconnect below.
	socketPath string
	conn       net.Conn

	// Buffers are retained across calls. The request buffer holds PANs, so it
	// is zeroed after every exchange rather than merely reused.
	reqBuf  []byte
	respBuf []byte

	timeout time.Duration
}

// Dial connects to the HMAC service.
func Dial(socketPath string, timeout time.Duration) (*Client, error) {
	conn, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return nil, fmt.Errorf("hmacwire: dial %s: %w", socketPath, err)
	}
	return &Client{socketPath: socketPath, conn: conn, timeout: timeout}, nil
}

// redial replaces a dead connection. Caller holds mu.
//
// The connection to the HMAC service is long-lived and idle between batches,
// which is exactly the shape that gets closed underneath you: hmacsvc reaps
// idle connections, a restart drops all of them, and the peer's FIN is not
// observed until the next write. Without this the tokenize service hashes
// happily until the first quiet period and then fails every batch forever,
// with nothing but a broken pipe to say why.
func (c *Client) redial() error {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
	if c.socketPath == "" {
		// NewClient was given a connection rather than a path, so there is
		// nothing to redial to. Say so rather than pretending.
		return errors.New("hmacwire: connection lost and no socket path to redial")
	}
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return fmt.Errorf("hmacwire: redial %s: %w", c.socketPath, err)
	}
	c.conn = conn
	return nil
}

// NewClient wraps an existing connection, for tests and for a supervisor that
// passes the socket in.
func NewClient(conn net.Conn, timeout time.Duration) *Client {
	return &Client{conn: conn, timeout: timeout}
}

// SumBatch sends a batch of PANs and fills dst with their pan_hmac values under
// whichever k_index version the service currently considers primary.
//
// dst and pans must be the same length. The PANs are zeroed out of the client's
// own request buffer before returning; the caller's slices are its own to
// manage.
func (c *Client) SumBatch(dst []index.Key, pans [][]byte) error {
	return c.SumBatchVersions(dst, nil, pans, 0, 0)
}

// SumBatchVersions hashes one batch under two k_index versions in a single
// exchange.
//
// This is rotation step A2. Dual-write is only "cheap" if the PAN crosses the
// process boundary once — asking twice would double the IPC and put the same
// plaintext on the wire again, which is exactly what the isolation in section 4
// is trying to minimise.
//
// dstB and keyB may be nil and zero for the ordinary single-version case.
func (c *Client) SumBatchVersions(dstA, dstB []index.Key, pans [][]byte, keyA, keyB uint16) error {
	if len(dstA) != len(pans) {
		return fmt.Errorf("hmacwire: dst has %d slots for %d PANs", len(dstA), len(pans))
	}
	if dstB != nil && len(dstB) != len(pans) {
		return fmt.Errorf("hmacwire: second dst has %d slots for %d PANs", len(dstB), len(pans))
	}
	if (dstB != nil) != (keyB != 0) {
		return fmt.Errorf("hmacwire: a second destination and a second key version " +
			"must be supplied together")
	}
	if len(pans) == 0 {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	req, err := EncodeRequest(c.reqBuf, pans, keyA, keyB)
	if err != nil {
		return err
	}
	c.reqBuf = req
	// The request buffer holds plaintext PANs. Zero it on every exit path,
	// including the error paths, so a failed batch does not leave a copy
	// sitting in a long-lived buffer.
	defer clear(c.reqBuf)

	// One retry, on transport failure only. Hashing is idempotent, so
	// resending a batch is safe; a protocol-level rejection is not retried
	// because the second attempt would be rejected identically.
	err = c.exchange(dstA, dstB, req, len(pans))
	if err == nil || !isTransportError(err) {
		return err
	}
	if rerr := c.redial(); rerr != nil {
		return fmt.Errorf("%w (after %v)", rerr, err)
	}
	return c.exchange(dstA, dstB, req, len(pans))
}

// isTransportError reports whether an error means the connection is unusable,
// as opposed to the service having rejected the request on its merits.
func isTransportError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var se StatusError
	if errors.As(err, &se) {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne)
}

// exchange performs one request/response round trip on the current connection.
func (c *Client) exchange(dstA, dstB []index.Key, req []byte, count int) error {
	if c.conn == nil {
		if err := c.redial(); err != nil {
			return err
		}
	}

	if c.timeout > 0 {
		if err := c.conn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
			return fmt.Errorf("hmacwire: set deadline: %w", err)
		}
	}

	if err := WriteFrame(c.conn, req); err != nil {
		return err
	}

	var header [ResponseHeaderLen]byte
	if _, err := io.ReadFull(c.conn, header[:]); err != nil {
		return fmt.Errorf("hmacwire: read response header: %w", err)
	}
	status, gotCount, blocks, err := DecodeResponseHeader(header[:])
	if err != nil {
		return err
	}
	if status != StatusOK {
		return StatusError{Status: status}
	}
	if gotCount != len(dstA) {
		return fmt.Errorf("hmacwire: service returned %d keys for %d PANs", gotCount, len(dstA))
	}
	wantBlocks := 1
	if dstB != nil {
		wantBlocks = 2
	}
	if blocks != wantBlocks {
		return fmt.Errorf("hmacwire: service returned %d key blocks, want %d", blocks, wantBlocks)
	}

	need := gotCount * index.Len * blocks
	if cap(c.respBuf) < need {
		c.respBuf = make([]byte, need)
	}
	c.respBuf = c.respBuf[:need]
	if _, err := io.ReadFull(c.conn, c.respBuf); err != nil {
		return fmt.Errorf("hmacwire: read response body: %w", err)
	}

	blockLen := gotCount * index.Len
	if err := DecodeKeys(dstA, c.respBuf[:blockLen]); err != nil {
		return err
	}
	if dstB != nil {
		return DecodeKeys(dstB, c.respBuf[blockLen:blockLen*2])
	}
	return nil
}

// Close releases the connection and zeroes the retained buffers.
//
// The connection may already be nil: a failed redial leaves it that way, and
// Close is usually reached through a defer that does not know whether the last
// exchange succeeded.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.reqBuf)
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

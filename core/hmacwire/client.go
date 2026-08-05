package hmacwire

import (
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"pci.internal/tokenization/core/index"
)

// Client speaks to the HMAC service over a unix socket.
//
// One Client per worker. The connection is stateful and request/response is
// strictly ordered, so sharing one across goroutines would interleave frames;
// the mutex here makes that a wait rather than a corruption, but the batch
// paths give each worker its own.
type Client struct {
	mu   sync.Mutex
	conn net.Conn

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
	return &Client{conn: conn, timeout: timeout}, nil
}

// NewClient wraps an existing connection, for tests and for a supervisor that
// passes the socket in.
func NewClient(conn net.Conn, timeout time.Duration) *Client {
	return &Client{conn: conn, timeout: timeout}
}

// SumBatch sends a batch of PANs and fills dst with their pan_hmac values.
//
// dst and pans must be the same length. The PANs are zeroed out of the client's
// own request buffer before returning; the caller's slices are its own to
// manage.
func (c *Client) SumBatch(dst []index.Key, pans [][]byte) error {
	if len(dst) != len(pans) {
		return fmt.Errorf("hmacwire: dst has %d slots for %d PANs", len(dst), len(pans))
	}
	if len(pans) == 0 {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	req, err := EncodeRequest(c.reqBuf, pans)
	if err != nil {
		return err
	}
	c.reqBuf = req
	// The request buffer holds plaintext PANs. Zero it on every exit path,
	// including the error paths, so a failed batch does not leave a copy
	// sitting in a long-lived buffer.
	defer clear(c.reqBuf)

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
	status, count, err := DecodeResponseHeader(header[:])
	if err != nil {
		return err
	}
	if status != StatusOK {
		return StatusError{Status: status}
	}
	if count != len(dst) {
		return fmt.Errorf("hmacwire: service returned %d keys for %d PANs", count, len(dst))
	}

	need := count * index.Len
	if cap(c.respBuf) < need {
		c.respBuf = make([]byte, need)
	}
	c.respBuf = c.respBuf[:need]
	if _, err := io.ReadFull(c.conn, c.respBuf); err != nil {
		return fmt.Errorf("hmacwire: read response body: %w", err)
	}
	return DecodeKeys(dst, c.respBuf)
}

// Close releases the connection and zeroes the retained buffers.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.reqBuf)
	return c.conn.Close()
}

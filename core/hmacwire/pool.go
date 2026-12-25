package hmacwire

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/xogtatech/artio-custody/core/index"
)

// ErrPoolClosed is returned by a Pool that has been closed.
var ErrPoolClosed = errors.New("hmacwire: pool is closed")

// Pool is N independent Clients to the same HMAC service socket.
//
// A single Client is one connection behind one mutex, so every caller in the
// process queues on it: under a parallel load the tokenize service sat at 1.5
// cores while hmacsvc sat at 0.01, waiting to hash rather than hashing. The
// service already handles each connection on its own goroutine, so the fix is
// on this side — more connections, each still strictly request/response.
//
// Each exchange checks out one Client for its duration, so frames on a
// connection are never interleaved. Every Client keeps its own redial-on-
// transport-error behaviour; a connection the service reaped is replaced the
// next time that Client is used, without disturbing the others.
//
// Safe for concurrent use. Satisfies the same SumBatch / SumBatchVersions
// contract as Client.
type Pool struct {
	free chan *Client
	all  []*Client

	done      chan struct{}
	closeOnce sync.Once
}

// DialPool opens n connections to socketPath. If any dial fails, the ones
// already open are closed and the error is returned: a pool that starts short
// would hide a service that is refusing connections.
func DialPool(socketPath string, n int, timeout time.Duration) (*Pool, error) {
	if n < 1 {
		return nil, fmt.Errorf("hmacwire: pool size must be at least 1, got %d", n)
	}
	clients := make([]*Client, 0, n)
	for i := 0; i < n; i++ {
		c, err := Dial(socketPath, timeout)
		if err != nil {
			for _, open := range clients {
				open.Close()
			}
			return nil, fmt.Errorf("hmacwire: pool connection %d of %d: %w", i+1, n, err)
		}
		clients = append(clients, c)
	}
	return NewPool(clients...)
}

// NewPool wraps already-connected Clients, for tests and supervisors that hand
// sockets in. The Pool takes ownership: Close closes them.
func NewPool(clients ...*Client) (*Pool, error) {
	if len(clients) == 0 {
		return nil, errors.New("hmacwire: a pool needs at least one client")
	}
	p := &Pool{
		free: make(chan *Client, len(clients)),
		all:  append([]*Client(nil), clients...),
		done: make(chan struct{}),
	}
	held := &heldKeys{}
	for _, c := range clients {
		if c == nil {
			return nil, errors.New("hmacwire: nil client in pool")
		}
		c.held = held // one service, whichever connection
		p.free <- c
	}
	return p, nil
}

// Size reports how many connections the pool holds.
func (p *Pool) Size() int { return len(p.all) }

// get checks out a Client, waiting for one to be free.
func (p *Pool) get() (*Client, error) {
	// Closed takes precedence over a free client, so a Pool that has been
	// closed fails every later call rather than some of them.
	select {
	case <-p.done:
		return nil, ErrPoolClosed
	default:
	}
	select {
	case c := <-p.free:
		return c, nil
	case <-p.done:
		return nil, ErrPoolClosed
	}
}

// put returns a Client. The channel holds exactly len(all) slots, so this
// never blocks.
func (p *Pool) put(c *Client) { p.free <- c }

// SumBatch is Client.SumBatch on whichever connection is free.
func (p *Pool) SumBatch(dst []index.Key, pans [][]byte) error {
	return p.SumBatchVersions(dst, nil, pans, 0, 0)
}

// SumBatchVersions is Client.SumBatchVersions on whichever connection is free.
func (p *Pool) SumBatchVersions(dstA, dstB []index.Key, pans [][]byte, keyA, keyB uint16) error {
	if len(pans) == 0 && len(dstA) == 0 && dstB == nil && keyB == 0 {
		return nil
	}
	c, err := p.get()
	if err != nil {
		return err
	}
	defer p.put(c)
	return c.SumBatchVersions(dstA, dstB, pans, keyA, keyB)
}

// Use names the k_index version that every request from now on is for which names none.
func (p *Pool) Use(version uint16) { p.all[0].held.use(version) }

// Version is the k_index version the service last answered with.
func (p *Pool) Version() uint16 {
	h := p.all[0].held
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.served
}

// Check asks the service which k_index it has, as every request does, and nothing else:
// the one in use, and the version named, unless that is zero. Called first, it is what all
// that comes after is held to. The error is ErrOtherKey from the first mismatch on.
func (p *Pool) Check(version uint16) error {
	c, err := p.get()
	if err != nil {
		return err
	}
	defer p.put(c)
	return c.sum(nil, nil, nil, 0, version)
}

// Close closes every connection. Every later call returns ErrPoolClosed;
// exchanges already in flight finish first, because Close waits for each
// checked-out Client to come back before closing it. Closing a Client a caller
// still holds would only make that caller's next exchange redial it. Safe to
// call more than once.
func (p *Pool) Close() error {
	var firstErr error
	p.closeOnce.Do(func() {
		close(p.done)
		for range p.all {
			c := <-p.free
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

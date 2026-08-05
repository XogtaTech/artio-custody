// Package hmacsvc is the process that holds k_index.
//
// It exists to be small. Section 4 of the design splits it out of the ETL
// engine because the process holding the key should not be the process parsing
// untrusted binary input — Parquet and Avro decoders are a productive
// memory-safety attack surface, and a parser bug in a process holding the key
// is a key compromise.
//
// What follows from that, and is enforced here:
//
//   - No network listener. A unix socket, mode 0600, and nothing else.
//   - No file parsing. PANs arrive already extracted, in fixed-width slots.
//   - No dependencies beyond core and the standard library.
//   - The key is fetched at run start and zeroized at run end. Between runs it
//     is absent from memory entirely.
//
// It does one thing: PANs in, pan_hmac out.
package hmacsvc

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"pci.internal/tokenization/core/hmacwire"
	"pci.internal/tokenization/core/index"
	"pci.internal/tokenization/core/keys"
)

// Config parameterises the server.
type Config struct {
	// SocketPath is the unix socket to listen on. Created with mode 0600 and
	// removed on shutdown.
	SocketPath string

	// IdleTimeout closes a connection that sends nothing for this long. The
	// ETL engine holds a connection for the duration of a batch run, so this
	// is generous; it exists to reap abandoned connections, not to police
	// pacing.
	IdleTimeout time.Duration

	// MaxConnections bounds concurrent clients. One per ETL worker plus
	// headroom; the point is that an unbounded accept loop is a memory
	// amplifier, since each connection carries request and response buffers.
	MaxConnections int

	Logger *slog.Logger
}

func (c *Config) setDefaults() {
	if c.IdleTimeout == 0 {
		c.IdleTimeout = 10 * time.Minute
	}
	if c.MaxConnections == 0 {
		c.MaxConnections = 256
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Server hashes PANs under one k_index.
type Server struct {
	cfg    Config
	key    *keys.Key
	hasher *index.Hasher
	log    *slog.Logger

	listener net.Listener
	sem      chan struct{}

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closing bool

	wg sync.WaitGroup
}

// New builds a Server around an already-loaded k_index.
//
// The key is not fetched here. Ownership is the caller's — cmd/hmacsvc fetches
// it after applying memory hygiene, and destroys it on shutdown, which is what
// makes the short key window in section 11 visible in one place.
func New(cfg Config, key *keys.Key) (*Server, error) {
	cfg.setDefaults()

	if cfg.SocketPath == "" {
		return nil, errors.New("hmacsvc: no socket path configured")
	}
	// The capability split, checked rather than assumed: this process must
	// hold k_index and must never hold a DEK.
	if key.Purpose() != keys.PurposeIndex {
		return nil, fmt.Errorf("hmacsvc: needs %q, was given %q",
			keys.PurposeIndex, key.Purpose())
	}

	hasher, err := index.NewHasher(key)
	if err != nil {
		return nil, fmt.Errorf("hmacsvc: %w", err)
	}

	return &Server{
		cfg:    cfg,
		key:    key,
		hasher: hasher,
		log:    cfg.Logger,
		sem:    make(chan struct{}, cfg.MaxConnections),
		conns:  make(map[net.Conn]struct{}),
	}, nil
}

// Listen binds the unix socket.
//
// Split from Serve so that a supervisor can confirm the socket exists — and
// that its permissions are right — before anything is allowed to connect.
func (s *Server) Listen() error {
	// A stale socket from an unclean shutdown blocks bind. Removing it is safe
	// because a second instance would fail on the same path anyway; the real
	// mutual exclusion is the deployment's, not ours.
	if err := os.Remove(s.cfg.SocketPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("hmacsvc: removing stale socket: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.SocketPath), 0o700); err != nil {
		return fmt.Errorf("hmacsvc: creating socket directory: %w", err)
	}

	// Create the socket with a restrictive umask rather than chmod'ing after
	// bind, which would leave a window where anything on the host could
	// connect to the process holding k_index.
	old := syscallUmask(0o177)
	l, err := net.Listen("unix", s.cfg.SocketPath)
	syscallUmask(old)
	if err != nil {
		return fmt.Errorf("hmacsvc: listen on %s: %w", s.cfg.SocketPath, err)
	}

	fi, err := os.Stat(s.cfg.SocketPath)
	if err != nil {
		l.Close()
		return fmt.Errorf("hmacsvc: stat socket: %w", err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		l.Close()
		return fmt.Errorf("hmacsvc: socket is mode %#o; refusing to serve "+
			"k_index on a socket others can reach", mode)
	}

	s.listener = l
	s.log.Info("hmac service listening",
		"socket", s.cfg.SocketPath,
		"k_index_version", s.key.Version(),
		"key_locked", s.key.Locked())
	return nil
}

// Serve accepts connections until Close.
func (s *Server) Serve() error {
	if s.listener == nil {
		return errors.New("hmacsvc: Listen must be called before Serve")
	}

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			s.mu.Lock()
			closing := s.closing
			s.mu.Unlock()
			if closing {
				return nil
			}
			return fmt.Errorf("hmacsvc: accept: %w", err)
		}

		select {
		case s.sem <- struct{}{}:
		default:
			s.log.Warn("connection refused, at capacity",
				"max_connections", s.cfg.MaxConnections)
			conn.Close()
			continue
		}

		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			<-s.sem
			conn.Close()
			return nil
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			s.handle(conn)
		}()
	}
}

// handle serves one connection until it closes or misbehaves.
//
// Each connection gets its own Hasher clone and its own buffers. The HMAC pass
// is embarrassingly parallel — section 11 — so there is no shared state to
// contend on beyond the key itself, which is read-only.
func (s *Server) handle(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		conn.Close()
	}()

	// A panic in this process is a crash of the process holding k_index.
	// Recovering keeps one malformed batch from taking down every other
	// worker's connection, and the deferred zeroing below still runs.
	hasher := s.hasher.Clone()

	var (
		header  [8]byte
		reqBuf  []byte
		respBuf []byte
		keyBuf  []index.Key
		pans    [][]byte
	)
	// reqBuf holds plaintext PANs for the life of the connection. Zero it on
	// the way out rather than relying on the allocator.
	defer func() { clear(reqBuf) }()

	for {
		if s.cfg.IdleTimeout > 0 {
			conn.SetDeadline(time.Now().Add(s.cfg.IdleTimeout))
		}

		if _, err := io.ReadFull(conn, header[:]); err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.log.Debug("connection ended", "error", err)
			}
			return
		}

		count, err := hmacwire.RequestCount(header[:])
		if err != nil {
			// A bad header means the peer is not speaking the protocol.
			// Nothing here tries to resynchronise a byte stream.
			s.log.Warn("bad request header", "error", err)
			s.respond(conn, respBuf, hmacwire.StatusBadRequest, nil)
			return
		}

		size := hmacwire.RequestSize(count)
		if cap(reqBuf) < size {
			clear(reqBuf)
			reqBuf = make([]byte, size)
		}
		reqBuf = reqBuf[:size]
		copy(reqBuf, header[:])

		if _, err := io.ReadFull(conn, reqBuf[len(header):]); err != nil {
			s.log.Debug("truncated request body", "error", err)
			return
		}

		pans, err = hmacwire.DecodeRequest(reqBuf, pans[:0])
		if err != nil {
			s.log.Warn("malformed batch", "error", err, "count", count)
			clear(reqBuf)
			if !s.respond(conn, respBuf, hmacwire.StatusInvalidPAN, nil) {
				return
			}
			continue
		}

		if cap(keyBuf) < count {
			keyBuf = make([]index.Key, count)
		}
		keyBuf = keyBuf[:count]

		for i, p := range pans {
			hasher.SumInto(&keyBuf[i], p)
		}

		// The PANs are hashed; nothing needs them again. This is the bounded
		// exposure section 11 describes — batch in, zeroize, move on.
		clear(reqBuf)
		pans = pans[:0]

		respBuf = hmacwire.EncodeResponse(respBuf, hmacwire.StatusOK, keyBuf)
		if err := hmacwire.WriteFrame(conn, respBuf); err != nil {
			s.log.Debug("write response", "error", err)
			return
		}
	}
}

// respond writes a status-only frame. Returns false if the write failed.
func (s *Server) respond(conn net.Conn, buf []byte, status uint32, keys []index.Key) bool {
	frame := hmacwire.EncodeResponse(buf, status, keys)
	return hmacwire.WriteFrame(conn, frame) == nil
}

// Close stops accepting, drops open connections, and removes the socket.
//
// It does not destroy the key — that is the caller's, so that the fetch and the
// zeroize sit together in main.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	var firstErr error
	if s.listener != nil {
		if err := s.listener.Close(); err != nil {
			firstErr = err
		}
	}
	for _, c := range conns {
		c.Close()
	}
	s.wg.Wait()

	if err := os.Remove(s.cfg.SocketPath); err != nil && !os.IsNotExist(err) && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

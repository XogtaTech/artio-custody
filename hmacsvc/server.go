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
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/xogtatech/artio-custody/core/hmacwire"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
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

// Server hashes PANs under one or more k_index versions.
//
// More than one only during a rotation. Section 10.1 step A2 enables dual-write
// so that assignments made while the v2 index is being built land in both
// generations — and that needs both keys resident here, because this is the
// only process permitted to hold any of them.
type Server struct {
	cfg     Config
	keys    map[int]*keys.Key
	hashers map[int]*index.Hasher
	log     *slog.Logger

	listener net.Listener
	sem      chan struct{}

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closing bool

	wg sync.WaitGroup
}

// New builds a Server around already-loaded k_index versions.
//
// Keys are not fetched here. Ownership is the caller's — cmd/hmacsvc fetches
// them after applying memory hygiene, and destroys them on shutdown, which is
// what makes the short key window in section 11 visible in one place.
//
// A request that names no version is answered only while there is one key. With another
// one, for a rotation or in a key set, the caller has to say which.
func New(cfg Config, keyList ...*keys.Key) (*Server, error) {
	cfg.setDefaults()

	if cfg.SocketPath == "" {
		return nil, errors.New("hmacsvc: no socket path configured")
	}
	if len(keyList) == 0 {
		return nil, errors.New("hmacsvc: at least one k_index version is required")
	}

	s := &Server{
		cfg:     cfg,
		keys:    make(map[int]*keys.Key, len(keyList)),
		hashers: make(map[int]*index.Hasher, len(keyList)),
		log:     cfg.Logger,
		sem:     make(chan struct{}, cfg.MaxConnections),
		conns:   make(map[net.Conn]struct{}),
	}

	for _, key := range keyList {
		// The capability split, checked rather than assumed: this process must
		// hold k_index and must never hold a DEK.
		if key.Purpose() != keys.PurposeIndex {
			return nil, fmt.Errorf("hmacsvc: needs %q, was given %q",
				keys.PurposeIndex, key.Purpose())
		}
		if key.Version() < 1 || key.Version() > math.MaxUint16 {
			return nil, fmt.Errorf("hmacsvc: k_index v%d does not fit a request, which has 16 bits for it", key.Version())
		}
		if _, dup := s.keys[key.Version()]; dup {
			return nil, fmt.Errorf("hmacsvc: k_index v%d supplied twice", key.Version())
		}
		hasher, err := index.NewHasher(key)
		if err != nil {
			return nil, fmt.Errorf("hmacsvc: %w", err)
		}
		s.keys[key.Version()] = key
		s.hashers[key.Version()] = hasher
	}
	return s, nil
}

// Versions lists the loaded k_index versions.
func (s *Server) Versions() []int {
	out := make([]int, 0, len(s.hashers))
	for v := range s.hashers {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// versionFor is the version a request is answered under, or zero for none: zero stands
// for the only one there is.
func (s *Server) versionFor(version uint16) uint16 {
	if version == 0 && len(s.hashers) == 1 {
		return uint16(s.Versions()[0]) // #nosec G115 -- New refuses a version that does not fit
	}
	if s.hashers[int(version)] == nil {
		return 0
	}
	return version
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
		"k_index_versions", s.Versions(),
		"key_locked", s.keys[s.Versions()[0]].Locked())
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
		// Counted under the lock that Close takes to set closing, so a
		// connection accepted here is either counted before Close waits or
		// refused above. Added after unlocking, it could be counted after
		// Wait had already returned, and Close would return while it was
		// still being handled, with the key its caller destroys next.
		s.wg.Add(1)
		s.mu.Unlock()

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

	// Each connection gets its own Hasher per version. index.Hasher carries
	// HMAC state between calls so the key schedule is not rebuilt per row,
	// which makes it explicitly unsafe to share across goroutines.
	clones := make(map[int]*index.Hasher, len(s.hashers))
	for v, h := range s.hashers {
		clones[v] = h.Clone()
	}
	var (
		header  [hmacwire.RequestHeaderLen]byte
		reqBuf  []byte
		respBuf []byte
		keyBuf  []index.Key
		keyBufB []index.Key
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
			s.respond(conn, respBuf, hmacwire.StatusBadRequest)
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

		var keyA, keyB uint16
		pans, keyA, keyB, err = hmacwire.DecodeRequest(reqBuf, pans[:0])
		if err != nil {
			s.log.Warn("malformed batch", "error", err, "count", count)
			clear(reqBuf)
			if !s.respond(conn, respBuf, hmacwire.StatusInvalidPAN) {
				return
			}
			continue
		}

		askedA := keyA
		keyA = s.versionFor(keyA)
		if keyA == 0 || (keyB != 0 && s.versionFor(keyB) == 0) {
			s.log.Warn("no such k_index version here, or none named where there are more than one", "asked", askedA, "second", keyB, "here", s.Versions())
			clear(reqBuf)
			if !s.respond(conn, respBuf, hmacwire.StatusVersion) {
				return
			}
			continue
		}
		hasherA, hasherB := clones[int(keyA)], (*index.Hasher)(nil)
		if keyB != 0 {
			hasherB = clones[int(keyB)]
		}

		if cap(keyBuf) < count {
			keyBuf = make([]index.Key, count)
		}
		keyBuf = keyBuf[:count]
		for i, p := range pans {
			hasherA.SumInto(&keyBuf[i], p)
		}

		// The second version, from the same copy of the batch. Dual-write is
		// only cheap if the PAN crosses the boundary once.
		if hasherB != nil {
			if cap(keyBufB) < count {
				keyBufB = make([]index.Key, count)
			}
			keyBufB = keyBufB[:count]
			for i, p := range pans {
				hasherB.SumInto(&keyBufB[i], p)
			}
		}

		// The PANs are hashed; nothing needs them again. This is the bounded
		// exposure section 11 describes — batch in, zeroize, move on.
		clear(reqBuf)
		pans = pans[:0]

		if hasherB != nil {
			respBuf = hmacwire.EncodeResponse(respBuf, hmacwire.StatusOK, keyA, keyB, keyBuf, keyBufB)
		} else {
			respBuf = hmacwire.EncodeResponse(respBuf, hmacwire.StatusOK, keyA, 0, keyBuf)
		}
		if err := hmacwire.WriteFrame(conn, respBuf); err != nil {
			s.log.Debug("write response", "error", err)
			return
		}
	}
}

// respond writes a status-only frame. Returns false if the write failed.
func (s *Server) respond(conn net.Conn, buf []byte, status uint32) bool {
	frame := hmacwire.EncodeResponse(buf, status, 0, 0)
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

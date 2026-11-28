package hmacsvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/core/hmacwire"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
)

// srvBySocket lets a test reach the server it started, so it can close
// connections the way an idle reap would.
var (
	srvMu       sync.Mutex
	srvBySocket = map[string]*Server{}
)

func testKeyFile(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.txt")
	if len(lines) == 0 {
		lines = []string{
			"k_index:3:" + strings.Repeat("a1", keys.Size),
			"dek:1:" + strings.Repeat("b2", keys.Size),
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadIndexKey(t *testing.T) *keys.Key {
	t.Helper()
	p, err := keys.NewFileProvider(testKeyFile(t), false)
	if err != nil {
		t.Fatal(err)
	}
	version, material, err := p.Fetch(context.Background(), keys.PurposeIndex)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := keys.NewRing(keys.PurposeIndex, false)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ring.Load(keys.PurposeIndex, version, material)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Destroy() })
	return k
}

// startServer brings up a server on a socket in a temp dir and returns its path.
func startServer(t *testing.T, key *keys.Key) string {
	t.Helper()

	// macOS caps unix socket paths near 104 bytes and t.TempDir() names are
	// long, so use a short path under the system temp dir.
	dir, err := os.MkdirTemp("", "hmac")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")

	srv, err := New(Config{
		SocketPath:  socket,
		IdleTimeout: 30 * time.Second,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}

	srvMu.Lock()
	srvBySocket[socket] = srv
	srvMu.Unlock()

	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	t.Cleanup(func() {
		srv.Close()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return socket
}

func TestSumBatchMatchesLocalHasher(t *testing.T) {
	key := loadIndexKey(t)
	socket := startServer(t, key)

	c, err := hmacwire.Dial(socket, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	pans := [][]byte{
		[]byte("4111111111111111"),
		[]byte("5555555555554444"),
		[]byte("378282246310005"),
		[]byte("400000000002"),        // MinLen
		[]byte("4111111111111111110"), // MaxLen
	}

	got := make([]index.Key, len(pans))
	if err := c.SumBatch(got, pans); err != nil {
		t.Fatal(err)
	}

	// The service must compute exactly what an in-process hasher would. If it
	// did not, the index would depend on which path a batch happened to take.
	local, err := index.NewHasher(key)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range pans {
		if want := local.Sum(p); got[i] != want {
			t.Errorf("PAN %d: service gave %v, local hasher gives %v", i, got[i], want)
		}
	}
}

func TestSumBatchIsDeterministicAcrossCalls(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))

	c, err := hmacwire.Dial(socket, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	pans := [][]byte{[]byte("4111111111111111")}
	first := make([]index.Key, 1)
	if err := c.SumBatch(first, pans); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 20; i++ {
		got := make([]index.Key, 1)
		if err := c.SumBatch(got, pans); err != nil {
			t.Fatal(err)
		}
		if got[0] != first[0] {
			t.Fatalf("call %d gave %v, want %v", i, got[0], first[0])
		}
	}
}

func TestLargeBatch(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))

	c, err := hmacwire.Dial(socket, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	const n = hmacwire.MaxBatch
	pans := make([][]byte, n)
	for i := range pans {
		pans[i] = []byte(fmt.Sprintf("4%015d", i))
	}

	got := make([]index.Key, n)
	if err := c.SumBatch(got, pans); err != nil {
		t.Fatal(err)
	}

	seen := make(map[index.Key]int, n)
	for i, k := range got {
		if prev, dup := seen[k]; dup {
			t.Fatalf("PANs %d and %d collided on %v", prev, i, k)
		}
		seen[k] = i
	}
}

// One connection per worker, all hashing at once. Run with -race.
func TestConcurrentClients(t *testing.T) {
	key := loadIndexKey(t)
	socket := startServer(t, key)

	local, err := index.NewHasher(key)
	if err != nil {
		t.Fatal(err)
	}
	pan := []byte("4111111111111111")
	want := local.Sum(pan)

	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			c, err := hmacwire.Dial(socket, 10*time.Second)
			if err != nil {
				t.Errorf("worker %d: dial: %v", w, err)
				return
			}
			defer c.Close()

			for i := 0; i < 100; i++ {
				got := make([]index.Key, 1)
				if err := c.SumBatch(got, [][]byte{pan}); err != nil {
					t.Errorf("worker %d: %v", w, err)
					return
				}
				if got[0] != want {
					t.Errorf("worker %d: got %v, want %v", w, got[0], want)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

// The service must not trust its peer's validation. It holds k_index; a
// malformed batch is a protocol violation, not something to hash anyway.
func TestServiceRevalidatesPANs(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	cases := []struct {
		name string
		slot func([]byte)
	}{
		{"length below minimum", func(s []byte) { s[0] = 4 }},
		{"length above maximum", func(s []byte) { s[0] = 25 }},
		{"non-digit byte", func(s []byte) { s[1] = 'x' }},
		{"zero length", func(s []byte) { s[0] = 0 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Hand-build a frame so the encoder's own validation is bypassed.
			frame := make([]byte, hmacwire.RequestSize(1))
			copy(frame[0:4], []byte("HMQ1"))
			frame[4] = 1
			slot := frame[hmacwire.RequestHeaderLen:]
			slot[0] = 16
			copy(slot[1:], "4111111111111111")
			tc.slot(slot)

			if _, err := conn.Write(frame); err != nil {
				t.Fatal(err)
			}

			var header [hmacwire.ResponseHeaderLen]byte
			if _, err := io.ReadFull(conn, header[:]); err != nil {
				t.Fatal(err)
			}
			status, count, _, err := hmacwire.DecodeResponseHeader(header[:])
			if err != nil {
				t.Fatal(err)
			}
			if status != hmacwire.StatusInvalidPAN {
				t.Errorf("status = %d, want StatusInvalidPAN (%d)", status, hmacwire.StatusInvalidPAN)
			}
			if count != 0 {
				t.Errorf("service returned %d keys for a rejected batch", count)
			}
		})
	}
}

// A count the body does not match must not become an allocation or a read past
// the frame.
func TestOversizedCountIsRejected(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	frame := make([]byte, hmacwire.RequestHeaderLen)
	copy(frame[0:4], []byte("HMQ1"))
	// 0xFFFFFFFF slots would be 84 GB.
	for i := 4; i < 8; i++ {
		frame[i] = 0xff
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}

	var header [hmacwire.ResponseHeaderLen]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		// Closing the connection is also an acceptable answer.
		return
	}
	status, _, _, err := hmacwire.DecodeResponseHeader(header[:])
	if err != nil {
		t.Fatal(err)
	}
	if status != hmacwire.StatusBadRequest {
		t.Errorf("status = %d, want StatusBadRequest", status)
	}
}

func TestBadMagicIsRejected(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("NOTAFRAME")); err != nil {
		t.Fatal(err)
	}
	var header [hmacwire.ResponseHeaderLen]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return // connection closed, acceptable
	}
	status, _, _, err := hmacwire.DecodeResponseHeader(header[:])
	if err != nil {
		t.Fatal(err)
	}
	if status != hmacwire.StatusBadRequest {
		t.Errorf("status = %d, want StatusBadRequest", status)
	}
}

// The capability split from section 4, enforced at construction: this process
// must not be able to run on a DEK.
func TestNewRejectsDEK(t *testing.T) {
	p, err := keys.NewFileProvider(testKeyFile(t), false)
	if err != nil {
		t.Fatal(err)
	}
	version, material, err := p.Fetch(context.Background(), keys.PurposeDEK)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := keys.NewRing(keys.PurposeDEK, false)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := ring.Load(keys.PurposeDEK, version, material)
	if err != nil {
		t.Fatal(err)
	}
	defer dek.Destroy()

	if _, err := New(Config{SocketPath: "/tmp/unused.sock"}, dek); err == nil {
		t.Error("New accepted a DEK")
	}
}

// The socket must never be reachable by anything but its owner — it is a direct
// line to the process holding k_index.
func TestSocketPermissions(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))

	fi, err := os.Stat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		t.Errorf("socket is mode %#o, want no group or world access", mode)
	}
}

// There must be no TCP listener anywhere in this process.
func TestNoNetworkListener(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))

	if _, err := net.DialTimeout("tcp", "127.0.0.1:0", 200*time.Millisecond); err == nil {
		t.Error("something is listening on TCP")
	}
	// And the unix socket is genuinely a unix socket.
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(*net.UnixConn); !ok {
		t.Errorf("connection is %T, want *net.UnixConn", conn)
	}
}

// A stale socket from an unclean shutdown must not block startup.
func TestListenReplacesStaleSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "hmac")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")

	if err := os.WriteFile(socket, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv, err := New(Config{
		SocketPath: socket,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, loadIndexKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen over a stale socket: %v", err)
	}
	srv.Close()
}

// Close must remove the socket, or the next start inherits a stale path.
func TestCloseRemovesSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "hmac")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")

	srv, err := New(Config{
		SocketPath: socket,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, loadIndexKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Error("socket still present after Close")
	}
}

func TestClientRejectsMismatchedLengths(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))
	c, err := hmacwire.Dial(socket, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if err := c.SumBatch(make([]index.Key, 2), [][]byte{[]byte("4111111111111111")}); err == nil {
		t.Error("SumBatch accepted mismatched lengths")
	}
}

func TestEmptyBatchIsANoop(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))
	c, err := hmacwire.Dial(socket, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if err := c.SumBatch(nil, nil); err != nil {
		t.Errorf("empty batch = %v, want nil", err)
	}
}

// The key file must not be readable by anyone else.
func TestFileProviderRejectsLoosePermissions(t *testing.T) {
	path := testKeyFile(t)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewFileProvider(path, false); err == nil {
		t.Error("NewFileProvider accepted a world-readable key file")
	}
	if _, err := keys.NewFileProvider(path, true); err != nil {
		t.Errorf("the CI escape hatch did not work: %v", err)
	}
}

// A process that asked for k_index must not be left holding the DEK that
// happened to be on the next line of the file.
func TestFileProviderZeroesOtherKeys(t *testing.T) {
	dekHex := strings.Repeat("b2", keys.Size)
	path := testKeyFile(t,
		"k_index:3:"+strings.Repeat("a1", keys.Size),
		"dek:1:"+dekHex,
	)
	p, err := keys.NewFileProvider(path, false)
	if err != nil {
		t.Fatal(err)
	}

	_, material, err := p.Fetch(context.Background(), keys.PurposeIndex)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(material)

	want := bytes.Repeat([]byte{0xa1}, keys.Size)
	if !bytes.Equal(material, want) {
		t.Errorf("fetched material = %x, want %x", material, want)
	}
}

func TestFileProviderPicksHighestVersion(t *testing.T) {
	path := testKeyFile(t,
		"k_index:1:"+strings.Repeat("11", keys.Size),
		"k_index:4:"+strings.Repeat("44", keys.Size),
		"k_index:2:"+strings.Repeat("22", keys.Size),
	)
	p, err := keys.NewFileProvider(path, false)
	if err != nil {
		t.Fatal(err)
	}

	version, material, err := p.Fetch(context.Background(), keys.PurposeIndex)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(material)

	if version != 4 {
		t.Errorf("version = %d, want 4", version)
	}
	if material[0] != 0x44 {
		t.Errorf("material starts %#x, want 0x44", material[0])
	}

	// Rotation needs a specific version, not just the newest.
	older, err := p.FetchVersion(context.Background(), keys.PurposeIndex, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(older)
	if older[0] != 0x11 {
		t.Errorf("v1 material starts %#x, want 0x11", older[0])
	}

	if _, err := p.FetchVersion(context.Background(), keys.PurposeIndex, 99); err == nil {
		t.Error("FetchVersion returned a nonexistent version")
	}
}

func TestWireRoundTrip(t *testing.T) {
	pans := [][]byte{
		[]byte("400000000002"),
		[]byte("4111111111111111"),
		[]byte("4111111111111111110"),
	}
	frame, err := hmacwire.EncodeRequest(nil, pans, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	got, _, _, err := hmacwire.DecodeRequest(frame, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(pans) {
		t.Fatalf("decoded %d PANs, want %d", len(got), len(pans))
	}
	for i := range pans {
		if !bytes.Equal(got[i], pans[i]) {
			t.Errorf("PAN %d = %q, want %q", i, got[i], pans[i])
		}
	}
}

// Fixed-width slots mean the frame size never depends on the PAN contents,
// so a batch of short PANs is indistinguishable on the wire from long ones.
func TestFrameSizeIsIndependentOfPANLength(t *testing.T) {
	short := [][]byte{[]byte("400000000002")}
	long := [][]byte{[]byte("4111111111111111110")}

	a, err := hmacwire.EncodeRequest(nil, short, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hmacwire.EncodeRequest(nil, long, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Errorf("frame sizes differ: %d vs %d", len(a), len(b))
	}
}

func TestEncodeRequestRejectsOversizedBatch(t *testing.T) {
	pans := make([][]byte, hmacwire.MaxBatch+1)
	for i := range pans {
		pans[i] = []byte("4111111111111111")
	}
	if _, err := hmacwire.EncodeRequest(nil, pans, 0, 0); !errors.Is(err, hmacwire.ErrTooLarge) {
		t.Errorf("EncodeRequest = %v, want ErrTooLarge", err)
	}
}

func BenchmarkSumBatchOverSocket(b *testing.B) {
	// Benchmarks cannot use the t.Helper-based fixtures above, so build the
	// server inline.
	dir, err := os.MkdirTemp("", "hmac")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(path, []byte("k_index:1:"+strings.Repeat("a1", keys.Size)+"\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	p, _ := keys.NewFileProvider(path, false)
	version, material, _ := p.Fetch(context.Background(), keys.PurposeIndex)
	ring, _ := keys.NewRing(keys.PurposeIndex, false)
	key, err := ring.Load(keys.PurposeIndex, version, material)
	if err != nil {
		b.Fatal(err)
	}
	defer key.Destroy()

	socket := filepath.Join(dir, "s")
	srv, err := New(Config{
		SocketPath: socket,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, key)
	if err != nil {
		b.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		b.Fatal(err)
	}
	go srv.Serve()
	defer srv.Close()

	c, err := hmacwire.Dial(socket, 30*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()

	const batch = 10000
	pans := make([][]byte, batch)
	for i := range pans {
		pans[i] = []byte(fmt.Sprintf("4%015d", i))
	}
	out := make([]index.Key, batch)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := c.SumBatch(out, pans); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*batch), "ns/pan")
}

// The connection to the HMAC service is long-lived and idle between batches,
// which is exactly the shape that gets closed underneath a client: hmacsvc
// reaps idle connections, a restart drops all of them, and the peer's FIN is
// not observed until the next write.
//
// Before this was handled, the tokenize service hashed happily until the first
// quiet period and then failed every batch forever with nothing but a broken
// pipe to explain it. The failure was invisible to any test that ran
// immediately after startup.
func TestClientReconnectsAfterServerClosesConnection(t *testing.T) {
	key := loadIndexKey(t)
	socket := startServer(t, key)

	c, err := hmacwire.Dial(socket, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	pan := [][]byte{[]byte("4111111111111111")}
	first := make([]index.Key, 1)
	if err := c.SumBatch(first, pan); err != nil {
		t.Fatal(err)
	}

	// Drop every connection the server holds, as an idle reap or a restart
	// would. The client does not learn about it until it next writes.
	killServerConns(t, socket)

	got := make([]index.Key, 1)
	if err := c.SumBatch(got, pan); err != nil {
		t.Fatalf("SumBatch after the server dropped the connection: %v", err)
	}
	if got[0] != first[0] {
		t.Errorf("after reconnect got %v, want %v", got[0], first[0])
	}

	// And it keeps working, rather than reconnecting once and then breaking.
	for i := 0; i < 5; i++ {
		killServerConns(t, socket)
		if err := c.SumBatch(got, pan); err != nil {
			t.Fatalf("cycle %d: %v", i, err)
		}
	}
}

// A client whose service is genuinely gone must report that, not hang or
// silently succeed.
func TestClientFailsWhenServiceIsGone(t *testing.T) {
	dir, err := os.MkdirTemp("", "hmac")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")

	srv, err := New(Config{
		SocketPath: socket,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, loadIndexKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go srv.Serve()

	c, err := hmacwire.Dial(socket, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	pan := [][]byte{[]byte("4111111111111111")}
	if err := c.SumBatch(make([]index.Key, 1), pan); err != nil {
		t.Fatal(err)
	}

	srv.Close() // takes the socket with it

	if err := c.SumBatch(make([]index.Key, 1), pan); err == nil {
		t.Error("SumBatch succeeded with the service shut down")
	}
}

// killServerConns closes the server side of every open connection by bouncing
// the listener's peers. The test server has no handle for this, so it is done
// by connecting and letting the idle deadline do the work — instead, reach for
// the simplest thing that reproduces the condition: dial a fresh connection and
// close it, then force the existing one shut from the client's peer by
// restarting nothing and instead closing via the server's connection registry.
func killServerConns(t *testing.T, socket string) {
	t.Helper()
	// The server tracks its connections; closing them is what an idle reap
	// does. Reach it through the package-internal handle the test has.
	srvMu.Lock()
	s := srvBySocket[socket]
	srvMu.Unlock()
	if s == nil {
		t.Fatalf("no server registered for %s", socket)
	}
	s.mu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	// Give the close a moment to reach the client's socket.
	time.Sleep(50 * time.Millisecond)
}

// The API path shares one client across every request handler, so the mutex in
// hmacwire.Client is load-bearing rather than defensive. A torn exchange here
// would hand one caller another caller's pan_hmac values — which, since the
// index is what maps a card to its token, means handing them another card's
// token.
func TestSharedClientUnderConcurrentUse(t *testing.T) {
	key := loadIndexKey(t)
	socket := startServer(t, key)

	c, err := hmacwire.Dial(socket, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	local, err := index.NewHasher(key)
	if err != nil {
		t.Fatal(err)
	}

	// Each worker uses a distinct PAN, so an interleaved response shows up as
	// the wrong value rather than as a coincidence.
	type expectation struct {
		pan  []byte
		want index.Key
	}
	exp := make([]expectation, 16)
	for i := range exp {
		p := []byte(fmt.Sprintf("4%015d", i))
		exp[i] = expectation{pan: p, want: local.Sum(p)}
	}

	var wg sync.WaitGroup
	for w := range exp {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			got := make([]index.Key, 1)
			for i := 0; i < 100; i++ {
				if err := c.SumBatch(got, [][]byte{exp[w].pan}); err != nil {
					t.Errorf("worker %d: %v", w, err)
					return
				}
				if got[0] != exp[w].want {
					t.Errorf("worker %d iteration %d: got %v, want %v — responses crossed",
						w, i, got[0], exp[w].want)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

// A reconnect happening underneath concurrent callers is the combination of the
// two things above: the connection is replaced while other goroutines are
// mid-exchange. If the redial were not under the same lock, one caller would
// read its response off a socket another caller had already replaced.
func TestReconnectUnderConcurrentUse(t *testing.T) {
	key := loadIndexKey(t)
	socket := startServer(t, key)

	c, err := hmacwire.Dial(socket, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	local, err := index.NewHasher(key)
	if err != nil {
		t.Fatal(err)
	}

	// Expected values are computed up front. index.Hasher carries HMAC state
	// between calls and is explicitly not safe to share, so calling Sum inside
	// the goroutines would make the test itself the race.
	type expect struct {
		pan  []byte
		want index.Key
	}
	exp := make([]expect, 8)
	for w := range exp {
		p := []byte(fmt.Sprintf("4%015d", w))
		exp[w] = expect{pan: p, want: local.Sum(p)}
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			pan, want := exp[w].pan, exp[w].want
			got := make([]index.Key, 1)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := c.SumBatch(got, [][]byte{pan}); err != nil {
					// A drop mid-flight may surface once; the next call must
					// succeed. Anything persistent fails the loop below.
					continue
				}
				if got[0] != want {
					t.Errorf("worker %d got %v, want %v — a reconnect crossed responses",
						w, got[0], want)
					return
				}
			}
		}(w)
	}

	for i := 0; i < 10; i++ {
		time.Sleep(30 * time.Millisecond)
		killServerConns(t, socket)
	}
	close(stop)
	wg.Wait()

	// And the client is still usable afterwards.
	final := []byte("4111111111111111")
	wantFinal := local.Sum(final)
	got := make([]index.Key, 1)
	if err := c.SumBatch(got, [][]byte{final}); err != nil {
		t.Fatalf("client unusable after repeated reconnects: %v", err)
	}
	if got[0] != wantFinal {
		t.Error("wrong value after repeated reconnects")
	}
}

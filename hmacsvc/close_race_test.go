package hmacsvc

import (
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Close must not return while a connection it accepted is still being
// handled: the caller destroys the key next, and a handler still running
// would hash with it. Serve counted a connection in s.wg only after letting
// go of the lock that Close takes to set closing, so a connection accepted
// just before Close could be added to the WaitGroup after Close had started
// waiting on it — Wait returned with the handler still running. The race
// detector reports that as Add racing Wait (CI caught it in
// TestEmptyBatchIsANoop); this test dials continuously while the server
// closes, a thousand times over, and checks after each Close that no handler
// still holds a connection slot. Run with -race; the window is narrow, and
// before the fix it failed about one run in three.
func TestCloseWaitsForConnectionsAcceptedAsItCloses(t *testing.T) {
	key := loadIndexKey(t)
	for i := 0; i < 1000; i++ {
		dir, err := os.MkdirTemp("", "hmac")
		if err != nil {
			t.Fatal(err)
		}
		socket := filepath.Join(dir, "s")
		srv, err := New(Config{
			SocketPath:  socket,
			IdleTimeout: time.Second,
			Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Listen(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- srv.Serve() }()

		stop := make(chan struct{})
		var dialers sync.WaitGroup
		for d := 0; d < 4; d++ {
			dialers.Add(1)
			go func() {
				defer dialers.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					c, err := net.Dial("unix", socket)
					if err != nil {
						continue
					}
					c.Close()
				}
			}()
		}
		time.Sleep(time.Millisecond)
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
		close(stop)
		dialers.Wait()
		if err := <-done; err != nil {
			t.Fatalf("Serve: %v", err)
		}
		// Every handler gives its slot back before it is done; Close waited
		// for all of them and Serve has returned, so none may still hold one.
		if n := len(srv.sem); n != 0 {
			t.Fatalf("iteration %d: Close returned with %d connections still being handled", i, n)
		}
		os.RemoveAll(dir)
	}
}

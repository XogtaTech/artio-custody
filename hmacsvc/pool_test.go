package hmacsvc

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/core/hmacwire"
	"github.com/xogtatech/artio-custody/core/index"
)

// A pool must compute exactly what a single client does, for both the
// ordinary call and the rotation's two-version call.
func TestPoolRoundTrip(t *testing.T) {
	key := loadIndexKey(t)
	socket := startServer(t, key)

	p, err := hmacwire.DialPool(socket, 4, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Size() != 4 {
		t.Fatalf("Size = %d, want 4", p.Size())
	}

	local, err := index.NewHasher(key)
	if err != nil {
		t.Fatal(err)
	}
	pans := [][]byte{
		[]byte("4111111111111111"),
		[]byte("5555555555554444"),
		[]byte("378282246310005"),
	}
	got := make([]index.Key, len(pans))
	if err := p.SumBatch(got, pans); err != nil {
		t.Fatal(err)
	}
	for i, pan := range pans {
		if want := local.Sum(pan); got[i] != want {
			t.Errorf("PAN %d: pool gave %v, local hasher gives %v", i, got[i], want)
		}
	}

	// The length checks are the client's, and the pool must not bypass them.
	if err := p.SumBatch(make([]index.Key, 1), pans); err == nil {
		t.Error("pool accepted mismatched lengths")
	}
	if err := p.SumBatch(nil, nil); err != nil {
		t.Errorf("empty batch: %v", err)
	}
}

// Many goroutines share one pool, each with distinct PANs and multi-row
// batches, so a crossed response shows up as a wrong value. The connections
// are also dropped underneath the callers partway through: each pooled client
// must redial on its own.
func TestPoolUnderConcurrentUse(t *testing.T) {
	key := loadIndexKey(t)
	socket := startServer(t, key)

	p, err := hmacwire.DialPool(socket, 4, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	local, err := index.NewHasher(key)
	if err != nil {
		t.Fatal(err)
	}

	const workers, rows = 16, 32
	pans := make([][][]byte, workers)
	want := make([][]index.Key, workers)
	for w := range pans {
		for r := 0; r < rows; r++ {
			pan := []byte(fmt.Sprintf("4%03d%012d", w, r))
			pans[w] = append(pans[w], pan)
			want[w] = append(want[w], local.Sum(pan))
		}
	}

	run := func(iterations int) {
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				got := make([]index.Key, rows)
				for i := 0; i < iterations; i++ {
					if err := p.SumBatch(got, pans[w]); err != nil {
						t.Errorf("worker %d: %v", w, err)
						return
					}
					for r := range got {
						if got[r] != want[w][r] {
							t.Errorf("worker %d iteration %d row %d: responses crossed", w, i, r)
							return
						}
					}
				}
			}(w)
		}
		wg.Wait()
	}

	run(50)
	// Every pooled connection is now dead from the server's side; none of the
	// callers may see it.
	killServerConns(t, socket)
	run(50)
}

func TestPoolClose(t *testing.T) {
	socket := startServer(t, loadIndexKey(t))
	p, err := hmacwire.DialPool(socket, 2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	err = p.SumBatch(make([]index.Key, 1), [][]byte{[]byte("4111111111111111")})
	if !errors.Is(err, hmacwire.ErrPoolClosed) {
		t.Errorf("SumBatch after Close = %v, want ErrPoolClosed", err)
	}
}

func TestDialPoolFailsWithoutService(t *testing.T) {
	if _, err := hmacwire.DialPool("/nonexistent/hmac.sock", 2, time.Second); err == nil {
		t.Error("DialPool succeeded with no service")
	}
	if _, err := hmacwire.DialPool("/nonexistent/hmac.sock", 0, time.Second); err == nil {
		t.Error("DialPool accepted a size of zero")
	}
}

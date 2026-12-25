package hmacsvc

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/core/hmacwire"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
)

// version is a k_index: its number, and what tells it from another of that number.
type version struct {
	number int
	fill   byte
}

func (v version) key(t testing.TB) *keys.Key {
	t.Helper()
	ring, err := keys.NewRing(keys.PurposeIndex, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	for i := range material {
		material[i] = v.fill + byte(i)
	}
	k, err := ring.Load(keys.PurposeIndex, v.number, material)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func shortSocket(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hmac")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

func serve(t testing.TB, socket string, versions ...version) (stop func()) {
	t.Helper()
	var loaded []*keys.Key
	for _, v := range versions {
		loaded = append(loaded, v.key(t))
	}
	srv, err := New(Config{SocketPath: socket, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, loaded...)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	return func() {
		_ = srv.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

// A service that comes back with another key under either of the versions asked for is
// refused on every connection, and for good; one with the same keys is not noticed.
func TestAPoolIsHeldToTheKeysItBeganWith(t *testing.T) {
	live, next := version{1, 10}, version{2, 20}
	card := [][]byte{[]byte("4111111111111111")}
	for _, c := range []struct {
		name   string
		dual   bool
		before []version
		named  uint16
		after  []version
		refuse bool
	}{
		{"the same", false, []version{live, next}, 1, []version{live, next}, false},
		{"the same, and one more", false, []version{live, next}, 1, []version{live, next, {3, 30}}, false},
		{"in another order", false, []version{live, next}, 1, []version{next, live}, false},
		{"the only one, and another now", false, []version{live}, 0, []version{next}, true},
		{"another key of the same number", false, []version{live, next}, 1, []version{{1, 99}, next}, true},
		{"the next one is another, and is not asked for", false, []version{live, next}, 1, []version{live, {2, 99}}, false},
		{"dual: the same", true, []version{live, next}, 1, []version{live, next}, false},
		{"dual: in another order", true, []version{live, next}, 1, []version{next, live}, false},
		{"dual: the next one is another", true, []version{live, next}, 1, []version{live, {2, 99}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			socket := shortSocket(t)
			stop := serve(t, socket, c.before...)
			p, err := hmacwire.DialPool(socket, 3, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			p.Use(c.named)
			second := uint16(0)
			if c.dual {
				second = 2
			}
			ask := func() (a, b index.Key, err error) {
				dst, dual := make([]index.Key, 1), []index.Key(nil)
				if c.dual {
					dual = make([]index.Key, 1)
				}
				err = p.SumBatchVersions(dst, dual, card, 0, second)
				if c.dual {
					b = dual[0]
				}
				return dst[0], b, err
			}
			if err := p.Check(second); err != nil {
				t.Fatal(err)
			}
			a, b, err := ask()
			if err != nil {
				t.Fatal(err)
			}
			stop()
			stop = serve(t, socket, c.after...)
			for range 7 {
				gotA, gotB, err := ask()
				if !c.refuse && (err != nil || gotA != a || gotB != b) {
					t.Fatalf("err = %v, or another value", err)
				}
				if c.refuse && (!errors.Is(err, hmacwire.ErrOtherKey) || gotA != (index.Key{}) || gotB != (index.Key{})) {
					t.Fatalf("err = %v, and %x %x", err, gotA, gotB)
				}
			}
			// The right keys again are not enough: this process has to be started again.
			stop()
			stop = serve(t, socket, c.before...)
			defer stop()
			if _, _, err := ask(); (err != nil) != c.refuse {
				t.Errorf("with the first keys again: err = %v", err)
			}
			if err := p.Check(second); errors.Is(err, hmacwire.ErrOtherKey) != c.refuse {
				t.Errorf("Check: %v", err)
			}
		})
	}
}

// The largest request has a slot for the check, and one PAN more is refused here.
func TestTheLargestRequest(t *testing.T) {
	socket := shortSocket(t)
	defer serve(t, socket, version{1, 10})()
	c, err := hmacwire.Dial(socket, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pans := make([][]byte, hmacwire.MaxPANs+1)
	for i := range pans {
		pans[i] = []byte("4111111111111111")
	}
	if err := c.SumBatch(make([]index.Key, len(pans)-1), pans[1:]); err != nil {
		t.Error(err)
	}
	if err := c.SumBatch(make([]index.Key, len(pans)), pans); !errors.Is(err, hmacwire.ErrTooLarge) {
		t.Errorf("err = %v", err)
	}
}

// Of two keys the caller has to say which: a guess would be a second token for every card.
func TestTwoKeysAndNoneNamed(t *testing.T) {
	socket := shortSocket(t)
	defer serve(t, socket, version{4, 10}, version{7, 20})()
	p, err := hmacwire.DialPool(socket, 1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	card, dst := [][]byte{[]byte("4111111111111111")}, make([]index.Key, 1)
	want := hmacwire.StatusError{Status: hmacwire.StatusVersion}
	for _, v := range []uint16{0, 5} {
		if err := p.SumBatchVersions(dst, nil, card, v, 0); !errors.Is(err, want) || dst[0] != (index.Key{}) {
			t.Errorf("v%d: err = %v, %x", v, err, dst[0])
		}
	}
	p.Use(7)
	if err := p.SumBatch(dst, card); err != nil || p.Version() != 7 {
		t.Errorf("err = %v, answered by v%d", err, p.Version())
	}
	seven := dst[0]
	if err := p.SumBatchVersions(dst, nil, card, 4, 0); err != nil || dst[0] == seven {
		t.Errorf("err = %v, or v4 answers as v7 does", err)
	}
}

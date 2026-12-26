package rotatesvc

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/xogtatech/artio-custody/core/shard"
)

func opened(t *testing.T, dir string) *shard.Dir {
	t.Helper()
	d, err := shard.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// A build in the middle of a swap would put its files under the suffix of ones still
// to be moved, and the swap would then write the new generation over the old one.
func TestNothingIsBuiltOrMovedOverAGeneration(t *testing.T) {
	dir := t.TempDir()
	b, err := newShardBuilder(dir, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	d := opened(t, dir)
	if err := d.MarkMoving(); err != nil {
		t.Fatal(err)
	}
	if err := b.finish(); !errors.Is(err, shard.ErrMoving) {
		t.Errorf("finish = %v, want ErrMoving", err)
	}
	live := shard.ShardPath(dir, 0, 1)
	for _, s := range []string{"", oldSuffix, nextSuffix} {
		if err := os.WriteFile(live+s, []byte("x"+s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for what, move := range map[string]func(*shard.Dir, int, bool) error{"swap": PromoteShards, "rollback": RollbackShards} {
		if err := move(d, 1, false); err == nil {
			t.Errorf("%s: moved one of three generations over another", what)
		}
	}
	if b, _ := os.ReadFile(live + oldSuffix); string(b) != "x.v1" {
		t.Error("the old generation was written over")
	}
	// The live file alone is a generation that is missing, or, after drop-v1, all there is.
	if err := errors.Join(os.Remove(live+oldSuffix), os.Remove(live+nextSuffix)); err != nil {
		t.Fatal(err)
	}
	if err := PromoteShards(d, 1, false); err == nil {
		t.Error("promoted a generation that is not there")
	}
	if err := PromoteShards(d, 1, true); err != nil {
		t.Errorf("after drop-v1: %v", err)
	}
}

// A swap or a rollback killed at any rename is finished by running it again, and
// undone by running the other.
func TestAMoveOfTheShardsCutShortIsFinished(t *testing.T) {
	const partitions = 4
	killed := errors.New("killed")
	moves := map[string]func(*shard.Dir, int, bool) error{"swap": PromoteShards, "rollback": RollbackShards}
	// Which generation each file is of, before and after.
	files := func(dir string) (live, old, next string) {
		read := func(suffix string) (s string) {
			for p := range partitions {
				b, err := os.ReadFile(shard.ShardPath(dir, p, partitions) + suffix)
				if err != nil {
					b = []byte("-")
				}
				s += string(b)
			}
			return s
		}
		return read(""), read(oldSuffix), read(nextSuffix)
	}
	for _, what := range []string{"swap", "rollback"} {
		for _, then := range []string{"swap", "rollback"} {
			for at := 0; at <= 2*partitions; at++ {
				dir := t.TempDir()
				d := opened(t, dir)
				for p := range partitions {
					path := shard.ShardPath(dir, p, partitions)
					if err := errors.Join(os.WriteFile(path, []byte("1"), 0o600), os.WriteFile(path+nextSuffix, []byte("2"), 0o600)); err != nil {
						t.Fatal(err)
					}
				}
				if what == "rollback" {
					if err := PromoteShards(d, partitions, false); err != nil {
						t.Fatal(err)
					}
				}
				n := 0
				plain := rename
				rename = func(d *shard.Dir, from, to string) error {
					if n++; n > at {
						return killed
					}
					return d.Rename(from, to)
				}
				err := moves[what](d, partitions, false)
				rename = plain
				if at < 2*partitions && !errors.Is(err, killed) {
					t.Fatalf("%s killed at %d: %v", what, at, err)
				}
				if err := moves[then](d, partitions, false); err != nil {
					t.Errorf("%s killed after %d renames, and then %s: %v", what, at, then, err)
					continue
				}
				live, old, next := files(dir)
				want := [3]string{"2222", "1111", "----"}
				if then == "rollback" {
					want = [3]string{"1111", "----", "2222"}
				}
				if got := [3]string{live, old, next}; got != want {
					t.Errorf("%s killed after %d renames, and then %s: %v, want %v", what, at, then, got, want)
				}
			}
		}
	}
}

// The service compacts when it stops, close to a swap, and can be cut between its link and its rename: a
// file then has two names. Wherever that is, the rotation goes on, and back.
func TestARotationAfterACompactionThatWasCut(t *testing.T) {
	const partitions = 4
	killed := errors.New("killed")
	for hit := range partitions {
		for _, then := range []string{"swap", "rollback"} {
			for at := 0; at <= 2*partitions; at++ {
				dir := t.TempDir()
				d := opened(t, dir)
				for p := range partitions {
					path := shard.ShardPath(dir, p, partitions)
					if err := errors.Join(os.WriteFile(path, []byte("1"), 0o600), os.WriteFile(path+nextSuffix, []byte("2"), 0o600)); err != nil {
						t.Fatal(err)
					}
				}
				live := shard.ShardPath(dir, hit, partitions)
				if err := os.Link(live, live+".old"); err != nil {
					t.Fatal(err)
				}
				plain, n := rename, 0
				rename = func(d *shard.Dir, from, to string) error {
					if n++; n > at {
						return killed
					}
					return d.Rename(from, to)
				}
				err := PromoteShards(d, partitions, false)
				rename = plain
				if at < 2*partitions && !errors.Is(err, killed) || at == 2*partitions && err != nil {
					t.Fatalf("partition %d, swap cut after %d renames: %v", hit, at, err)
				}
				want := map[string]string{"": "2", oldSuffix: "1"}
				if then == "swap" {
					err = PromoteShards(d, partitions, at == 2*partitions)
				} else {
					want = map[string]string{"": "1", nextSuffix: "2"}
					err = RollbackShards(d, partitions, false)
				}
				if err != nil {
					t.Errorf("partition %d, swap cut after %d renames, and then %s: %v", hit, at, then, err)
					continue
				}
				if err := d.Settled(); err != nil {
					t.Fatal(err)
				}
				for p := range partitions {
					for suffix, is := range want {
						if b, err := os.ReadFile(shard.ShardPath(dir, p, partitions) + suffix); string(b) != is {
							t.Errorf("partition %d, cut after %d, %s: shard %d%s is of generation %q (%v), want %s", hit, at, then, p, suffix, b, err, is)
						}
					}
				}
				// And once more the other way, with the second name still there.
				back := RollbackShards
				if then == "rollback" {
					back = PromoteShards
				}
				if err := back(d, partitions, false); err != nil {
					t.Errorf("partition %d, cut after %d, %s and the other way: %v", hit, at, then, err)
				}
			}
		}
	}
}

// What is in the way is said, and what was moved before it was found.
func TestAMoveThatIsStopped(t *testing.T) {
	const partitions = 3
	dir := t.TempDir()
	d := opened(t, dir)
	for p := range partitions {
		path := shard.ShardPath(dir, p, partitions)
		if err := errors.Join(os.WriteFile(path, []byte("1"), 0o600), os.WriteFile(path+nextSuffix, []byte("2"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	third := shard.ShardPath(dir, 2, partitions) + nextSuffix
	another := func() error { return os.Link(third, dir+"/another") }
	if err := another(); err != nil {
		t.Fatal(err)
	}
	if err := PromoteShards(d, partitions, false); err == nil || !strings.Contains(err.Error(), "This run has moved nothing") {
		t.Errorf("before anything was moved: %v", err)
	}
	if err := os.Remove(dir + "/another"); err != nil {
		t.Fatal(err)
	}
	plain, n := rename, 0
	rename = func(d *shard.Dir, from, to string) error {
		if n++; n == 4 {
			defer func() { _ = another() }()
		}
		return d.Rename(from, to)
	}
	err := PromoteShards(d, partitions, false)
	rename = plain
	if err == nil || !strings.Contains(err.Error(), "The shards before number 2 are moved") || !strings.Contains(err.Error(), "has 2 names") {
		t.Errorf("after two were moved: %v", err)
	}
	if err := errors.Join(os.Remove(dir+"/another"), PromoteShards(d, partitions, false)); err != nil {
		t.Errorf("and run again: %v", err)
	}
}

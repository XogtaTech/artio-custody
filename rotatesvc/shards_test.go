package rotatesvc

import (
	"errors"
	"os"
	"testing"

	"github.com/xogtatech/artio-custody/core/shard"
)

// A swap or a rollback killed at any rename is finished by running it again, and
// undone by running the other.
func TestAMoveOfTheShardsCutShortIsFinished(t *testing.T) {
	const partitions = 4
	killed := errors.New("killed")
	moves := map[string]func(string, int) error{"swap": PromoteShards, "rollback": RollbackShards}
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
				for p := range partitions {
					path := shard.ShardPath(dir, p, partitions)
					if err := errors.Join(os.WriteFile(path, []byte("1"), 0o600), os.WriteFile(path+nextSuffix, []byte("2"), 0o600)); err != nil {
						t.Fatal(err)
					}
				}
				if what == "rollback" {
					if err := PromoteShards(dir, partitions); err != nil {
						t.Fatal(err)
					}
				}
				n := 0
				rename = func(from, to string) error {
					if n++; n > at {
						return killed
					}
					return os.Rename(from, to)
				}
				err := moves[what](dir, partitions)
				rename = os.Rename
				if at < 2*partitions && !errors.Is(err, killed) {
					t.Fatalf("%s killed at %d: %v", what, at, err)
				}
				if err := moves[then](dir, partitions); err != nil {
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

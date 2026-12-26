//go:build unix

package shard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

// asIfRoot runs a test as root works, in directories of the account that runs it. Where that is root,
// they are given to another one.
func asIfRoot(t *testing.T, dirs ...string) {
	t.Helper()
	was := asRoot
	asRoot = true
	t.Cleanup(func() { asRoot = was })
	if os.Geteuid() == 0 {
		for _, d := range dirs {
			if err := os.Chown(d, 1000, 1000); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func buildIn(d *Dir, name string) error {
	w, err := d.Create(name, CreateOptions{Partition: 0, Partitions: 1})
	if err != nil {
		return err
	}
	var k index.Key
	k[0] = 1
	if err := w.Append(k, token.Token{1}); err != nil {
		return errors.Join(err, w.Abort())
	}
	return w.Close()
}

// On the way to a shard directory links of root's are followed, and no others.
func TestTheWayToAShardDirectory(t *testing.T) {
	top := t.TempDir()
	state, elsewhere := filepath.Join(top, "state"), filepath.Join(top, "elsewhere")
	for _, d := range []string{state, filepath.Join(state, "shards"), elsewhere, filepath.Join(elsewhere, "shards")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	asIfRoot(t, top, state, elsewhere)
	at := func(p string) string { return filepath.Join(state, p) }
	d, err := OpenDir(at("shards"))
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	for name, to := range map[string]string{"a": elsewhere, "b": "shards", "c": "/usr"} {
		if err := os.Symlink(to, at(name)); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{at(name), at(name + "/shards")} {
			if d, err := OpenDir(path); err == nil || !strings.Contains(err.Error(), "is a link that is not root's") {
				t.Errorf("%s: %v, %v", path, d, err)
			}
			if _, err := MakeDir(path + "/new"); err == nil {
				t.Errorf("a directory was made behind the link %s", path)
			}
		}
	}
	if err := os.WriteFile(at("file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDir(at("file")); err == nil || !strings.Contains(err.Error(), "is not a directory") {
		t.Errorf("a file: %v", err)
	}

	// Another one under that name between looking and opening.
	defer func() { afterStep = nil }()
	if err := os.Mkdir(at("other"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{filepath.Join(elsewhere, "shards"), "other"} {
		afterStep = func(name string) {
			if name == "shards" {
				if err := errors.Join(os.Rename(at("shards"), at("was")), os.Symlink(to, at("shards"))); err != nil {
					t.Error(err)
				}
			}
		}
		if d, err := OpenDir(at("shards")); err == nil {
			t.Errorf("a link to %s came in its place, and it opened that: %s", to, d.Path())
		}
		afterStep = nil
		if err := errors.Join(os.Remove(at("shards")), os.Rename(at("was"), at("shards"))); err != nil {
			t.Fatal(err)
		}
	}

	// Root makes a directory only below one of its own.
	if _, err := MakeDir(at("deep/new")); err == nil || !strings.Contains(err.Error(), "below one of its own, and "+state+" is not") {
		t.Errorf("a directory for the service: %v", err)
	}
	if _, err := os.Lstat(at("deep")); !os.IsNotExist(err) {
		t.Error("it made one all the same")
	}
}

// In a directory for everybody, as /tmp is, links of root's are followed, and no others.
func TestALinkInADirectoryForEverybody(t *testing.T) {
	top := t.TempDir()
	if err := errors.Join(os.Mkdir(filepath.Join(top, "tmp"), 0o755), os.Mkdir(filepath.Join(top, "shards"), 0o755), os.Chmod(filepath.Join(top, "tmp"), 0o777|os.ModeSticky)); err != nil {
		t.Fatal(err)
	}
	var others []os.FileInfo
	for _, name := range []string{"roots", "another"} {
		at := filepath.Join(top, "tmp", name)
		if err := os.Symlink(filepath.Join(top, "shards"), at); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Lstat(at); err != nil {
			t.Fatal(err)
		} else if name == "another" {
			others = append(others, fi)
		}
	}
	was, whose := asRoot, ownerOf
	t.Cleanup(func() { asRoot, ownerOf = was, whose })
	asRoot = true
	ownerOf = func(fi os.FileInfo) (uid, gid int, ok bool) {
		for _, f := range others {
			if os.SameFile(f, fi) {
				return 1000, 1000, true
			}
		}
		return 0, 0, true
	}
	if d, err := OpenDir(filepath.Join(top, "tmp", "roots")); err != nil {
		t.Errorf("root's own link: %v", err)
	} else {
		_ = d.Close()
	}
	if _, err := OpenDir(filepath.Join(top, "tmp", "another")); err == nil || !strings.Contains(err.Error(), "is a link that is not root's") {
		t.Errorf("a link that is not root's: %v", err)
	}
	if d, err := MakeDir(filepath.Join(top, "made", "here")); err != nil {
		t.Errorf("a directory where all is root's: %v", err)
	} else {
		_ = d.Close()
	}
}

// Everything goes into the directory that was opened, and through the names in it, though that
// directory and those names are renamed and replaced meanwhile. Files elsewhere stay as they are.
func TestTheOpenDirectoryIsTheOneThatIsUsed(t *testing.T) {
	top := t.TempDir()
	dir, elsewhere, apart := filepath.Join(top, "shards"), filepath.Join(top, "elsewhere"), filepath.Join(top, "apart")
	for _, d := range []string{dir, elsewhere} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	name := ShardName(0, 1)
	names := []string{name, name + ".v1", name + ".v2", "." + name + ".building", "." + name + ".v2.building", movingFile}
	there := []string{name, "." + name + ".building", movingFile} // the others are not, and may not come to be
	for _, n := range there {
		if err := os.WriteFile(filepath.Join(elsewhere, n), []byte("kept "+n), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	asIfRoot(t, top, dir)
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	owner, _, _ := ownerOf(func() os.FileInfo { fi, _ := d.root.Stat("."); return fi }())

	inside, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inside.Close() }()
	for _, n := range there { // the same files, for a second name
		if err := os.Link(filepath.Join(elsewhere, n), filepath.Join(dir, "same-"+n)); err != nil {
			t.Fatal(err)
		}
	}
	var stop atomic.Bool
	var renames atomic.Int64
	done := make(chan struct{}, 2)
	go func() { // the directory itself
		defer func() { done <- struct{}{} }()
		for !stop.Load() {
			if os.Rename(dir, apart) == nil {
				_ = os.Symlink(elsewhere, dir)
				_ = os.Remove(dir)
				_ = os.Rename(apart, dir)
				renames.Add(1)
			}
		}
	}()
	go func() { // and every name in it
		defer func() { done <- struct{}{} }()
		for i := 0; !stop.Load(); i++ {
			n := names[i%len(names)]
			if i%2 == 0 || inside.Link("same-"+there[i%len(there)], "x") != nil {
				_ = inside.Symlink(filepath.Join(elsewhere, n), "x")
			}
			_ = inside.Rename("x", n)
		}
	}()
	const rounds = 300
	built, refused := 0, 0
	for range rounds {
		if err := errors.Join(buildIn(d, name), buildIn(d, name+".v2")); err == nil {
			built++
		}
		if err := d.MarkMoving(); err != nil {
			refused++
		}
		_, _ = d.Has(name)
		_ = d.Rename(name, name+".v1")
		_ = d.Rename(name+".v2", name)
		_ = d.CheckSettled()
		_ = errors.Join(d.Settled(), d.Remove(name+".v1"))
	}
	stop.Store(true)
	<-done
	<-done
	for _, n := range there {
		raw, err := os.ReadFile(filepath.Join(elsewhere, n))
		fi, e := os.Lstat(filepath.Join(elsewhere, n))
		if err != nil || e != nil || string(raw) != "kept "+n || fi.Mode() != 0o640 {
			t.Fatalf("%s elsewhere is %q now (%v, %v)", n, raw, err, e)
		}
		if uid, _, _ := ownerOf(fi); uid != os.Geteuid() {
			t.Errorf("%s elsewhere was given to %d", n, uid)
		}
	}
	if left, _ := os.ReadDir(elsewhere); len(left) != len(there) {
		t.Errorf("there are %d files elsewhere, and were %d", len(left), len(there))
	}
	t.Logf("%d renames of the directory; %d of %d rounds built both files, and %d marks were refused", renames.Load(), built, rounds, refused)
	if renames.Load() < 100 || built < 10 {
		t.Error("this shows nothing")
	}

	// And in peace all of it works, and belongs to the directory's account.
	for _, n := range names {
		if err := d.Remove(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(buildIn(d, name), d.MarkMoving()); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{name, movingFile} {
		fi, err := d.root.Lstat(n)
		if err != nil {
			t.Fatal(err)
		}
		if uid, _, _ := ownerOf(fi); uid != owner {
			t.Errorf("%s belongs to %d, and the directory to %d", n, uid, owner)
		}
	}
	if err := d.CheckSettled(); !errors.Is(err, ErrMoving) {
		t.Errorf("marked, and %v", err)
	}
}

// What is no plain file, or has another name elsewhere, is refused by its name.
func TestWhatIsNoFileOfTheShards(t *testing.T) {
	top := t.TempDir()
	dir, elsewhere := filepath.Join(top, "shards"), filepath.Join(top, "elsewhere")
	if err := errors.Join(os.Mkdir(dir, 0o755), os.WriteFile(elsewhere, []byte("kept"), 0o600)); err != nil {
		t.Fatal(err)
	}
	asIfRoot(t, top, dir)
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	for what, put := range map[string]func(string) error{
		"is no file": func(n string) error { return os.Symlink(elsewhere, n) }, "is no file, but p": func(n string) error { return syscall.Mkfifo(n, 0o600) },
		"is no file, but d": func(n string) error { return os.Mkdir(n, 0o700) }, "has 2 names": func(n string) error { return os.Link(elsewhere, n) },
	} {
		for _, n := range []string{"shard-1", movingFile} {
			if err := put(filepath.Join(dir, n)); err != nil {
				t.Fatal(err)
			}
			there, err := d.Has(n)
			if there || err == nil || !strings.Contains(err.Error(), what) || !strings.Contains(err.Error(), n) {
				t.Errorf("%s, %s: %v, %v", n, what, there, err)
			}
			if n == movingFile {
				if err := errors.Join(d.MarkMoving()); err == nil {
					t.Errorf("marked with one that %s", what)
				}
				if err := d.CheckSettled(); err == nil {
					t.Errorf("settled with one that %s", what)
				}
			}
			if err := d.Remove(n); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A compaction that was cut leaves two names of one file, both here, and a rotation moves either on.
	for _, a := range suffixes {
		for _, b := range suffixes {
			if a == b {
				continue
			}
			at := func(x string) string { return filepath.Join(dir, "s"+x) }
			if err := errors.Join(buildIn(d, "s"+a), os.Link(at(a), at(b))); err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"s" + a, "s" + b} {
				if there, err := d.Has(n); !there || err != nil {
					t.Errorf("%s of s%s and s%s: %v, %v", n, a, b, there, err)
				}
			}
			if err := os.Link(at(a), filepath.Join(top, "third")); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Has("s" + a); err == nil {
				t.Errorf("s%s has a third name elsewhere, and is taken", a)
			}
			if err := errors.Join(os.Remove(filepath.Join(top, "third")), d.Remove("s"+a), d.Remove("s"+b)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if raw, _ := os.ReadFile(elsewhere); string(raw) != "kept" {
		t.Errorf("the file elsewhere has %q", raw)
	}
}

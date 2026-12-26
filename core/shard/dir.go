package shard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Dir is a shard directory that is held open. It is opened once, everything is done through that, and
// by name alone:
//
//   - On the way to it root follows links of root's. In it no link is followed.
//   - A file is written as a new one, and belongs to the directory's account from the beginning.
//   - What is no plain file, or has another name elsewhere, is refused, and named.
type Dir struct {
	root *os.Root
	path string
	// give is whom new files are given to: the directory's owner, when root writes them.
	give     bool
	uid, gid int
	// roots is that the directory is root's, and every one above it.
	roots bool
}

// asRoot is a variable for the tests.
var asRoot = os.Geteuid() == 0

// afterStep, when a test sets it, runs between looking at a part of the path and opening it.
var afterStep func(name string)

// OpenDir opens a shard directory. Close gives it back.
func OpenDir(path string) (*Dir, error) {
	root, roots, err := openWay(path)
	if err != nil {
		return nil, fmt.Errorf("shard: the directory %s: %w", path, err)
	}
	d := &Dir{root: root, path: path, roots: roots}
	fi, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("shard: the directory %s: %w", path, err)
	}
	if uid, gid, ok := ownerOf(fi); ok && asRoot {
		d.give, d.uid, d.gid = true, uid, gid
	}
	return d, nil
}

// MakeDir is OpenDir, and makes the directory if it is not there. Root makes one only below one of its
// own.
func MakeDir(path string) (*Dir, error) {
	d, err := OpenDir(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return d, err
	}
	above, err := MakeDir(filepath.Dir(filepath.Clean(path)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = above.Close() }()
	if asRoot && !above.roots {
		return nil, fmt.Errorf("shard: %s is not there. Root makes a directory only below one of its own, and %s is not: make it as the account that has that one, or with the installer", path, above.path)
	}
	if err := above.root.Mkdir(filepath.Base(filepath.Clean(path)), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("shard: making %s: %w", path, err)
	}
	return OpenDir(path)
}

// openWay opens a directory part by part. For anybody but root it is the plain way. roots is as in Dir.
func openWay(path string) (dir *os.Root, roots bool, err error) {
	if !asRoot {
		dir, err = os.OpenRoot(path)
		return dir, false, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, false, err
	}
	const top = string(filepath.Separator)
	at, err := os.OpenRoot(top)
	if err != nil {
		return nil, false, err
	}
	fail := func(err error) (*os.Root, bool, error) {
		_ = at.Close()
		return nil, false, err
	}
	here, rest, roots, links := top, parts(abs), true, 0
	for len(rest) > 0 {
		name := rest[0]
		way := filepath.Join(here, name)
		fi, err := at.Lstat(name)
		if err != nil {
			return fail(err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if uid, _, _ := ownerOf(fi); !roots || uid != 0 {
				return fail(fmt.Errorf("%s is a link that is not root's, and is not followed: name the directory itself", way))
			}
			if links++; links > 40 {
				return fail(fmt.Errorf("%s is a link in a circle of links", way))
			}
			to, err := at.Readlink(name)
			if err != nil {
				return fail(err)
			}
			if !filepath.IsAbs(to) {
				to = filepath.Join(here, to)
			}
			_ = at.Close()
			if at, err = os.OpenRoot(top); err != nil {
				return nil, false, err
			}
			here, rest, roots = top, append(parts(to), rest[1:]...), true
			continue
		}
		if !fi.IsDir() {
			return fail(fmt.Errorf("%s is not a directory", way))
		}
		if afterStep != nil {
			afterStep(name)
		}
		next, err := at.OpenRoot(name)
		if err != nil {
			return fail(err)
		}
		now, err := next.Stat(".")
		if err == nil && !os.SameFile(fi, now) {
			err = fmt.Errorf("%s is another directory now than a moment ago: run this again", way)
		}
		if err != nil {
			_ = next.Close()
			return fail(err)
		}
		_ = at.Close()
		uid, _, _ := ownerOf(now)
		perm := now.Mode()
		at, here, rest = next, way, rest[1:]
		roots = roots && uid == 0 && (perm.Perm()&0o022 == 0 || perm&fs.ModeSticky != 0)
	}
	return at, roots, nil
}

func parts(abs string) []string {
	return strings.FieldsFunc(filepath.Clean(abs), func(r rune) bool { return r == filepath.Separator })
}

// Close lets the directory go.
func (d *Dir) Close() error { return d.root.Close() }

// Path is what it was opened as, for messages.
func (d *Dir) Path() string { return d.path }

// Has is whether there is a file of that name. Anything else of that name is an error.
func (d *Dir) Has(name string) (bool, error) {
	fi, err := d.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("shard: %s: %w", filepath.Join(d.path, name), err)
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("shard: %s is no file, but %s", filepath.Join(d.path, name), fi.Mode().Type())
	}
	if n := linksOf(fi); n > 1 && (n > 2 || !d.hasTwin(name, fi)) {
		return false, fmt.Errorf("shard: %s has %d names (hard links): find the others with find -samefile, and remove them first", filepath.Join(d.path, name), n)
	}
	return true, nil
}

// oldLink is on the second name that a compaction keeps of a file while it replaces it, and the others are
// on the generations of a rotation (rotatesvc).
const oldLink = ".old"

var suffixes = []string{"", oldLink, ".v1", ".v2"}

// hasTwin is whether the second name of a file is one of the same shard's, here. A compaction that was
// cut leaves one, and a rotation after it can have moved either name on.
func (d *Dir) hasTwin(name string, fi fs.FileInfo) bool {
	base := name
	for _, s := range suffixes[1:] {
		if was, ok := strings.CutSuffix(name, s); ok {
			base = was
		}
	}
	for _, s := range suffixes {
		if base+s == name {
			continue
		}
		if other, err := d.root.Lstat(base + s); err == nil && os.SameFile(fi, other) {
			return true
		}
	}
	return false
}

// Rename gives a file another name, and takes that from whatever has it.
func (d *Dir) Rename(from, to string) error { return d.root.Rename(from, to) }

// Remove removes a name, if it is there. Of a link it is the link.
func (d *Dir) Remove(name string) error {
	if err := d.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// newFile makes a file that was not there, for the directory's account.
func (d *Dir) newFile(name string) (*os.File, error) {
	f, err := d.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if d.give {
		if err := f.Chown(d.uid, d.gid); err != nil {
			return nil, errors.Join(fmt.Errorf("giving %s to its account: %w", name, err), f.Close(), d.Remove(name))
		}
	}
	return f, nil
}

// sync has the names in the directory on the disk.
func (d *Dir) sync() error {
	f, err := d.root.Open(".")
	if err != nil {
		return fmt.Errorf("shard: open dir for sync: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("shard: sync dir: %w", err)
	}
	return nil
}

// with opens a directory for one step.
func with(dir string, step func(d *Dir) error) error {
	d, err := OpenDir(dir)
	if err != nil {
		return err
	}
	return errors.Join(step(d), d.Close())
}

package keys

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Provider fetches key material from wherever it is custodied.
//
// In the deployed system that is HashiCorp Vault: it stores k_index and the
// DEK, authenticates the caller, releases the material under a lease, and
// audits every fetch. Section 11 is careful that this is custody and
// provisioning, not computation — Vault does not perform crypto on our behalf.
//
// The interface exists so the services depend on the contract rather than on a
// Vault client, and so the development loop in section 15 can run without one.
// core holds no HTTP client; the Vault implementation belongs in a service
// module.
type Provider interface {
	// Fetch returns the current version and material for a purpose. The
	// caller takes ownership of material and is responsible for zeroing it —
	// Ring.Load does exactly that.
	Fetch(ctx context.Context, purpose Purpose) (version int, material []byte, err error)

	// FetchVersion returns a specific version. Rotation needs two generations
	// live at once: k1 and k2 during the index recompute in section 10.1, and
	// both DEK versions during an online re-encrypt.
	FetchVersion(ctx context.Context, purpose Purpose, version int) (material []byte, err error)
}

// FileProvider reads key material from a file. Development only.
//
// The file holds one line per key:
//
//	k_index:1:<64 hex chars>
//	dek:1:<64 hex chars>
//
// This is not a Vault substitute and does not pretend to be one. It has no
// authentication, no lease, no audit and no rotation workflow, and the material
// sits on an ordinary filesystem. It exists so that the macOS and container
// loops can exercise the key paths — including Destroy and the capability split
// — without standing up Vault.
//
// It refuses to open a file that is readable by anyone but its owner, which is
// the one control it can actually enforce.
type FileProvider struct {
	path string
}

// NewFileProvider opens a development key file.
//
// allowInsecurePermissions exists only for CI images that cannot set file modes
// meaningfully. It should never be set anywhere else.
func NewFileProvider(path string, allowInsecurePermissions bool) (*FileProvider, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("keys: opening key file: %w", err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 && !allowInsecurePermissions {
		return nil, fmt.Errorf("keys: %s is mode %#o; key files must not be "+
			"group or world readable (chmod 600)", path, mode)
	}
	return &FileProvider{path: path}, nil
}

// Fetch returns the highest version present for a purpose.
func (p *FileProvider) Fetch(ctx context.Context, purpose Purpose) (int, []byte, error) {
	entries, err := p.read()
	if err != nil {
		return 0, nil, err
	}

	best := -1
	for _, e := range entries {
		if e.purpose == purpose && e.version > best {
			best = e.version
		}
	}
	if best < 0 {
		clearEntries(entries, -1)
		return 0, nil, fmt.Errorf("keys: %s holds no %s", p.path, purpose)
	}

	material, err := selectEntry(entries, purpose, best)
	if err != nil {
		return 0, nil, fmt.Errorf("keys: %s: %w", p.path, err)
	}
	return best, material, nil
}

// FetchVersion returns one specific version. Rotation needs this: k1 and k2 are
// both live during the index recompute, and both DEK versions during an online
// re-encrypt.
func (p *FileProvider) FetchVersion(ctx context.Context, purpose Purpose, version int) ([]byte, error) {
	entries, err := p.read()
	if err != nil {
		return nil, err
	}
	material, err := selectEntry(entries, purpose, version)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: %w", p.path, err)
	}
	return material, nil
}

// selectEntry returns the requested material and zeroes every other key the
// file happened to contain. A process that asked for k_index must not be left
// holding the DEK it parsed on the way past.
func selectEntry(entries []fileEntry, purpose Purpose, version int) ([]byte, error) {
	found := -1
	for i, e := range entries {
		if e.purpose == purpose && e.version == version {
			found = i
			break
		}
	}
	clearEntries(entries, found)
	if found < 0 {
		return nil, fmt.Errorf("no %s v%d", purpose, version)
	}
	return entries[found].material, nil
}

func clearEntries(entries []fileEntry, keep int) {
	for i, e := range entries {
		if i != keep {
			clear(e.material)
		}
	}
}

type fileEntry struct {
	purpose  Purpose
	version  int
	material []byte
}

func (p *FileProvider) read() ([]fileEntry, error) {
	raw, err := os.ReadFile(p.path)
	if err != nil {
		return nil, fmt.Errorf("keys: reading key file: %w", err)
	}
	defer clear(raw)

	var out []fileEntry
	for n, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 3 {
			return nil, fmt.Errorf("keys: %s line %d: want purpose:version:hex", p.path, n+1)
		}

		version, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, fmt.Errorf("keys: %s line %d: bad version %q", p.path, n+1, parts[1])
		}
		material, err := hex.DecodeString(parts[2])
		if err != nil {
			return nil, fmt.Errorf("keys: %s line %d: bad hex", p.path, n+1)
		}
		if len(material) != Size {
			return nil, fmt.Errorf("keys: %s line %d: %d bytes, want %d",
				p.path, n+1, len(material), Size)
		}
		out = append(out, fileEntry{Purpose(parts[0]), version, material})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("keys: %s holds no keys", p.path)
	}
	return out, nil
}

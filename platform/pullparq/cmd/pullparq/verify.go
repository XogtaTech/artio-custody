// pullparq verify: re-checks a manifest's claims — output file digests
// (single file or every part), the manifest's own self hash, and the chain
// link to a previous manifest. Chain-of-custody is only as good as the
// ability to audit it; this is the audit.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/xogtatech/pullparq/internal/manifest"
)

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	mpath := fs.String("manifest", "", "manifest to verify")
	prev := fs.String("prev-manifest", "", "expected previous manifest (verifies the chain link)")
	_ = fs.Parse(args)
	if *mpath == "" {
		fmt.Fprintln(os.Stderr, "verify requires -manifest")
		return 2
	}

	m, err := manifest.Load(*mpath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load: %v\n", err)
		return 1
	}
	failures := 0
	check := func(name string, ok bool, detail string) {
		if ok {
			fmt.Printf("  ok    %s\n", name)
		} else {
			fmt.Printf("  FAIL  %s: %s\n", name, detail)
			failures++
		}
	}

	// 1. Self hash: recompute over the canonical bytes with the self hash
	// cleared, exactly as Finalize produced them.
	claimed := m.Chain.SelfSHA256
	m.Chain.SelfSHA256 = ""
	pre, err := json.MarshalIndent(m, "", "  ")
	m.Chain.SelfSHA256 = claimed
	if err != nil {
		fmt.Fprintf(os.Stderr, "canonicalize: %v\n", err)
		return 1
	}
	sum := sha256.Sum256(pre)
	self := "sha256:" + hex.EncodeToString(sum[:])
	check("manifest self hash", self == claimed,
		fmt.Sprintf("recomputed %s != recorded %s (manifest edited, or written by a different tool version)", self, claimed))

	// 2. Output digests.
	if len(m.Output.Parts) > 0 {
		for _, p := range m.Output.Parts {
			d, size, err := manifest.FileSHA256(p.Path)
			switch {
			case err != nil:
				check("part "+p.Path, false, err.Error())
			case d != p.SHA256:
				check("part "+p.Path, false, "content digest mismatch")
			case size != p.Bytes:
				check("part "+p.Path, false, fmt.Sprintf("size %d != recorded %d", size, p.Bytes))
			default:
				check("part "+p.Path, true, "")
			}
		}
		check("combined parts digest", manifest.CombinedDigest(m.Output.Parts) == m.Output.SHA256, "set digest mismatch")
	} else if m.Output.Path != "" {
		d, size, err := manifest.FileSHA256(m.Output.Path)
		switch {
		case err != nil:
			check("output "+m.Output.Path, false, err.Error())
		case d != m.Output.SHA256:
			check("output "+m.Output.Path, false, "content digest mismatch")
		case size != m.Output.Bytes:
			check("output "+m.Output.Path, false, fmt.Sprintf("size %d != recorded %d", size, m.Output.Bytes))
		default:
			check("output "+m.Output.Path, true, "")
		}
	}

	// 3. Chain link.
	if *prev != "" {
		if m.Chain.PrevManifestSHA256 == "" {
			check("chain link", false, "manifest records no previous manifest")
		} else {
			d, _, err := manifest.FileSHA256(*prev)
			if err != nil {
				check("chain link", false, err.Error())
			} else {
				check("chain link", d == m.Chain.PrevManifestSHA256,
					"previous manifest digest does not match the recorded link")
			}
		}
	}

	if failures > 0 {
		fmt.Printf("verify: %d FAILURE(S)\n", failures)
		return 1
	}
	fmt.Println("verify: all checks passed")
	return 0
}

// Command adls-copy is the original Azure-only CLI, now superseded by cloudcopy.
//
// This binary is kept for backward compatibility. All new development uses:
//   cloudcopy --provider azure ...
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	// Locate cloudcopy in the same directory as this binary
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "adls-copy: cannot locate executable:", err)
		os.Exit(1)
	}

	cloudcopy := filepath.Join(filepath.Dir(self), "cloudcopy")
	if _, err := os.Stat(cloudcopy); err != nil {
		// Try PATH
		cloudcopy, err = exec.LookPath("cloudcopy")
		if err != nil {
			fmt.Fprintln(os.Stderr,
				"adls-copy is superseded by cloudcopy — install cloudcopy and use:\n"+
					"  cloudcopy --provider azure [flags]")
			os.Exit(1)
		}
	}

	// Translate old adls-copy flags to cloudcopy equivalents
	args := translateArgs(os.Args[1:])
	args = append([]string{"--provider", "azure"}, args...)

	cmd := exec.Command(cloudcopy, args...)
	cmd.Stdin  = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}

// translateArgs maps legacy adls-copy flags to cloudcopy equivalents.
func translateArgs(args []string) []string {
	translated := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--storage-account" && i+1 < len(args):
			// --storage-account myaccount + --container mycontainer → --bucket myaccount/mycontainer
			// handled below when we see --container
			translated = append(translated, "__STORAGE_ACCOUNT__", args[i+1])
			i++
		case arg == "--container" && i+1 < len(args):
			// Replace __STORAGE_ACCOUNT__ placeholder
			account := ""
			for j, t := range translated {
				if t == "__STORAGE_ACCOUNT__" {
					account = translated[j+1]
					translated = append(translated[:j], translated[j+2:]...)
					break
				}
			}
			if account != "" {
				translated = append(translated, "--bucket", account+"/"+args[i+1])
			} else {
				translated = append(translated, "--bucket", "/"+args[i+1])
			}
			i++
		case strings.HasPrefix(arg, "--storage-account="):
			account := strings.TrimPrefix(arg, "--storage-account=")
			translated = append(translated, "__STORAGE_ACCOUNT__", account)
		case strings.HasPrefix(arg, "--container="):
			container := strings.TrimPrefix(arg, "--container=")
			account := ""
			for j, t := range translated {
				if t == "__STORAGE_ACCOUNT__" {
					account = translated[j+1]
					translated = append(translated[:j], translated[j+2:]...)
					break
				}
			}
			translated = append(translated, "--bucket", account+"/"+container)
		default:
			translated = append(translated, arg)
		}
	}
	// Remove any remaining placeholder
	result := make([]string, 0, len(translated))
	for i := 0; i < len(translated); i++ {
		if translated[i] == "__STORAGE_ACCOUNT__" {
			i++ // skip value too
			continue
		}
		result = append(result, translated[i])
	}
	return result
}

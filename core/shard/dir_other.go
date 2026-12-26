//go:build !unix

package shard

import "io/fs"

var ownerOf = func(fs.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }

func linksOf(fs.FileInfo) uint64 { return 1 }

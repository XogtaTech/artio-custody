package parquetw

import (
	"strconv"
	"strings"

	"github.com/XogtaTech/gomainframe/copybook"
)

func findChildW(root *copybook.Node, name string) *copybook.Node {
	if name == "" {
		return nil
	}
	for _, c := range root.Children {
		if strings.EqualFold(c.Name, name) {
			return c
		}
	}
	return nil
}

func redefineTargetsW(root *copybook.Node) map[string]bool {
	set := map[string]bool{}
	for _, c := range root.Children {
		if c.Redefines != "" {
			set[strings.ToUpper(c.Redefines)] = true
		}
	}
	return set
}

func isRedefineMemberW(n *copybook.Node, targets map[string]bool) bool {
	return n.Redefines != "" || targets[strings.ToUpper(n.Name)]
}

// readSegID decodes the segment discriminator field to its string key.
func (w *Writer) readSegID(rec []byte) string {
	n := w.segField
	end := n.Offset + n.ElemLen
	if n.Offset < 0 || end > len(rec) {
		return ""
	}
	cell := rec[n.Offset:end]
	if n.Pic != nil && n.Pic.Category == copybook.CatAlnum {
		return strings.TrimRight(w.dec.String(cell), " \x00")
	}
	if iv, ok := rawIntW(n, cell); ok {
		return strconv.FormatInt(iv, 10)
	}
	return ""
}

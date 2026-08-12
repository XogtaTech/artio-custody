package parquetw

import (
	"fmt"
	"strings"

	"github.com/XogtaTech/gomainframe/copybook"
	"github.com/XogtaTech/gomainframe/encoding"
	"github.com/apache/arrow-go/v18/arrow/array"
)

// appendNodeDyn is the OCCURS DEPENDING ON counterpart of appendNode: it
// computes offsets and array counts per record, resolving ODO counts from
// counter fields read earlier in the same record. It returns the number of
// bytes consumed. Arrow ListBuilder handles the variable list length natively;
// only the byte layout is dynamic.
func appendNodeDyn(b array.Builder, n *copybook.Node, rec []byte, base int, counters map[string]int64, dec *encoding.Decoder, bhv Behaviour) (int, error) {
	occurs := n.Occurs
	if n.DependingOn != "" {
		cv, ok := counters[strings.ToUpper(n.DependingOn)]
		if !ok {
			return 0, fmt.Errorf("parquetw: ODO counter %q for %q not decoded yet", n.DependingOn, n.Name)
		}
		occurs = int(cv)
		if occurs < 0 {
			return 0, fmt.Errorf("parquetw: negative ODO count %d for %q", occurs, n.Name)
		}
		if max := copybook.ODOBound(n); occurs > max {
			return 0, fmt.Errorf("parquetw: ODO count %d for %q exceeds maximum %d", occurs, n.Name, max)
		}
	}

	if occurs != 1 || n.DependingOn != "" {
		lb, ok := b.(*array.ListBuilder)
		if !ok {
			return 0, fmt.Errorf("parquetw: expected list builder for %q, got %T", n.Name, b)
		}
		lb.Append(true)
		vb := lb.ValueBuilder()
		total := 0
		for k := 0; k < occurs; k++ {
			ec, err := appendElementDyn(vb, n, rec, base+total, counters, dec, bhv)
			if err != nil {
				return 0, err
			}
			total += ec
		}
		return total, nil
	}
	return appendElementDyn(b, n, rec, base, counters, dec, bhv)
}

func appendElementDyn(b array.Builder, n *copybook.Node, rec []byte, base int, counters map[string]int64, dec *encoding.Decoder, bhv Behaviour) (int, error) {
	if n.IsGroup() {
		sb, ok := b.(*array.StructBuilder)
		if !ok {
			return 0, fmt.Errorf("parquetw: expected struct builder for %q, got %T", n.Name, b)
		}
		sb.Append(true)
		off, maxEnd := 0, 0
		bi := 0
		childStart := make(map[string]int, len(n.Children))
		for _, c := range n.Children {
			if c.Drop {
				off += c.Span
				continue
			}
			cbase := base + off
			if c.Redefines != "" {
				if st, ok := childStart[strings.ToUpper(c.Redefines)]; ok {
					cbase = st
				}
			}
			ec, err := appendNodeDyn(sb.FieldBuilder(bi), c, rec, cbase, counters, dec, bhv)
			if err != nil {
				return 0, err
			}
			bi++
			childStart[strings.ToUpper(c.Name)] = cbase
			if c.Redefines == "" {
				off += ec
			}
			if end := (cbase - base) + ec; end > maxEnd {
				maxEnd = end
			}
		}
		if maxEnd > off {
			off = maxEnd
		}
		return off, nil
	}

	end := base + n.ElemLen
	if base < 0 || end > len(rec) {
		return 0, fmt.Errorf("parquetw: field %q out of bounds [%d:%d] (record %d bytes)", n.Name, base, end, len(rec))
	}
	cell := rec[base:end]
	if iv, ok := rawIntW(n, cell); ok {
		counters[strings.ToUpper(n.Name)] = iv
	}
	if err := appendScalar(b, n, cell, dec, bhv); err != nil {
		return 0, err
	}
	return n.ElemLen, nil
}

// rawIntW returns the integer value of an elementary numeric field for ODO
// counter resolution.
func rawIntW(n *copybook.Node, cell []byte) (int64, bool) {
	if n.Pic == nil || n.Pic.Category != copybook.CatNumeric {
		return 0, false
	}
	v, err := decodeInteger(n, cell)
	if err != nil || !v.IsInt64() {
		return 0, false
	}
	return v.Int64(), true
}

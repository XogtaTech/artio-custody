package parquetw

import (
	"strings"

	"github.com/XogtaTech/gomainframe/copybook"
	"github.com/apache/arrow-go/v18/arrow"
)

// BuildSchema maps the children of the root record node to an Arrow schema.
// Type mapping:
//
//	alphanumeric (X/A)      -> UTF-8 string
//	numeric scale 0, <=9    -> int32
//	numeric scale 0, <=18   -> int64
//	numeric scale 0, >18    -> decimal128(digits, 0)
//	numeric scale > 0       -> decimal128(digits, scale)
//	COMP-1 / COMP-2         -> float32 / float64
//	group item              -> struct
//	OCCURS n                -> list<element>
func BuildSchema(root *copybook.Node, strictDecimal, displayString bool) *arrow.Schema {
	fields := make([]arrow.Field, 0, len(root.Children))
	for _, c := range root.Children {
		if c.Drop {
			continue
		}
		fields = append(fields, fieldFor(c, strictDecimal, displayString))
	}
	return arrow.NewSchema(fields, nil)
}

func fieldFor(n *copybook.Node, strictDecimal, displayString bool) arrow.Field {
	dt := dataTypeFor(n, strictDecimal, displayString)
	if n.Occurs > 1 || n.DependingOn != "" {
		dt = arrow.ListOf(dt)
	}
	return arrow.Field{Name: sanitize(n.Name), Type: dt, Nullable: true}
}

func dataTypeFor(n *copybook.Node, strictDecimal, displayString bool) arrow.DataType {
	if n.IsGroup() {
		children := make([]arrow.Field, 0, len(n.Children))
		for _, c := range n.Children {
			if c.Drop {
				continue
			}
			children = append(children, fieldFor(c, strictDecimal, displayString))
		}
		return arrow.StructOf(children...)
	}

	if n.Usage == copybook.DecFloat { // DECFLOAT decoded to a decimal string
		return arrow.BinaryTypes.String
	}

	if n.Pic == nil { // COMP-1 / COMP-2 without PICTURE
		if n.Usage == copybook.Comp1 {
			return arrow.PrimitiveTypes.Float32
		}
		return arrow.PrimitiveTypes.Float64
	}

	p := n.Pic
	if p.Category == copybook.CatAlnum || p.Category == copybook.CatDBCS || p.Category == copybook.CatEdited {
		return arrow.BinaryTypes.String
	}

	// display_pic_always_string: DISPLAY numerics kept as strings.
	if displayString && n.Usage == copybook.Display {
		return arrow.BinaryTypes.String
	}

	// effective integer width includes trailing-P scaling (value * 10^ScaleUp).
	effDigits := p.Digits + p.ScaleUp
	precision := int32(effDigits)
	if precision > 38 {
		precision = 38 // decimal128 ceiling; wider values are rare in COBOL
	}
	if p.Scale > 0 {
		return &arrow.Decimal128Type{Precision: precision, Scale: int32(p.Scale)}
	}
	if strictDecimal {
		return &arrow.Decimal128Type{Precision: precision, Scale: 0}
	}
	switch {
	case effDigits <= 9:
		return arrow.PrimitiveTypes.Int32
	case effDigits <= 18:
		return arrow.PrimitiveTypes.Int64
	default:
		return &arrow.Decimal128Type{Precision: precision, Scale: 0}
	}
}

// sanitize converts COBOL hyphenated names into snake_case, which downstream
// SQL engines (Spark, Databricks, Trino) handle without quoting.
func sanitize(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "-", "_"))
}

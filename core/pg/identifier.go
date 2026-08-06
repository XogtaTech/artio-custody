package pg

import (
	"fmt"
	"strings"
)

// ValidIdentifier reports whether s is safe to interpolate into SQL as a table
// or column name.
//
// Table names cannot be parameterised — `$1` binds a value, not an identifier —
// so every generation-aware query in this platform builds its SQL with the
// table name substituted in. That is a string concatenation into SQL, and the
// only thing standing between it and an injection is this check.
//
// The names come from configuration rather than from an API caller, so this is
// defence in depth rather than a live hole. It is worth having anyway: the
// services holding k_index and the DEK should not execute arbitrary SQL because
// a config value was wrong, and an assessor reading `fmt.Sprintf` next to a
// query will ask what validates it.
//
// Deliberately narrow: lowercase, digits and underscore, no leading digit, no
// pg_ prefix, and short enough for Postgres to accept without silent
// truncation. Every table this platform uses fits, and anything that does not
// is more likely a mistake than a requirement.
func ValidIdentifier(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	if strings.HasPrefix(s, "pg_") {
		return false
	}
	for i, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// CheckIdentifier returns an error naming the offending value, for call sites
// that surface configuration problems at startup.
func CheckIdentifier(what, s string) error {
	if !ValidIdentifier(s) {
		return fmt.Errorf("pg: %s %q is not a valid identifier: expected lowercase "+
			"letters, digits and underscores, not starting with a digit or pg_", what, s)
	}
	return nil
}

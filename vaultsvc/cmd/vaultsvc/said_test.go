package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/xogtatech/artio-custody/vaultsvc"
)

// An operator keeps or replaces a key by these lines: one that opens nothing is not one that opens some.
func TestWhatIsSaidOfADEK(t *testing.T) {
	for want, check := range map[string]vaultsvc.DEKCheck{
		"level=ERROR msg=\"key check: opens NONE of the rows": {Version: 3, Rows: 5, Sampled: true},
		"level=WARN msg=\"key check: opens SOME of the rows":  {Version: 3, Rows: 5, Opened: 4, Sampled: true},
		"level=WARN msg=\"key check: NOT CHECKED, the rows":   {Version: 3},
		"level=INFO msg=\"key check: no row":                  {Version: 3, Sampled: true},
		"level=INFO msg=\"key check: opens rows":              {Version: 3, Rows: 5, Opened: 5, Sampled: true},
	} {
		var said bytes.Buffer
		reportDEKChecks(slog.New(slog.NewTextHandler(&said, nil)), []vaultsvc.DEKCheck{check})
		if !strings.Contains(said.String(), want) || strings.Count(said.String(), "\n") != 1 {
			t.Errorf("of %+v it says %s, want %s", check, said.String(), want)
		}
	}
}

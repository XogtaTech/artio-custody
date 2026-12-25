package pgstore

import (
	"testing"
	"time"
)

func TestAnotherServer(t *testing.T) {
	noon := time.Now()
	at := func(after time.Duration, timeline string) server { return server{noon.Add(after), timeline} }
	for _, c := range []struct {
		name     string
		was, now server
		same     bool
	}{
		{"the same", at(0, "00000001"), at(0, "00000001"), true},
		{"started again", at(0, "00000001"), at(time.Microsecond, "00000001"), false},
		{"another host, promoted", at(0, "00000001"), at(-time.Hour, "00000002"), false},
		{"promoted, and by chance started with it", at(0, "00000001"), at(0, "00000002"), false},
		{"a standby that was promoted under its reader", at(0, ""), at(0, "00000002"), true},
		{"a standby that was started again", at(0, ""), at(time.Second, ""), false},
	} {
		if got := c.now.is(c.was); got != c.same {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

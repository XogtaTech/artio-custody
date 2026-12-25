package pgstore

import "testing"

func TestAnotherPrimary(t *testing.T) {
	at := func(timeline string, flushed int64) place { return place{timeline, flushed} }
	for _, c := range []struct {
		name     string
		was, now place
		moved    bool
	}{
		{"the same", at("00000001", 5), at("00000001", 5), false},
		{"further on", at("00000001", 5), at("00000001", 9), false},
		{"promoted", at("00000001", 5), at("00000002", 9), true},
		{"promoted from behind", at("00000001", 5), at("00000002", 4), true},
		{"an older copy", at("00000001", 5), at("00000001", 4), true},
		{"a standby, for now", at("00000001", 5), at("", 0), false},
		{"a standby that was promoted", at("", 0), at("00000002", 9), false},
	} {
		if got := c.was.moved(c.now); got != c.moved {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

package pgstore

import (
	"strings"
	"testing"
	"time"
)

func TestAStandbyCountsOnceItHasFollowed(t *testing.T) {
	at := time.Now()
	conn := func(pid int32) connection { return connection{pid: pid, since: at} }
	type step struct {
		what                  string
		pid                   int32
		flush, replay, wal    int64
		counts, ahead, unprov bool
	}
	for name, steps := range map[string][]step{
		"one that keeps up": {
			{"just connected, with some to replay", 1, 100, 90, 100, false, false, true},
			{"moments later, while the primary went on", 1, 150, 100, 200, true, false, false},
			{"and then it may lag", 1, 150, 100, 9000, true, false, false},
			{"connected again", 2, 9000, 8000, 9000, false, false, true},
		},
		"one of a primary from an older image": {
			{"it has flushed further than that primary has written", 1, 500, 500, 100, false, true, false},
			{"which writes past it, and it has applied nothing", 1, 600, 500, 600, false, true, false},
			{"it connects again: positions look right", 2, 700, 500, 700, false, false, true},
			{"and stays where it was", 2, 900, 500, 900, false, false, true},
			{"again", 3, 1000, 500, 1000, false, false, true},
		},
		"a process id used again": {
			{"proved", 1, 100, 100, 100, true, false, false},
		},
	} {
		var p standbyProofs
		for _, s := range steps {
			c, a, u := p.judge([]standbyNow{{name: "standby1", conn: conn(s.pid), flush: s.flush, replay: s.replay}}, s.wal)
			if (len(c) == 1) != s.counts || (len(a) == 1) != s.ahead || (len(u) == 1) != s.unprov {
				t.Errorf("%s: %s: counts %v, ahead %v, unproved %v", name, s.what, c, a, u)
			}
		}
		if name == "a process id used again" {
			c, _, u := p.judge([]standbyNow{{conn: connection{pid: 1, since: at.Add(time.Minute)}, flush: 50, replay: 10}}, 100)
			if len(c) != 0 || len(u) != 1 {
				t.Errorf("%s: another connection inherited the proof", name)
			}
		}
	}
	st := ReplicationStatus{SynchronousCommit: "on", SynchronousStandbyNames: "standby1", SyncStandbys: []string{"b"}, AheadStandbys: []string{"a"}}
	if st.Enforcing() || !strings.Contains(st.Explain(), "older image") {
		t.Errorf("one of two that would confirm anything: enforcing %v, %s", st.Enforcing(), st.Explain())
	}
	st = ReplicationStatus{SynchronousCommit: "on", SynchronousStandbyNames: "standby1", UnprovedStandbys: []string{"a"}}
	if st.Enforcing() || !strings.Contains(st.Explain(), "paused") {
		t.Errorf("enforcing %v, %s", st.Enforcing(), st.Explain())
	}
}

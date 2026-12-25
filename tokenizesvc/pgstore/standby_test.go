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
		what               string
		pid                int32
		flush, replay, wal int64
		message            int64 // written after this look, and where it ends
		want               string
	}
	for name, steps := range map[string][]step{
		"one that keeps up": {
			{"just connected, with some to replay", 1, 100, 90, 100, 120, "unproved"},
			{"it has replayed what was there before", 1, 120, 100, 120, 0, "unproved"},
			{"and what was written since", 1, 150, 120, 200, 0, "counts"},
			{"and then it may lag", 1, 150, 120, 9000, 0, "counts"},
			{"connected again", 2, 9000, 9000, 9000, 9040, "unproved"},
			{"and follows", 2, 9040, 9040, 9040, 0, "counts"},
		},
		"one of a primary from an older image": {
			{"it has flushed further than that primary has written", 1, 500, 500, 100, 0, "ahead"},
			{"which writes past it, and it has applied nothing", 1, 600, 500, 600, 0, "ahead"},
			{"it connects again: positions look right", 2, 700, 500, 700, 740, "unproved"},
			{"and it stays where it was", 2, 900, 500, 900, 0, "unproved"},
			{"again", 3, 1000, 500, 1000, 1040, "unproved"},
		},
		"one of another history that ends at the same place": {
			{"nothing tells them apart", 1, 500, 500, 500, 540, "unproved"},
			{"until something is written", 1, 540, 500, 540, 0, "unproved"},
		},
	} {
		var p standbyProofs
		for _, s := range steps {
			c, a, u := p.judge([]standbyNow{{name: "standby1", conn: conn(s.pid), flush: s.flush, replay: s.replay}}, s.wal)
			got := map[string]int{"counts": len(c), "ahead": len(a), "unproved": len(u)}
			if got[s.want] != 1 || len(c)+len(a)+len(u) != 1 {
				t.Errorf("%s: %s: %v, want %s", name, s.what, got, s.want)
			}
			if s.message != 0 {
				p.asked(p.unasked(), s.message)
			}
		}
	}
	var p standbyProofs
	p.judge([]standbyNow{{conn: conn(1), flush: 100, replay: 100}}, 100)
	p.asked(p.unasked(), 110)
	if c, _, _ := p.judge([]standbyNow{{conn: conn(1), flush: 110, replay: 110}}, 110); len(c) != 1 {
		t.Fatal("not proved")
	}
	if c, _, _ := p.judge([]standbyNow{{conn: connection{pid: 1, since: at.Add(time.Minute)}, flush: 120, replay: 120}}, 120); len(c) != 0 {
		t.Error("another connection with that process id inherited the proof")
	}
	// One that connects while the message is written has not been asked by it.
	p = standbyProofs{}
	p.judge([]standbyNow{{conn: conn(1), flush: 100, replay: 100}}, 100)
	proofs := p.unasked()
	p.judge([]standbyNow{{conn: conn(1), flush: 100, replay: 100}, {conn: conn(2), flush: 110, replay: 110}}, 110)
	p.asked(proofs, 110)
	if c, _, u := p.judge([]standbyNow{{conn: conn(1), flush: 110, replay: 110}, {conn: conn(2), flush: 110, replay: 110}}, 110); len(c) != 1 || len(u) != 1 {
		t.Errorf("counts %v, unproved %v: it counts for a message written before it connected", c, u)
	}
	base := ReplicationStatus{SynchronousCommit: "on", SynchronousStandbyNames: "ANY 1 (a, b)", SyncStandbys: []string{"b"}}
	for want, st := range map[string]ReplicationStatus{
		"older image": {AheadStandbys: []string{"a"}}, "paused": {UnprovedStandbys: []string{"a"}},
	} {
		st.SynchronousCommit, st.SynchronousStandbyNames, st.SyncStandbys = base.SynchronousCommit, base.SynchronousStandbyNames, base.SyncStandbys
		if st.Enforcing() || !strings.Contains(st.Explain(), want) {
			t.Errorf("one of two that confirms anything: enforcing %v, %s", st.Enforcing(), st.Explain())
		}
	}
	if !base.Enforcing() {
		t.Error("two that follow are not enforced")
	}
}

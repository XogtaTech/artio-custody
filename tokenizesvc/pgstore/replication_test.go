package pgstore

import (
	"strings"
	"testing"
)

// The gate's verdict for each synchronous_commit level, with a standby in sync
// and the standby set named. remote_write is the case this pins: it waits only
// for the standby's OS buffers, so a standby crash can lose a mapping whose
// token was already released, and the gate must refuse it.
func TestEnforcingRequiresAStandbyFlush(t *testing.T) {
	for level, want := range map[string]bool{
		"remote_apply": true,
		"on":           true,
		"remote_write": false,
		"local":        false,
		"off":          false,
	} {
		r := ReplicationStatus{
			SynchronousCommit:       level,
			SynchronousStandbyNames: "dr",
			SyncStandbys:            []string{"dr"},
		}
		if got := r.Enforcing(); got != want {
			t.Errorf("synchronous_commit=%s: Enforcing() = %v, want %v", level, got, want)
		}
	}

	r := ReplicationStatus{SynchronousCommit: "remote_write", SynchronousStandbyNames: "dr", SyncStandbys: []string{"dr"}}
	if msg := r.Explain(); !strings.Contains(msg, "remote_write") || !strings.Contains(msg, `"on" is the floor`) {
		t.Errorf("Explain() = %q; it should say why remote_write is refused and what to set", msg)
	}
}

// The other ways a commit can fail to wait, whatever the level.
func TestEnforcingRefusesWithoutASyncStandby(t *testing.T) {
	cases := map[string]ReplicationStatus{
		"no standby names": {SynchronousCommit: "on", SyncStandbys: []string{"dr"}},
		"no standby in sync": {SynchronousCommit: "on", SynchronousStandbyNames: "dr",
			AsyncStandbys: []string{"dr"}},
		"in recovery": {SynchronousCommit: "on", SynchronousStandbyNames: "dr",
			SyncStandbys: []string{"dr"}, InRecovery: true},
	}
	for name, r := range cases {
		if r.Enforcing() {
			t.Errorf("%s: Enforcing() = true, want false (%s)", name, r.Explain())
		}
	}
}

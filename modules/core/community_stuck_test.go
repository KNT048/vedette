package core_test

import (
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// Names the box cannot place leave it sealed, three days after they were first seen, once, at most once a day, with no id of the
// box; nothing with the sharing switch off or without a key built in.
func TestCommunity_StuckNamesLeaveSealedOnceAfterTheWait(t *testing.T) {
	t.Parallel()
	public, private, err := communityfeed.NewNamesKey()
	if err != nil {
		t.Fatal(err)
	}
	e := newCommunityEnv(t, relayOn)
	e.src.stuck = []communityfeed.StuckName{{Publisher: "acme", Name: "payroll bridge", Why: communityfeed.StuckNoProduct}}
	e.m.ExportSetNamesKey("")
	run := func(after time.Duration) {
		t.Helper()
		e.now = e.now.Add(after)
		if err := e.m.Share(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	run(0)
	run(100 * time.Hour)
	if len(e.relay.nameBodies) != 0 {
		t.Fatal("sent with no key built in")
	}
	e.m.ExportSetNamesKey(public)
	run(25 * time.Hour) // first seen now
	run(25 * time.Hour)
	run(25 * time.Hour)
	if len(e.relay.nameBodies) != 0 {
		t.Fatal("sent before the wait was over")
	}
	run(25 * time.Hour)
	if len(e.relay.nameBodies) != 1 {
		t.Fatalf("%d submissions after the wait", len(e.relay.nameBodies))
	}
	body := string(e.relay.nameBodies[0])
	if strings.Contains(body, "payroll") || strings.Contains(body, "contributor") || strings.Contains(body, "c-") && strings.Contains(body, "box_version") {
		t.Fatalf("in clear: %s", body[:100])
	}
	got, err := communityfeed.OpenNames(private, e.relay.nameBodies[0])
	if err != nil || len(got) != 1 || got[0] != e.src.stuck[0] {
		t.Fatalf("opened %+v, %v", got, err)
	}
	run(100 * time.Hour)
	run(100 * time.Hour)
	if len(e.relay.nameBodies) != 1 {
		t.Errorf("a name was sent twice: %d", len(e.relay.nameBodies))
	}
	var kept string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT value FROM core_setting WHERE key = 'core_community_stuck'`).Scan(&kept); err != nil ||
		strings.Contains(kept, "payroll") {
		t.Errorf("the box keeps a name: %s %v", kept, err)
	}
	e.src.stuck = []communityfeed.StuckName{{Publisher: "acme", Name: "other", Why: communityfeed.StuckNoProduct}}
	putPrivacy(t, e.db, `{"community_share":false,"community_relay":"https://example.com"}`)
	run(100 * time.Hour)
	run(100 * time.Hour)
	if len(e.relay.nameBodies) != 1 {
		t.Error("sent with sharing off")
	}
}

// A box just started cannot say yet what is stuck: that look starts no name's wait again.
func TestCommunity_ALookBeforeTheBoxCanSayKeepsTheWait(t *testing.T) {
	t.Parallel()
	public, _, err := communityfeed.NewNamesKey()
	if err != nil {
		t.Fatal(err)
	}
	e := newCommunityEnv(t, relayOn)
	e.m.ExportSetNamesKey(public)
	e.src.stuck = []communityfeed.StuckName{{Publisher: "acme", Name: "payroll bridge", Why: communityfeed.StuckNoProduct}}
	for i := range 10 { // every other look is of a box just started
		e.src.stuckNotReady = i%2 == 1
		if err := e.m.Share(t.Context()); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(25 * time.Hour)
	}
	if len(e.relay.nameBodies) != 1 {
		t.Errorf("%d submissions in ten days, want 1", len(e.relay.nameBodies))
	}
}

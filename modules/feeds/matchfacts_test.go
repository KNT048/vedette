package feeds

import (
	"database/sql"
	"maps"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The latest evidence of exploitation of a CVE is dated by the evidence itself: an exploited list's date added, an exploited signal's
// or a dated public exploit's first day, this network's latest intrusion alert. Another signal's last_seen is the day this box last read
// its feed (today for every signal of a feed pulled today), and an undated source's days are this box's own: neither dates evidence, so
// a CVE whose every dated piece of evidence is old reads old however recently its feeds were read.
func TestEvidenceAt_TheEvidencesOwnDates(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	now := epoch0
	old := now.AddDate(-11, 0, 0)
	ts := store.FormatTS
	applyV(t, db, now, "cisa-kev", []Vuln{vuln("CVE-2015-0001", "Acme", "Box", "2015-03-02")}, false)
	write(t, db, func(tx *sql.Tx) error {
		for _, g := range []struct {
			cve, kind, source string
			first, last       time.Time
			qualifies         bool
		}{
			// every signal read today (last_seen now), each dated eleven years ago or not at all
			{"CVE-2015-0002", SignalExploited, msrcFeedID, old, now, true},
			{"CVE-2015-0002", SignalPublicExploit, exploitDBFeedID, old.AddDate(0, 1, 0), now, true},
			{"CVE-2015-0002", SignalPublicExploit, nucleiFeedID, now, now, true}, // a scan template: no date of its own
			{"CVE-2015-0003", SignalPublicExploit, metasploitFeedID, now, now, true},
			{"CVE-2015-0004", SignalAttackedHere, attackedHereSource, old, now.AddDate(0, -1, 0), true}, // an alert here last month
			{"CVE-2015-0005", SignalExploited, msrcFeedID, now, now, false},                             // a signal that does not qualify
		} {
			if err := putSignal(t.Context(), tx, g.cve, g.kind, g.source, ts(g.first), ts(g.last), g.qualifies, ""); err != nil {
				return err
			}
		}
		return nil
	})
	got, err := s.EvidenceAt(t.Context(), []string{"CVE-2015-0001", "CVE-2015-0002", "CVE-2015-0003", "CVE-2015-0004", "CVE-2015-0005", "CVE-2015-0006"})
	if err != nil {
		t.Fatal(err)
	}
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
	want := map[string]time.Time{
		"CVE-2015-0001": day(2015, 3, 2),             // the list's date added
		"CVE-2015-0002": old.AddDate(0, 1, 0),        // the exploit's own day, never the day the feeds were read
		"CVE-2015-0004": now.AddDate(0, -1, 0).UTC(), // the latest alert of this network
	}
	if len(got) != len(want) {
		t.Fatalf("evidence dates %v, want %v (an undated source, a signal that does not qualify and no evidence give none)", got, want)
	}
	for cve, w := range want {
		if !got[cve].Equal(w) {
			t.Errorf("%s: %v, want %v", cve, got[cve], w)
		}
	}
}

// A fix reference is a reference the CVE record's own CNA tagged as the patch, advisory or release notes, whatever case or spacing the
// tag is written in; NVD's tags (its analysts' reading, a fork's commit "Patch" included), an exploit, a mitigation or a third party's
// advisory are none.
func TestFixReferenced_PatchAdvisoryOrReleaseNotes(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	write(t, db, func(tx *sql.Tx) error {
		for _, r := range []struct{ cve, tags, source string }{
			{"CVE-2026-0001", `["patch"]`, "cna"},
			{"CVE-2026-0002", `["Vendor Advisory"]`, "cna"},
			{"CVE-2026-0003", `["exploit", "release-notes"]`, "cna"},
			{"CVE-2026-0004", `["exploit", "mitigation", "third-party-advisory"]`, "cna"},
			{"CVE-2026-0005", `[]`, "cna"},
			{"CVE-2026-0007", `["Patch"]`, "nvd"},
			{"CVE-2026-0008", `["patch"]`, "adp"},
		} {
			if _, err := tx.ExecContext(t.Context(), `INSERT OR IGNORE INTO feeds_cve (cve, updated_at) VALUES (?, ?)`, r.cve, store.FormatTS(epoch0)); err != nil {
				return err
			}
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_ref (cve, url, tags, source) VALUES (?, ?, ?, ?)`, r.cve,
				"https://vendor.example/"+r.cve, r.tags, r.source); err != nil {
				return err
			}
		}
		return nil
	})
	got, err := s.FixReferenced(t.Context(), []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005", "CVE-2026-0006", "CVE-2026-0007", "CVE-2026-0008"})
	if err != nil {
		t.Fatal(err)
	}
	// a stored reference of the CNA (kept while NVD lists none) reads as the fix shipped, an advisory too
	if want := map[string]FixRef{"CVE-2026-0001": FixRefShipped, "CVE-2026-0002": FixRefShipped, "CVE-2026-0003": FixRefShipped}; !maps.Equal(got, want) {
		t.Fatalf("fix references %v, want %v", got, want)
	}
}

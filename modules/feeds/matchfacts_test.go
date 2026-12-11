package feeds

import (
	"context"
	"database/sql"
	"maps"
	"slices"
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

// A fix reference is a reference tagged as the vendor's patch, advisory or release notes, by any source, whatever case or spacing an
// older row wrote it in; an exploit, a mitigation or a third party's advisory is none.
func TestFixReferenced_PatchAdvisoryOrReleaseNotes(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	write(t, db, func(tx *sql.Tx) error {
		for _, r := range []struct{ cve, tags, source string }{
			{"CVE-2026-0001", `["patch"]`, "cna"},
			{"CVE-2026-0002", `["Vendor Advisory"]`, "nvd"},
			{"CVE-2026-0003", `["exploit", "release-notes"]`, "nvd"},
			{"CVE-2026-0004", `["exploit", "mitigation", "third-party-advisory"]`, "nvd"},
			{"CVE-2026-0005", `[]`, "cna"},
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
	got, err := s.FixReferenced(t.Context(), []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005", "CVE-2026-0006"})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"CVE-2026-0001": true, "CVE-2026-0002": true, "CVE-2026-0003": true}; !maps.Equal(got, want) {
		t.Fatalf("fix references %v, want %v", got, want)
	}
}

// A distribution's silence decides only while its data is fresh: every feed of it that states rows (ubuntu-osv and ubuntu-vex for
// Ubuntu, debian-tracker for Debian) is on, not given up and had a good pull less than DistroFreshAge ago, as Grype refuses a
// database older than 120 hours. Then its entry names the releases its rows hold, from either feed and either table.
func TestDistroFresh_EveryFeedOfTheDistributionWithinFiveDays(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	now := epoch0
	set := func(id, set string, args ...any) {
		t.Helper()
		write(t, db, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET `+set+` WHERE id = '`+id+`'`, args...)
			return err
		})
	}
	good := func(id string, ago time.Duration) {
		set(id, `enabled = 1, status = 'ok', failures = 0, last_success = ?`, store.FormatTS(now.Add(-ago)))
	}
	write(t, db, func(tx *sql.Tx) error {
		for _, r := range []struct{ src, distro, release, pkg, cve, status string }{
			{ubuntuOSVFeedID, DistroUbuntu, "20.04", "linux", "CVE-2022-0847", "fixed"},
			{ubuntuOSVFeedID, DistroUbuntu, "24.04", "openssh", "CVE-2023-48795", "fixed"},
			{ubuntuVEXFeedID, DistroUbuntu, "26.04", "openssl", "CVE-2026-0001", "not_affected"},
			{debianTrackerFeedID, DistroDebian, "11", "openssl", "CVE-2014-0160", "fixed"},
		} {
			var fixed any
			if r.status == "fixed" {
				fixed = "1.0"
			}
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				r.src, r.distro, r.release, r.pkg, r.cve, r.status, fixed); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_distro_triage (source_id, distro, release, package, cve) VALUES (?, ?, ?, ?, ?)`,
			ubuntuVEXFeedID, DistroUbuntu, "25.10", "linux", "CVE-2026-0002")
		return err
	})
	fresh := func(ctx context.Context) map[string][]string {
		t.Helper()
		got, err := s.DistroFresh(ctx, now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	good(ubuntuOSVFeedID, time.Hour)
	good(ubuntuVEXFeedID, 4*24*time.Hour)
	good(debianTrackerFeedID, 2*time.Hour)
	got := fresh(t.Context())
	if !slices.Equal(got[DistroUbuntu], []string{"20.04", "24.04", "25.10", "26.04"}) || !slices.Equal(got[DistroDebian], []string{"11"}) || len(got) != 2 {
		t.Fatalf("every feed fresh: %v", got)
	}
	good(ubuntuVEXFeedID, 6*24*time.Hour) // its last good pull six days ago: Ubuntu's statements may be stale
	if got := fresh(t.Context()); got[DistroUbuntu] != nil || got[DistroDebian] == nil {
		t.Fatalf("ubuntu-vex pulled six days ago: %v", got)
	}
	good(ubuntuVEXFeedID, time.Hour)
	set(ubuntuVEXFeedID, `enabled = 0`) // off: every triage reads as no row
	if got := fresh(t.Context()); got[DistroUbuntu] != nil {
		t.Fatalf("ubuntu-vex off: %v", got)
	}
	set(ubuntuVEXFeedID, `enabled = 1, failures = ?`, DistroGiveUpFailures)
	if got := fresh(t.Context()); got[DistroUbuntu] != nil {
		t.Fatalf("ubuntu-vex given up: %v", got)
	}
	set(debianTrackerFeedID, `last_success = NULL`)
	if got := fresh(t.Context()); got[DistroDebian] != nil {
		t.Fatalf("debian-tracker never pulled: %v", got)
	}
}

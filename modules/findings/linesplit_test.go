package findings

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/lifecycle"
)

// A build of a software line that gets its own line (another installation of the product and train) takes the findings of its
// releases with it: the same finding, its id, handling and note, on the new line. A finding of a release the old line still reads
// stays; one the new line already holds for the CVE folds with it; nothing is resolved by the split; one audit row says what moved.
func TestLineSplit_FindingsFollowTheBuildTheyWereFoundOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	seed := []Finding{
		{ID: "f-pkg", AssetID: "a-1", CVE: "CVE-2026-2001", SoftwareID: "s-db", MatchedVersion: "2.0.1-1", FirstSeen: t0},  // the moved build's package release
		{ID: "f-ver", AssetID: "a-1", CVE: "CVE-2026-2002", SoftwareID: "s-db", MatchedVersion: "2.0.1", FirstSeen: t0},    // its version, decided by a person
		{ID: "f-shown", AssetID: "a-1", CVE: "CVE-2026-2003", SoftwareID: "s-db", MatchedVersion: "2.1.0", FirstSeen: t0},  // the build that stays
		{ID: "f-fold", AssetID: "a-1", CVE: "CVE-2026-2004", SoftwareID: "s-db", MatchedVersion: "2.0.1", FirstSeen: t0},   // the new line has it already
		{ID: "f-there", AssetID: "a-1", CVE: "CVE-2026-2004", SoftwareID: "s-new", MatchedVersion: "2.0.1", FirstSeen: t0}, // (found by a pass in between)
		{ID: "f-other", AssetID: "a-2", CVE: "CVE-2026-2001", SoftwareID: "s-db2", MatchedVersion: "2.0.1-1", FirstSeen: t0},
	}
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		for _, f := range seed {
			if err := writeTestFinding(t.Context(), tx, f); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const note = "the vendor build is behind a firewall"
	if _, _, err := e.svc.Handle(t.Context(), []string{"f-ver"}, ResolutionMitigated, note, time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	split := func(l lifecycle.LineSplit) {
		t.Helper()
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { return e.svc.LineSplit(t.Context(), tx, l) }); err != nil {
			t.Fatal(err)
		}
	}
	split(lifecycle.LineSplit{Device: "a-1", From: "s-db", Into: "s-db"})                                          // nothing moves:
	split(lifecycle.LineSplit{Device: "a-1", From: "s-db", Into: "s-new"})                                         // no release
	split(lifecycle.LineSplit{Device: "a-1", From: "s-db", Into: "s-new", Versions: []string{"2.0.1", "2.0.1-1"}}) // the build's
	lineOf := func(id string) (Finding, bool) {
		f, err := e.svc.Finding(t.Context(), id)
		return f, err == nil
	}
	for id, want := range map[string]string{"f-pkg": "s-new", "f-ver": "s-new", "f-shown": "s-db", "f-other": "s-db2"} {
		if f, ok := lineOf(id); !ok || f.SoftwareID != want {
			t.Errorf("%s is on %q (found %v), want %s", id, f.SoftwareID, ok, want)
		}
	}
	if f, _ := lineOf("f-ver"); f.State != StateHandled || f.Resolution != ResolutionMitigated || f.Note != note {
		t.Errorf("the person's decision did not follow the build: %+v", f)
	}
	if f, _ := lineOf("f-pkg"); f.State != StateOpen {
		t.Errorf("a split resolved %s: %+v", f.ID, f)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = 'CVE-2026-2004'`); n != 1 {
		t.Errorf("CVE-2026-2004: %d findings, want the two folded into one", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = 'CVE-2026-2004' AND software_id = 's-new'`); n != 1 {
		t.Errorf("CVE-2026-2004 is not on the new line")
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'handled'`); n != 1 {
		t.Errorf("%d handled findings, want only the person's one", n)
	}
	acts := e.auditActions()
	if n := len(slices.DeleteFunc(slices.Clone(acts), func(a string) bool { return a != "findings.moved_with_line" })); n != 1 {
		t.Errorf("audit %v: want one findings.moved_with_line", acts)
	}
}

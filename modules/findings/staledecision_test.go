package findings

import (
	"strings"
	"testing"
)

// staleWorld is a device whose finding was opened (a pass of before) and then re-labelled as one a stored decision decided (origin, and
// the SQL that says who vouched for it), then matched against after, which lists the CVE for no build of the device's release: the
// matcher opens nothing for the pair, and the closing gate holds the finding (distro_unlisted).
func staleWorld(t *testing.T, origin, set string) (Finding, string) {
	t.Helper()
	widget := silPkg("s-1", "Acme", "Widget", "2.0", "2.0-1ubuntu3", "acme-widget", "acme|widget")
	listed := func(v Vuln) Vuln {
		v.Vendor, v.Product, v.Source = "Acme", "Widget", "cisa-kev"
		return v
	}
	before := listed(silFresh(Vuln{CVE: "CVE-2026-62101", NVDAnswered: true, Distro: []DistroFix{silRow("ubuntu", "26.04", "acme-widget", "open", "")}, Published: silPublished}))
	after := listed(silFresh(Vuln{CVE: "CVE-2026-62101", NVDAnswered: true, Distro: []DistroFix{silRow("ubuntu", "24.04", "acme-widget", "fixed", "1.9-1ubuntu0.1")}, Published: silPublished}))
	w := newSilWorld(t, silUbuntu, widget)
	if fs, _ := w.pass(t, before); len(fs) != 1 || fs[0].State != StateOpen {
		t.Fatalf("setup: want one open finding, got %+v", fs)
	}
	w.e.exec(`UPDATE fnd_finding SET range_origin = '` + origin + `', ` + set)
	fs, _ := w.pass(t, after)
	if len(fs) != 1 {
		t.Fatalf("want one finding, got %+v", fs)
	}
	return fs[0], after.CVE
}

// A finding that rests on a decision a reading stored (the box's reading of the advisories, the AI's reading of the vendor's statement)
// that nothing reads any more, and that the match opens nothing else for, is decided again and closed as data_corrected, with a note
// that names the reason. A person's word, and a live basis of the catalogue, keep it.
func TestStoredDecision_AFindingNoReadingSupportsIsDecidedAgain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, origin, set string
		closes            bool
	}{
		{"an advisory reading an older reader made", RangeAdvisory, `verified = 'device'`, true},
		{"the AI's reading that no longer exists", RangeAIRead, `verified = 'device'`, true},
		{"the advisory finding a person verified", RangeAdvisory, `verified = 'person'`, false},
		{"the finding a person confirmed from the AI's proposal", RangeAIConfirmed, `verified = 'device'`, false},
		{"the finding on a version a person entered and confirmed", RangeAdvisory, `basis = 'statement', verified = 'person'`, false},
		{"the catalogue's own range", RangeNVD, `verified = 'device'`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, _ := staleWorld(t, tc.origin, tc.set)
			if !tc.closes {
				if f.State != StateOpen || f.held() != CauseDistroUnlisted {
					t.Errorf("want open and held by distro_unlisted, got %+v (held %q)", f, f.held())
				}
				return
			}
			if f.State != StateHandled || f.Via != ViaDataCorrected || f.ResolvedBy != SystemUser {
				t.Fatalf("want closed as data_corrected by the system, got %+v", f)
			}
			if !strings.Contains(f.Note, "advisory reading it rested on was made by an older reader and no longer says this version is affected") {
				t.Errorf("note %q does not name the reason", f.Note)
			}
		})
	}
}

// What a reading still supports stays: the finding whose check of the advisories says affected is detected again and stays open, a
// pair still waiting for a reading (its check is gone, its question stays) keeps the finding until the pair is read again, and a
// reading that now settles the pair "not affected" ends it.
func TestStoredDecision_AReadingStillSupportingOrPendingKeepsTheFinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, change, want string
	}{
		{"a reading still supports it", ``, "open/"},
		{"its pair waits to be read again", `DELETE FROM fnd_possible_check WHERE cve = 'CVE-2026-82001'`, "open/"},
		{"today's reading says not affected", `UPDATE fnd_possible_check SET verdict = 'not_affected' WHERE cve = 'CVE-2026-82001'`, "handled/data_corrected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, _ := possibleWorld(t)
			runCheck(t, e)
			const q = `asset_id = 'nas-01' AND cve = 'CVE-2026-82001'`
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE ` + q + ` AND range_origin = 'advisory' AND state = 'open'`); n != 1 {
				t.Fatal("setup: the advisory's verdict did not become a finding")
			}
			if tc.change != "" {
				e.exec(tc.change)
			}
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			var st string
			if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT state || '/' || ifnull(via, '') FROM fnd_finding WHERE `+q).Scan(&st); err != nil {
				t.Fatal(err)
			}
			if st != tc.want {
				t.Errorf("finding is %s, want %s", st, tc.want)
			}
		})
	}
}

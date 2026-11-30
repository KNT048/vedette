package findings

import (
	"database/sql"
	"fmt"
	"testing"
	"time"
)

// The ways a source can read the software line of a finding: the five sources of a reading.
var creditSources = []struct {
	name string
	sw   Software
}{
	{"agent", Software{Source: "agent", Version: "1.0"}},
	{"snmp", Software{Source: SourceSNMP, Version: "1.0"}},
	{"banner", Software{Source: "nmap", Version: "1.0"}},
	{"person's entry", Software{Source: "manual", Version: "1.0"}},
	{"distribution package", Software{Source: "agent", Version: "1.0", Packaged: true, PkgVersion: "1.0-1ubuntu1", PkgSource: "app"}},
}

// The ways a flaw goes away, and the handling each must give whatever read the version.
var creditWays = []struct {
	name string
	want string // resolution/via
}{
	{"upgrade", "patched/version_moved"},
	{"removal", "patched/software_removed"},
	{"distribution fix", "patched/distro_fixed"},
	{"range correction", "not_relevant/data_corrected"},
}

// matchPass writes one match result for device a, as UpsertFromMatch does after MatchAsset, against the catalogue vulns (none: a
// CVE-2026-1001 the pass reads with no data, so nothing proves a finding gone and one the match no longer detects is held).
func (e *env) matchPass(t *testing.T, a Asset, m MatchResult, vulns ...Vuln) {
	t.Helper()
	if len(vulns) == 0 {
		vulns = []Vuln{{CVE: "CVE-2026-1001"}}
	}
	if err := e.svc.write(t.Context(), func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		existing, err := findingsOf(t.Context(), tx, a.ID)
		if err != nil {
			return err
		}
		_, err = e.svc.applyMatch(t.Context(), tx, a, vulns, cveSet(vulns), m, m, existing, now, emit, false)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// acmeAppCPE is the product of the credit tests' line (Acme App).
const acmeAppCPE = "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*"

// creditVuln is CVE-2026-1001 as an exploited list names Acme App, with NVD's rows rows for it.
func creditVuln(rows ...VersionRange) Vuln {
	v := Vuln{CVE: "CVE-2026-1001", Vendor: "Acme", Product: "App", Source: "cisa-kev", NVDAnswered: true}
	for _, r := range rows {
		v.Affected = append(v.Affected, Affected{CPE: acmeAppCPE, Range: r})
	}
	return v
}

// withUbuntu is v with Ubuntu's security feed on and its word fixes on the package.
func withUbuntu(v Vuln, fixes ...DistroFix) Vuln {
	v.DistroOn, v.Distro = map[string]bool{"ubuntu": true}, fixes
	return v
}

// acmeAppOS is the Ubuntu release of the credit tests' packaged line.
const acmeAppOS = "Ubuntu 24.04.1 LTS"

// nginxVuln is CVE-2026-1001 as NVD states it for F5 nginx (a catalogue CVE on no exploited list), with its row from 1.30.0 up to
// (excluding) end.
func nginxVuln(end string) Vuln {
	return Vuln{CVE: "CVE-2026-1001", NVDAnswered: true,
		Affected: []Affected{{CPE: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "1.30.0", EndExcl: end}}}}
}

// heldEvents counts the held events of finding id.
func (e *env) heldEvents(t *testing.T, id string) int {
	t.Helper()
	evs, err := eventsOf(t.Context(), e.db.Reader(), `f.id = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs[id] {
		if ev.Kind == EvHeld {
			n++
		}
	}
	return n
}

// versionMatch is the match of CVE-2026-1001 on line sw as MatchAsset gives it: the reading it compared.
func versionMatch(sw Software) Match {
	return Match{CVE: "CVE-2026-1001", SoftwareID: sw.ID, SoftwareDisplay: sw.Display, Basis: BasisVersion,
		Evidence: Evidence{Summary: "inside the range", Read: readingOf(sw, newSWInfo(sw, ""))}}
}

// The patch credit class test: every source of a reading × every way a flaw goes away gives the handling of the way, never one that
// depends on the source. Patch credit (patched, with who and how) for an upgrade, a removal and a distribution's fix; "Vedette
// corrected its match" for a range correction. Before this model only an agent's or SNMP's upgrade was credited (2 of the 20).
//
// Only typed proof closes on data: each way's data states it. An upgrade passes NVD's excluded end of the row (a stated fix; on the
// packaged line, Ubuntu's fixed release); a range correction is new rows that end at the installed version (on the packaged line,
// Ubuntu's word that its package is not affected). A distribution's fix is the distribution's word on its own package, so it proves
// nothing about a line that is not one of its packages: there the finding is held open (detected, with the gate's cause and one held
// event), never closed on a claim no data makes.
func TestCredit_EverySourceAndEveryWayAFlawGoesAway(t *testing.T) {
	t.Parallel()
	credited, held := 0, 0
	for _, src := range creditSources {
		for _, way := range creditWays {
			t.Run(src.name+" × "+way.name, func(t *testing.T) {
				e := newEnv(t)
				sw := src.sw
				sw.ID, sw.Display, sw.Vendor, sw.Product, sw.SeenAt = "s-1", "App", "Acme", "App", t0.Add(-time.Hour)
				a := Asset{ID: "a-1", Name: "host-1", Software: []Software{sw}}
				affected := creditVuln(VersionRange{StartIncl: "1.0", EndExcl: "2.0"}) // fixed in 2.0
				if sw.Packaged {
					a.OS = acmeAppOS
					affected = withUbuntu(affected, DistroFix{Distro: "ubuntu", Release: "24.04", Package: "app", Status: "fixed", Fixed: "2.0-1ubuntu1"})
				}
				e.matchPass(t, a, MatchResult{New: []Match{versionMatch(sw)}}, affected)
				e.advance(time.Hour)
				var m MatchResult
				now := affected
				want := way.want
				switch way.name {
				case "upgrade":
					a.Software[0].Version, a.Software[0].SeenAt = "2.0", t0.Add(time.Hour)
					if sw.Packaged {
						a.Software[0].PkgVersion = "2.0-1ubuntu1"
					}
				case "removal":
					a.Software = nil
				case "distribution fix": // Ubuntu states the fix is in the release installed
					m.NotAffected = []Match{{CVE: "CVE-2026-1001", SoftwareID: "s-1", pkgFixed: true}}
					now = withUbuntu(affected, DistroFix{Distro: "ubuntu", Release: "24.04", Package: "app", Status: "fixed", Fixed: "1.0-1ubuntu1"})
					if !sw.Packaged {
						want = "held"
					}
				case "range correction": // the rows now end at the installed version: fixed in 1.0
					now = creditVuln(VersionRange{StartIncl: "0.5", EndExcl: "1.0"})
					if sw.Packaged {
						now = withUbuntu(now, DistroFix{Distro: "ubuntu", Release: "24.04", Package: "app", Status: "not_affected"})
					}
				}
				e.matchPass(t, a, m, now)
				fs, err := e.svc.Findings(t.Context(), "a-1")
				if err != nil || len(fs) != 1 {
					t.Fatalf("%v %v", fs, err)
				}
				f := fs[0]
				if want == "held" {
					if f.State != StateOpen || !f.Detected || f.held() == "" || e.heldEvents(t, f.ID) != 1 {
						t.Fatalf("%s %s detected %v held %q (%d held events), want held open with the gate's cause and one held event",
							f.State, f.Via, f.Detected, f.held(), e.heldEvents(t, f.ID))
					}
					held++
					return
				}
				if got := string(f.Resolution) + "/" + string(f.Via); got != want || f.ResolvedBy != SystemUser || f.Detected {
					t.Fatalf("handled %s by %s (detected %v), want %s by Vedette", got, f.ResolvedBy, f.Detected, want)
				}
				if way.name == "upgrade" {
					from, to := "1.0", "2.0"
					if sw.Packaged {
						from, to = "1.0-1ubuntu1", "2.0-1ubuntu1"
					}
					if f.FromVersion != from || f.ToVersion != to {
						t.Fatalf("credit line %s → %s, want %s → %s", f.FromVersion, f.ToVersion, from, to)
					}
				}
				if f.Resolution == ResolutionPatched {
					credited++
				}
			})
		}
	}
	// an upgrade and a removal of every source, and the distribution's fix of its own package; its "fix" of the four other lines is held
	if want := len(creditSources)*2 + 1; credited != want || held != len(creditSources)-1 {
		t.Errorf("%d of %d cases credited, want %d; %d held, want %d", credited, len(creditSources)*len(creditWays), want, held, len(creditSources)-1)
	}
	t.Logf("credited %d, held %d of %d (source × way)", credited, held, len(creditSources)*len(creditWays))
}

// A person who corrects the version a source read (a wrong reading, not an update) earns no credit: nothing changed on the device.
//
// The corrected version is a fact about the version, not the flaw: like a source's newer reading, it closes the finding only when the
// closing gate proves the corrected version not affected, and holds it open otherwise, on an exploited CVE too.
func TestCredit_APersonsCorrectionIsNoUpdate(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		now  Vuln
		want string
	}{
		{"the rows state the fix the corrected version has", creditVuln(VersionRange{StartIncl: "1.0", EndExcl: "2.0"}), "not_relevant/data_corrected"},
		{"nothing states the corrected version not affected", creditVuln(VersionRange{StartIncl: "1.0", EndExcl: "1.5"}, VersionRange{StartIncl: "3.0", EndExcl: "3.2"}), "held"},
		{"no data", Vuln{CVE: "CVE-2026-1001"}, "held"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			sw := Software{ID: "s-1", Display: "App", Vendor: "Acme", Product: "App", Version: "1.0", Source: "nmap", SeenAt: t0}
			a := Asset{ID: "a-1", Name: "host-1", Software: []Software{sw}}
			e.matchPass(t, a, MatchResult{New: []Match{versionMatch(sw)}}, creditVuln(VersionRange{StartIncl: "1.0", EndExcl: "2.0"}))
			a.Software[0].Source, a.Software[0].ReportedSource, a.Software[0].Version = "manual", "nmap", "2.0" // a person's entry over the banner
			e.matchPass(t, a, MatchResult{}, c.now)
			f := e.only(t)
			if c.want == "held" {
				if f.State != StateOpen || !f.Detected || f.held() == "" || e.heldEvents(t, f.ID) != 1 {
					t.Fatalf("%s detected %v held %q, want held open with the gate's cause", f.State, f.Detected, f.held())
				}
				return
			}
			if got := string(f.Resolution) + "/" + string(f.Via); got != c.want || f.ResolvedBy != SystemUser {
				t.Fatalf("%s by %s, want %s by Vedette (no patch credit)", got, f.ResolvedBy, c.want)
			}
		})
	}
}

// A person who said the software is not installed handles its findings as not relevant, under their own name.
func TestCredit_NotInstalledIsThePersonsWord(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sw := Software{ID: "s-1", Display: "App", Vendor: "Acme", Product: "App", Version: "1.0", Source: "nmap", SeenAt: t0}
	a := Asset{ID: "a-1", Name: "host-1", Software: []Software{sw}}
	e.matchPass(t, a, MatchResult{New: []Match{versionMatch(sw)}})
	sw.MarkedBy = "anna@example.com"
	a.Software, a.NotInstalled = nil, []Software{sw}
	e.matchPass(t, a, MatchResult{})
	fs, _ := e.svc.Findings(t.Context(), "a-1")
	if len(fs) != 1 || fs[0].Resolution != ResolutionNotRelevant || fs[0].Via != ViaNotInstalled || fs[0].ResolvedBy != "anna@example.com" {
		t.Fatalf("%+v", fs)
	}
}

// A CVE on two software lines of one device (Java 8 beside Java 21) is two findings: updating one line credits that one finding and
// leaves the other open, through the matcher itself.
func TestCredit_TwoLinesOfOneCVEAreTwoFindings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vuln := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	dev := func(v1, v2 string) Asset {
		a := nas(v1)
		second := a.Software[0]
		second.ID, second.Version = "s-2", v2
		a.Software = append(a.Software, second)
		for i := range a.Software {
			a.Software[i].Source, a.Software[i].SeenAt = "agent", e.clock.Add(-time.Minute)
		}
		return a
	}
	res, err := e.svc.UpsertFromMatch(t.Context(), dev("6.1.1", "6.0.5"), []Vuln{vuln})
	if err != nil || len(res.Created) != 2 {
		t.Fatalf("one finding per line: %+v %v", res, err)
	}
	e.advance(time.Hour)
	if _, err := e.svc.UpsertFromMatch(t.Context(), dev("6.2.0", "6.0.5"), []Vuln{vuln}); err != nil { // the first line is updated
		t.Fatal(err)
	}
	fs, err := e.svc.Findings(t.Context(), "a-1")
	if err != nil || len(fs) != 2 {
		t.Fatalf("%+v %v", fs, err)
	}
	got := map[string]string{}
	for _, f := range fs {
		got[f.SoftwareID] = fmt.Sprintf("%s %s %s %s→%s", f.State, f.Resolution, f.Via, f.FromVersion, f.ToVersion)
	}
	if got["s-1"] != "handled patched version_moved 6.1.1→6.2.0" || got["s-2"] != "open   →" {
		t.Fatalf("lines: %q", got)
	}
	// handling the CVE on the other line acts on that finding only
	var open string
	for _, f := range fs {
		if f.SoftwareID == "s-2" {
			open = f.ID
		}
	}
	if n, _, err := e.svc.Handle(t.Context(), []string{open}, ResolutionAccepted, "replaced next month", dayOf(t0).AddDate(0, 1, 0), "anna@example.com"); err != nil || n != 1 {
		t.Fatalf("handle: %d %v", n, err)
	}
	if e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`) != 0 || e.count(`SELECT count(*) FROM fnd_finding WHERE resolution = 'accepted'`) != 1 {
		t.Fatal("handling one line touched the other")
	}
}

// A person who changes the version of a line that is only their own entry updated the device and said so: the finding is patched
// (version_moved, credit) and handled by that person, never "by Vedette". Setting the version back opens it again, and the reopen line
// names the person who set it back.
func TestCredit_APersonsOwnEntryMovedIsTheirs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const who = "qa@example.com"
	sw := Software{ID: "s-1", Display: "nginx", Vendor: "F5", Product: "nginx", Version: "1.30.5", Source: "manual", SetBy: who, SeenAt: t0}
	a := Asset{ID: "a-1", Name: "web-01", Software: []Software{sw}}
	e.matchPass(t, a, MatchResult{New: []Match{versionMatch(sw)}}, nginxVuln("1.30.6"))
	e.advance(time.Hour)
	a.Software[0].Version = "1.30.6"
	e.matchPass(t, a, MatchResult{}, nginxVuln("1.30.6"))
	fs, _ := e.svc.Findings(t.Context(), "a-1")
	if len(fs) != 1 {
		t.Fatalf("%+v", fs)
	}
	f := fs[0]
	if f.Resolution != ResolutionPatched || f.Via != ViaVersionMoved || f.ResolvedBy != who || f.FromVersion != "1.30.5" || f.ToVersion != "1.30.6" {
		t.Fatalf("handled %s/%s by %q (%s → %s), want patched/version_moved by %s", f.Resolution, f.Via, f.ResolvedBy, f.FromVersion, f.ToVersion, who)
	}
	if got := handledSentence(f); got != "Patched by qa@example.com: version changed 1.30.5 → 1.30.6." {
		t.Errorf("closing sentence %q", got)
	}
	e.advance(time.Hour)
	a.Software[0].Version = "1.30.5"
	e.matchPass(t, a, MatchResult{Existing: []Match{versionMatch(a.Software[0])}}, nginxVuln("1.30.6"))
	v, err := e.svc.View(t.Context(), f.ID)
	if err != nil {
		t.Fatal(err)
	}
	js := v.JSON()
	if js.Status != "update_recommended" || js.Reopened == nil || js.Reopened.Why != WhyDetectedAgain || js.Reopened.By == nil || *js.Reopened.By != who {
		t.Fatalf("after the version was set back: status %s, reopened %+v; want open with the person who set it back", js.Status, js.Reopened)
	}
}

// A source's reading that moves past the range is still Vedette's patch credit, and the reopen line of a source's reading names nobody.
func TestCredit_ASourcesMoveIsVedettes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sw := Software{ID: "s-1", Display: "nginx", Vendor: "F5", Product: "nginx", Version: "1.30.5", Source: "agent", SeenAt: t0}
	a := Asset{ID: "a-1", Name: "web-01", Software: []Software{sw}}
	e.matchPass(t, a, MatchResult{New: []Match{versionMatch(sw)}}, nginxVuln("1.30.6"))
	e.advance(time.Hour)
	a.Software[0].Version, a.Software[0].SeenAt = "1.30.6", t0.Add(time.Hour)
	e.matchPass(t, a, MatchResult{}, nginxVuln("1.30.6"))
	fs, _ := e.svc.Findings(t.Context(), "a-1")
	if len(fs) != 1 || fs[0].ResolvedBy != SystemUser || fs[0].Via != ViaVersionMoved {
		t.Fatalf("%+v", fs)
	}
	e.advance(time.Hour)
	a.Software[0].Version, a.Software[0].SeenAt = "1.30.5", t0.Add(2*time.Hour)
	e.matchPass(t, a, MatchResult{Existing: []Match{versionMatch(a.Software[0])}}, nginxVuln("1.30.6"))
	v, err := e.svc.View(t.Context(), fs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if r := v.JSON().Reopened; r == nil || r.Why != WhyDetectedAgain || r.By != nil {
		t.Fatalf("reopened %+v, want detected_again by nobody", r)
	}
}

// A finding comes back on a person's entry that nobody set back (the range data now takes in the version they entered, or it was closed
// for another reason while the version stayed): the reopen line names nobody, since no person's version change opened it again.
func TestCredit_ReopenNamesAPersonOnlyWhenTheirVersionWentBack(t *testing.T) {
	t.Parallel()
	const who = "qa@example.com"
	entry := func() (Software, Asset) {
		sw := Software{ID: "s-1", Display: "nginx", Vendor: "F5", Product: "nginx", Version: "1.30.5", Source: "manual", SetBy: who, SeenAt: t0}
		return sw, Asset{ID: "a-1", Name: "web-01", Software: []Software{sw}}
	}
	reopenedBy := func(t *testing.T, e *env) *string {
		t.Helper()
		fs, _ := e.svc.Findings(t.Context(), "a-1")
		if len(fs) != 1 {
			t.Fatalf("%+v", fs)
		}
		v, err := e.svc.View(t.Context(), fs[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		r := v.JSON().Reopened
		if r == nil || r.Why != WhyDetectedAgain {
			t.Fatalf("reopened %+v, want detected_again", r)
		}
		return r.By
	}
	t.Run("the range now takes in the version they changed to", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		sw, a := entry()
		e.matchPass(t, a, MatchResult{New: []Match{versionMatch(sw)}}, nginxVuln("1.30.6"))
		e.advance(time.Hour)
		a.Software[0].Version = "1.30.6"
		e.matchPass(t, a, MatchResult{}, nginxVuln("1.30.6")) // patched by the person: 1.30.6 is the stated fix
		e.advance(time.Hour)
		e.matchPass(t, a, MatchResult{Existing: []Match{versionMatch(a.Software[0])}}, nginxVuln("1.30.7")) // still 1.30.6: the range data moved
		if by := reopenedBy(t, e); by != nil {
			t.Errorf("reopen names %q, yet the version is still the one they changed to", *by)
		}
	})
	t.Run("closed while the version stayed", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		sw, a := entry()
		e.matchPass(t, a, MatchResult{New: []Match{versionMatch(sw)}}, nginxVuln("1.30.6"))
		e.advance(time.Hour)
		e.matchPass(t, a, MatchResult{}, nginxVuln("1.30.5")) // range data corrected (fixed in 1.30.5): Vedette closed it, the version did not move
		e.advance(time.Hour)
		e.matchPass(t, a, MatchResult{Existing: []Match{versionMatch(a.Software[0])}}, nginxVuln("1.30.6"))
		if by := reopenedBy(t, e); by != nil {
			t.Errorf("reopen names %q, yet nobody changed the version", *by)
		}
	})
}

// The audit log says who set the version back, as it says who changed it: the reopen row a person's version entry caused is that
// person's row and its detail names them, like the handled row of their version change. A source's reading stays Vedette's.
func TestCredit_ReopenAuditNamesThePersonWhoSetTheVersionBack(t *testing.T) {
	t.Parallel()
	const who = "qa@example.com"
	e := newEnv(t)
	sw := Software{ID: "s-1", Display: "nginx", Vendor: "F5", Product: "nginx", Version: "1.30.5", Source: "manual", SetBy: who, SeenAt: t0}
	a := Asset{ID: "a-1", Name: "web-01", Software: []Software{sw}}
	e.matchPass(t, a, MatchResult{New: []Match{versionMatch(sw)}}, nginxVuln("1.30.6"))
	e.advance(time.Hour)
	a.Software[0].Version = "1.30.6"
	e.matchPass(t, a, MatchResult{}, nginxVuln("1.30.6"))
	e.advance(time.Hour)
	a.Software[0].Version = "1.30.5"
	e.matchPass(t, a, MatchResult{Existing: []Match{versionMatch(a.Software[0])}}, nginxVuln("1.30.6"))
	var user, detail string
	if err := e.db.Reader().QueryRowContext(t.Context(),
		`SELECT user, detail FROM core_audit WHERE action = 'findings.status' AND detail LIKE '%reopened%' ORDER BY seq DESC LIMIT 1`).Scan(&user, &detail); err != nil {
		t.Fatal(err)
	}
	if user != who || detail != "CVE-2026-1001: reopened (found again after Vedette had closed it): the version was set back by "+who {
		t.Fatalf("reopen audit row by %q: %q; want the person who set the version back, named in the detail", user, detail)
	}
	var handledBy string
	if err := e.db.Reader().QueryRowContext(t.Context(),
		`SELECT user FROM core_audit WHERE action = 'findings.status' AND detail LIKE '%the version moved from%'`).Scan(&handledBy); err != nil || handledBy != who {
		t.Fatalf("handled audit row by %q (%v), want %s", handledBy, err, who)
	}
}

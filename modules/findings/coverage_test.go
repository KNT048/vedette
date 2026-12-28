package findings

import (
	"database/sql"
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// synthetic is one made-up product no catalogue knows, installed on one device line, with one CVE record in a standard shape.
type synthetic struct {
	name   string
	sw     Software
	vuln   Vuln
	by     string // the source that must decide it ("" when it must stay possible)
	cause  string // when it stays possible: the named cause
	affect bool
	// pending: the shape is not decided as wanted today; the reason names the general rule that will decide it (the case is skipped)
	pending string
}

// syntheticProducts are generated vendors and products absent from every catalogue, each with a record in one of the standard shapes
// a CVE record or NVD's analysis takes. The box must identify each line and decide its CVE, or name why it cannot, with no catalogue row.
func syntheticProducts() []synthetic {
	line := func(id, vendor, product, version string) Software {
		return Software{ID: id, Display: vendor + " " + product, Vendor: vendor, Product: product, Version: version, Source: "agent"}
	}
	nvd := func(cve string, rows ...Affected) Vuln {
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Affected: vendorCNARows(rows)}
	}
	cna := func(cve, from string, rows ...Affected) Vuln {
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeCNA, RangesFrom: from, Affected: vendorCNARows(rows)}
	}
	r := func(cpe, start, end string) Affected {
		return Affected{CPE: cpe, Range: VersionRange{StartIncl: start, EndExcl: end}}
	}
	return []synthetic{
		{name: "NVD CPE range, inside", sw: line("s-acme", "Acme", "Widget", "3.4.1"),
			vuln: nvd("CVE-2026-990001", r("cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "3.0", "3.4.2")), by: RangeNVD, affect: true},
		{name: "NVD CPE range, fixed before", sw: line("s-acme2", "Acme", "Gadget", "5.0.2"),
			vuln: nvd("CVE-2026-990002", r("cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*", "4.0", "4.9.3")), by: RangeNVD},
		{name: "CNA-only CVE JSON 5 range", sw: line("s-borealis", "Borealis Systems Inc.", "Gateway", "2.7.0"),
			vuln: cna("CVE-2026-990003", RangesCVEOrg, r("cpe:2.3:*:borealis:gateway:*:*:*:*:*:*:*:*", "2.0", "2.7.4")), by: RangeCNA, affect: true},
		{name: "own CNA, defaultStatus unaffected, version outside", sw: line("s-cinder", "Cindertrail", "Sync", "9.1.0"),
			vuln: cna("CVE-2026-990004", RangesCVEOrg, Affected{CPE: "cpe:2.3:*:cindertrail:sync:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "8.0", EndExcl: "8.4.2"}, VendorList: true}), by: RangeCNA},
		{name: "third-party CNA, one tested build only", sw: line("s-dove", "Dovetail", "Notes", "4.2.0"),
			vuln: Vuln{CVE: "CVE-2026-990005", NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrgPartial, // not the vendor's own CNA
				Affected: []Affected{{CPE: "cpe:2.3:*:dovetail:notes:4.1.3:*:*:*:*:*:*:*", AffectedOnly: true}}}, cause: CauseNeedsReading},
		{name: "NVD NA row beside a range", sw: line("s-ember", "Emberlight", "Proxy", "1.9.0"),
			vuln: nvd("CVE-2026-990006", Affected{CPE: "cpe:2.3:a:emberlight:proxy:-:*:*:*:*:*:*:*"}, r("cpe:2.3:a:emberlight:proxy:*:*:*:*:*:*:*:*", "1.0", "1.8.5")), by: RangeNVD},
		{name: "NVD NA row alone", sw: line("s-glow", "Glowmere", "Relay", "2.3.0"),
			vuln: nvd("CVE-2026-990008", Affected{CPE: "cpe:2.3:a:glowmere:relay:-:*:*:*:*:*:*:*"}), cause: CauseNeedsReading},
		{name: "NVD CPE without the vendor's prefix the publisher puts in the name", sw: line("s-fenn", "Fennwick Labs", "Fennwick Draw", "7.2.0"),
			vuln: nvd("CVE-2026-990007", r("cpe:2.3:a:fennwick:draw:*:*:*:*:*:*:*:*", "7.0", "7.3")), by: RangeNVD, affect: true},
	}
}

func TestCoverage_SyntheticProductsAreIdentifiedAndDecidedWithoutCatalogue(t *testing.T) {
	t.Parallel()
	cases := syntheticProducts()
	a := Asset{ID: "a-1", Name: "pc-01", OS: "Microsoft Windows 11 Pro"}
	var vulns []Vuln
	for _, c := range cases {
		if n := (identity{vendor: productid.Norm(c.sw.Vendor), product: productid.Norm(c.sw.Product)}); len(cpeAliases[n]) > 0 {
			t.Fatalf("%s: the catalogue knows %s", c.name, c.sw.Display)
		}
		if _, ok := productid.ResolveStored(c.sw.Vendor, c.sw.Product, c.sw.Display, ""); ok {
			t.Fatalf("%s: the catalogue resolves %s", c.name, c.sw.Display)
		}
		a.Software = append(a.Software, c.sw)
		vulns = append(vulns, c.vuln)
	}
	e := newEnv(t)
	e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("pc-01"), IP: "192.0.2.10", Kind: "workstation", Approved: true}}
	e.inv.match = map[string]Asset{"a-1": a}
	e.feeds.vulns = vulns
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows, err := readDeviceRows(t.Context(), e.db.Reader(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	in, err := e.svc.causeInputsOf(t.Context(), rows.questions, cveSet(vulns))
	if err != nil {
		t.Fatal(err)
	}
	dm := newDevMatch(a, vulns, *e.clock)
	states, linked, err := pairStates(t.Context(), dm, rows, in)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, ok := states[lineKey(c.vuln.CVE, c.sw.ID)]
			got := identityOf(c.sw, dm.infos[i], linked[c.sw.ID])
			t.Logf("identity %s, related %v, state %+v", got, ok, st)
			if c.pending != "" {
				t.Skip(c.pending)
			}
			if got == IdentityNone || got == IdentityCatalogue {
				t.Errorf("identity %q, want one from the product's own name or a stated CPE", got)
			}
			if !ok {
				t.Fatalf("the pair is not related")
			}
			if st.by != c.by || st.affected != c.affect || st.cause != c.cause {
				t.Errorf("state %+v, want by %q affected %v cause %q", st, c.by, c.affect, c.cause)
			}
		})
	}
	// The pass's sum: what decided each pair, why the rest is undecided, and how each line is identified. The line nothing links
	// is no pair: it counts under the identity "none", and as the one installation nothing can judge. The matcher's "not affected"
	// beside NVD's row of the product with no version is no proof to the closing gate (that row states the product affected): it
	// counts undecided, with what the gate read.
	unproved := CoverageCause{Cause: CoverageUnproved, Count: 1, Details: []CoverageDetail{{Detail: UnprovedAffectedStated, Count: 1}}}
	want := Coverage{Devices: 1, Lines: len(cases), Pairs: 8,
		Decided: []CoverageSource{{By: RangeNVD, Affected: 2, NotAffected: 1}, {By: RangeCNA, Affected: 1, NotAffected: 1}},
		Possible: []CoverageCause{{Cause: CauseNeedsReading, Count: 2, Details: []CoverageDetail{{Detail: UndecidedNoRanges, Count: 1},
			{Detail: UndecidedThirdPartyBuild, Count: 1}}}, unproved},
		Identity: []CoverageMethod{{IdentityStated, 0}, {IdentityCatalogue, 0}, {IdentityRecord, 8}, {IdentityConfirmed, 0}, {IdentityMetadata, 0}, {IdentityAI, 0}, {IdentityAIFamily, 0}, {IdentityNone, 0}}, NoFix: []CoverageNoFix{},
		Unjudged:     &CoverageUnjudged{Installations: len(cases), Causes: []CoverageUnjudgedCause{}, Named: []CoverageNamed{}},
		DistroMissed: &CoverageDistroMissed{Packages: []CoverageMissedPackage{}}}
	checkCoverage(t, e.svc, want)
	// A person's answer decides its pair; a pass that finds the device unchanged keeps its counts
	var qid string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_question WHERE cve = 'CVE-2026-990008'`).Scan(&qid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AnswerQuestion(t.Context(), qid, AnswerNotAffected, "", "it@acme.example"); err != nil {
		t.Fatal(err)
	}
	e.advance(ReconcileEvery)
	for range 2 {
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		want.Decided = []CoverageSource{{By: RangeNVD, Affected: 2, NotAffected: 1}, {By: RangeCNA, Affected: 1, NotAffected: 1}, {By: RangePerson, NotAffected: 1}}
		want.Possible = []CoverageCause{{Cause: CauseNeedsReading, Count: 1, Details: []CoverageDetail{{Detail: UndecidedThirdPartyBuild, Count: 1}}}, unproved}
		checkCoverage(t, e.svc, want)
	}
	// Each pass is a row; a service started again on the same database serves the newest until its own first pass
	if n := e.count(`SELECT count(*) FROM fnd_coverage_run`); n != 3 {
		t.Errorf("%d coverage rows after three passes, want 3", n)
	}
	again, err := NewService(ServiceConfig{DB: e.db, Audit: audit.New(nil), Publisher: e.pub, Inventory: e.inv, Feeds: e.feeds, Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return *e.clock }})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, err := again.Coverage(t.Context()); err != nil || !ok || !got.At.Equal(e.clock.UTC().Truncate(time.Millisecond)) {
		t.Errorf("after a restart: %v at %v, err %v, want the stored pass at %v", ok, got.At, err, *e.clock)
	}
	checkCoverage(t, again, want)
	// A device that leaves the inventory leaves the counts
	e.inv.match = map[string]Asset{}
	e.advance(ReconcileEvery)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, e.svc, Coverage{Decided: []CoverageSource{}, Possible: []CoverageCause{},
		Identity: []CoverageMethod{{IdentityStated, 0}, {IdentityCatalogue, 0}, {IdentityRecord, 0}, {IdentityConfirmed, 0}, {IdentityMetadata, 0}, {IdentityAI, 0}, {IdentityAIFamily, 0}, {IdentityNone, 0}}, NoFix: []CoverageNoFix{},
		Unjudged: &CoverageUnjudged{Causes: []CoverageUnjudgedCause{}, Named: []CoverageNamed{}}, DistroMissed: &CoverageDistroMissed{Packages: []CoverageMissedPackage{}}})
}

// checkCoverage compares the last pass's coverage with want, its time aside, and the stored pair states with the pass's counts.
func checkCoverage(t *testing.T, svc *Service, want Coverage) {
	t.Helper()
	checkVerdicts(t, svc)
	got, ok, err := svc.Coverage(t.Context())
	if err != nil || !ok {
		t.Fatalf("no coverage after a pass: %v", err)
	}
	got.At = time.Time{}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("coverage\n got %+v\nwant %+v", got, want)
	}
}

// GET /findings/coverage is for an admin: at null and every count 0 before the first pass, the pass's counts after it.
func TestCoverage_EndpointIsTheLastPass(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	if code, _ := e.call("GET", "/findings/coverage", "operator", ""); code != 403 {
		t.Errorf("an operator got %d, want 403", code)
	}
	code, b := e.call("GET", "/findings/coverage", "admin", "")
	if code != 200 || b["at"] != nil || b["pairs"] != float64(0) || len(b["identity"].([]any)) != len(IdentityMethods) {
		t.Fatalf("before a pass: %d %v", code, b)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, b = e.call("GET", "/findings/coverage", "admin", "")
	decided, _ := b["decided"].([]any)
	if code != 200 || b["at"] == nil || b["devices"] != float64(1) || b["pairs"] != float64(1) || len(decided) != 1 {
		t.Fatalf("after a pass: %d %v", code, b)
	}
}

// A coverage row stored before the counts kept the matcher's reason under each cause (its cause is the undecided reason itself) is
// served as it was, with no details; the new shape carries both.
func TestCoverage_ARowStoredBeforeDetailsReadsAsItWas(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	old := `{"devices":1,"lines":2,"pairs":5,"decided":[{"by":"nvd","affected":1,"not_affected":1}],` +
		`"possible":[{"cause":"version_scheme_mismatch","count":2},{"cause":"other_dropped","count":1}],"identity":[{"method":"record","lines":2}]}`
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_coverage_run (ran_at, counts) VALUES (?, ?)`, store.FormatTS(*e.clock), old)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	code, b := e.call("GET", "/findings/coverage", "admin", "")
	possible, _ := b["possible"].([]any)
	if code != 200 || len(possible) != 2 {
		t.Fatalf("an old row: %d %v", code, b)
	}
	first := possible[0].(map[string]any)
	if details, ok := first["details"].([]any); first["cause"] != UndecidedSchemeMismatch || first["count"] != float64(2) || !ok || len(details) != 0 {
		t.Errorf("an old row's cause %v, want its reason with its count and no details", first)
	}
}

// A CVE outside the reporting window on a line that holds no finding of it is read for a sure finding only; its pair is stored all
// the same, under the reporting window's cause: an older version inside its range opens the finding, a later one leaves the pair
// outside the window, with no question and no finding.
func TestPairStates_AnOldCVEOnALineWithoutAFindingIsStored(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]verdictRow{"2.6.0": {cause: CoverageOutsideWindow}, "2.4.0": {by: RangeNVD, affected: true}} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			e, match := oldQuillWorld(t, true)
			e.feeds.vulns = []Vuln{quillOld(true)}
			e.inv.match["a-1"] = quillDevice("a-1", version)
			match()
			r, ok := verdictRows(t, e, "a-1")[verdictKey{line: "s-a-1", cve: cveOldQuill}]
			if !ok || r.by != want.by || r.affected != want.affected || r.cause != want.cause {
				t.Errorf("stored %+v (%v), want %+v", r, ok, want)
			}
			if n := e.count(`SELECT count(*) FROM fnd_question`); n != 0 {
				t.Errorf("%d questions about a CVE outside the window", n)
			}
			// counted apart: neither decided nor undecided, so not in pairs
			c, ok, err := e.svc.Coverage(t.Context())
			if wantApart := want.cause == CoverageOutsideWindow; err != nil || !ok || (c.OutsideWindowPairs == 1) != wantApart || len(c.Possible) != 0 {
				t.Errorf("coverage %+v (%v, %v): want the pair counted apart %v, nothing undecided", c, ok, err, wantApart)
			}
		})
	}
}

// otherWindowsRelease is a Windows 10 22H2 PC and a CVE on no exploited list whose NVD rows name only Windows 11 releases with their
// fix builds: NVD's list reaches the PC's release row (a Windows release row is read with every release's rows), no row names the
// release itself, and the match leaves the pair with nothing (no finding on the product's name alone).
func otherWindowsRelease(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	a := winPC(19045, false, "4000", "x64")
	a.ID = "a-1"
	e.inv.match = map[string]Asset{"a-1": a}
	e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("pc-01"), IP: "192.0.2.50", Kind: "workstation", Approved: true}}
	v := nvdWindows("CVE-2026-60850", "2025-11-12", nvdRow{"windows_11_23h2", "*", "x64", "10.0.22631.5189"},
		nvdRow{"windows_11_24h2", "*", "x64", "10.0.26100.3775"})
	v.Vendor, v.Product, v.DateAdded, v.Published, v.NVDAnswered = "", "", time.Time{}, t0.AddDate(0, -2, 0), true
	vs := []Vuln{v}
	ParseCPEs(vs)
	e.feeds.vulns = vs
	return e
}

// A pair only NVD's rows tie to the line (nvdReaches: no row names the line's own release, so no record row names it either) is
// related all the same: the pass stores it, undecided, and nothing else changes (no finding, no question).
func TestPairStates_APairOnlyNVDsRowsNameIsStored(t *testing.T) {
	t.Parallel()
	e := otherWindowsRelease(t)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	r, ok := verdictRows(t, e, "a-1")[verdictKey{line: "s-win", cve: "CVE-2026-60850"}]
	if !ok || r.by != "" || r.cause == "" {
		t.Errorf("stored %+v (%v), want an undecided pair with a cause", r, ok)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding`) + e.count(`SELECT count(*) FROM fnd_question`); n != 0 {
		t.Errorf("%d findings and questions, want none", n)
	}
}

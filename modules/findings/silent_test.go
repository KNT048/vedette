package findings

import (
	"testing"
	"time"
)

// thirdPartyPrinter is a printer that stated its firmware 1.23 in answer to the box's firmware read, and a CVE in the reporting window whose record a third party
// wrote: it lists the model's firmware "up to 1.20(L)" and does not state every other version's status (a partial list).
func thirdPartyPrinter(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	a := askDevice("Brother DCP-T720DW firmware 1.23", "1.23")
	a.ID = "a-1"
	e.inv.match = map[string]Asset{"a-1": a}
	e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("printer"), IP: "192.0.2.40", Kind: "printer", Approved: true}}
	v := Vuln{CVE: "CVE-2026-51977", NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrgPartial, Published: t0.Add(-30 * 24 * time.Hour),
		Affected: []Affected{{CPE: "cpe:2.3:*:brotherindustries:dcpt720dw:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{EndIncl: "1.20(L)"}}}}
	vs := []Vuln{v}
	ParseCPEs(vs)
	e.feeds.vulns = vs
	return e
}

// A third party's list of affected firmware that stops below the device's version proves nothing (the list does not say every other
// version is unaffected): no finding. The matcher names the cause where it drops the pair (list_incomplete); inside the reporting
// window the pair is also asked about (the vendor's advisory decides it), so its stored state is that question's, never a finding.
func TestSilent_ThirdPartyListThatStopsBelowTheVersion(t *testing.T) {
	t.Parallel()
	e := thirdPartyPrinter(t)
	dm := newDevMatch(e.inv.match["a-1"], e.feeds.vulns, t0)
	if got := whySilent(dm, 0, 0); got != SilentListIncomplete {
		t.Errorf("whySilent = %q, want %q", got, SilentListIncomplete)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows := verdictRows(t, e, "a-1")
	r, ok := rows[verdictKey{line: "s-prn", cve: "CVE-2026-51977"}]
	if !ok || r.by != "" || r.cause != CauseNeedsReading {
		t.Errorf("stored %+v (%v), want undecided, asked about (%q); every row: %v", r, ok, CauseNeedsReading, rows)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding`); n != 0 {
		t.Errorf("%d findings, want none", n)
	}
}

// A pair only the matcher's readers relate (NVD's rows name other Windows releases than the PC's) is stored with the cause the matcher
// gives where it drops it.
func TestSilent_APairOnlyTheReadersRelateTakesTheMatchersCause(t *testing.T) {
	t.Parallel()
	e := otherWindowsRelease(t)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	r, ok := verdictRows(t, e, "a-1")[verdictKey{line: "s-win", cve: "CVE-2026-60850"}]
	if !ok || r.by != "" || r.cause != SilentOtherRelease {
		t.Errorf("stored %+v (%v), want undecided with cause %q", r, ok, SilentOtherRelease)
	}
}

// The closed list: every cause the matcher gives is on it, and neither an empty cause nor the unnamed class of a reached pair is.
// checkVerdicts reads every stored undecided pair of every test by it.
func TestSilent_EveryStoredCauseIsInTheClosedList(t *testing.T) {
	t.Parallel()
	for _, c := range []string{SilentReadingUntrusted, SilentListIncomplete, SilentOtherRelease, SilentOtherHardware, SilentOtherProduct,
		SilentEveryVersion, SilentVendorElsewhere, SilentVersionMissing, SilentWindowsRevision, SilentNotComparable, SilentPlatformUnknown,
		SilentNoProof, SilentGuess, SilentExactVersion, CoverageOutsideWindow, CoverageOtherRecordUnread, CoverageOtherDistroSilent, CauseVersionNeeded,
		DistroNotListed, CausePendingNVD} {
		if !storedCauseKnown(c) {
			t.Errorf("%q is not on the closed list", c)
		}
	}
	for _, c := range []string{"", CoverageOtherDropped, silentSaid, "other"} {
		if storedCauseKnown(c) {
			t.Errorf("%q is on the closed list", c)
		}
	}
}

// A row that lists exactly the line's version, with no fixed release, compared the version and found it equal: its cause says so
// (exact_version_row), never that the version cannot be compared. The matcher's outcome is not changed by it.
func TestSilent_AnExactVersionRowIsNamedAsSuch(t *testing.T) {
	t.Parallel()
	vs := []Vuln{{CVE: "CVE-2026-70010", Vendor: "Acme", Product: "Widget", NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(0, -1, 0),
		Affected: []Affected{{CPE: "cpe:2.3:a:acme:widget:2.4.1:*:*:*:*:*:*:*"}}}}
	ParseCPEs(vs)
	a := Asset{ID: "a-1", Name: "app", Software: []Software{{ID: "s-w", Display: "Acme Widget", Vendor: "acme", Product: "widget", Version: "2.4.1",
		Source: "manual", KevKeys: []string{"acme|widget"}}}}
	dm := newDevMatch(a, vs, t0)
	m, out := matchOne(dm.a, dm.sws[0], dm.infos[0], vs[0], true, keyIDs(vs[0]), dm.named[0][0], t0)
	if out != outMatch || m.bounded {
		t.Fatalf("the matcher reads %v (bounded %v), want an unbounded match", out, m.bounded)
	}
	if got := whySilent(dm, 0, 0); got != SilentExactVersion {
		t.Errorf("whySilent = %q, want %q", got, SilentExactVersion)
	}
}

// A CVE record whose rows name only other Windows releases than the PC's (a record windowsDecide does not read) is stored with the
// cause rows_name_other_release, never "the version cannot be compared".
func TestSilent_ARecordOfOtherWindowsReleasesNamesThem(t *testing.T) {
	t.Parallel()
	a := winPC(19045, false, "4000", "x64")
	v := nvdWindows("CVE-2026-60851", "2025-11-12", nvdRow{"windows_server_2022", "*", "*", "10.0.20348.6016"},
		nvdRow{"windows_server_2025", "*", "*", "10.0.26100.34029"})
	v.Vendor, v.Product, v.DateAdded, v.Published, v.NVDAnswered, v.RangesFrom = "", "", time.Time{}, t0.AddDate(0, -2, 0), true, RangesCVEOrgPartial
	vs := []Vuln{v}
	ParseCPEs(vs)
	dm := newDevMatch(a, vs, t0)
	if relatedBy(dm, 0, 0, keyOf(vs[0]), readersAsked) != relReader {
		t.Fatal("the record does not reach the release row through the readers")
	}
	if got := whySilent(dm, 0, 0); got != SilentOtherRelease {
		t.Errorf("whySilent = %q, want %q", got, SilentOtherRelease)
	}
}

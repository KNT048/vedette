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
		SilentNoProof, SilentGuess, CoverageOutsideWindow, CoverageOtherRecordUnread, CoverageOtherDistroSilent, CauseVersionNeeded,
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

package findings

import (
	"slices"
	"testing"
)

// On a line without a version, a CVE is asked about as "every version affected" only when that is what its rows state: a CVE record row
// with no version and defaultStatus affected (CVE JSON 5: every version), or NVD's own row with no range, and no row about the line that
// states a bound. A record row with no version beside NVD's bounded ranges of the same line is not every version: the version decides it,
// so the CVE joins the line's one "add its version" item.

// recordEvery is a CVE record (CNA) row of Photo Station with no version and defaultStatus affected, as feeds hands it (from "0").
var recordEvery = Affected{CPE: "cpe:2.3:*:qnap:photo_station:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "0"}, CNARow: true}

// needsVersion says res asks for the version of line s-1 for cve.
func needsVersion(res MatchResult, cve string) bool {
	return slices.ContainsFunc(res.NeedVersion, func(n VersionNeeded) bool { return n.SoftwareID == "s-1" && slices.Contains(n.CVEs, cve) })
}

func TestStatedEvery_ARecordRowBesideNVDsBoundedRangesIsNotEveryVersion(t *testing.T) {
	t.Parallel()
	v := qnapVuln(recordEvery, Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	res := MatchAsset(nas(""), []Vuln{v}, nil, t0)
	if us := everyRows(res); len(us) != 0 {
		t.Fatalf("every-version questions %+v, want none: NVD states bounded ranges for the line", us)
	}
	if !needsVersion(res, v.CVE) {
		t.Fatalf("need version %+v, want the CVE in the line's version item", res.NeedVersion)
	}
	if len(res.New) != 0 {
		t.Fatalf("findings %+v, want none", res.New)
	}
}

func TestStatedEvery_ARecordRowAloneStaysEveryVersion(t *testing.T) {
	t.Parallel()
	res := MatchAsset(nas(""), []Vuln{qnapVuln(recordEvery)}, nil, t0)
	if us := everyRows(res); len(us) != 1 || us[0].undecided == nil || us[0].undecided.Reason != UndecidedEveryVersion {
		t.Fatalf("unchecked %+v, want the CVE asked about as every version", res.Unchecked)
	}
	if needsVersion(res, "CVE-2022-27593") {
		t.Fatalf("need version %+v, want none", res.NeedVersion)
	}
}

// NVD's own row with no range is never set aside by a bounded row beside it (a bare row beside a range that starts later is every
// version; the legacy "and earlier" pair is earlierMarker's).
func TestStatedEvery_NVDsOwnBareRowStaysEveryVersion(t *testing.T) {
	t.Parallel()
	v := qnapVuln(Affected{CPE: qnapCPE}, Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	res := MatchAsset(nas(""), []Vuln{v}, nil, t0)
	if us := everyRows(res); len(us) != 1 {
		t.Fatalf("unchecked %+v, want the CVE asked about as every version", res.Unchecked)
	}
}

// A bounded row of another product does not set the record's every-version row aside: only a row about the line does.
func TestStatedEvery_ABoundOfAnotherProductDoesNotCount(t *testing.T) {
	t.Parallel()
	v := qnapVuln(recordEvery, Affected{CPE: "cpe:2.3:a:qnap:qts:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "5.0.1"}})
	res := MatchAsset(nas(""), []Vuln{v}, nil, t0)
	if us := everyRows(res); len(us) != 1 {
		t.Fatalf("unchecked %+v, want the CVE asked about as every version", res.Unchecked)
	}
}

// A line with a version is read as before: inside the record's every-version row it is a finding.
func TestStatedEvery_AVersionedLineIsUnchanged(t *testing.T) {
	t.Parallel()
	v := qnapVuln(recordEvery, Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	res := MatchAsset(nas("6.1.1"), []Vuln{v}, nil, t0)
	if len(res.New) != 1 || res.New[0].Basis != BasisVersion {
		t.Fatalf("new %+v, want the version finding", res.New)
	}
}

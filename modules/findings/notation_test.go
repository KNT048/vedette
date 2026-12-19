package findings

import (
	"slices"
	"testing"
	"time"
)

// notedLine is a maker's firmware line a person entered (a trusted reading), with its CPE.
func notedLine(vendor, product, cpeProduct, ver string) Asset {
	return Asset{ID: "a-1", Name: "router", Software: []Software{{ID: "s-n", Display: product + " " + ver, Vendor: vendor, Product: product,
		Version: ver, CPE: "cpe:2.3:o:" + vendor + ":" + cpeProduct + ":" + ver + ":*:*:*:*:*:*:*", Source: "manual"}}}
}

func notedVuln(cve string, rows ...Affected) Vuln {
	vs := []Vuln{{CVE: cve, Published: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), Affected: rows}}
	ParseCPEs(vs)
	return vs[0]
}

// askedOf is every CVE the match asks about (a question, a pair it could not check) for the result.
func askedOf(res MatchResult) []string {
	var out []string
	for _, m := range res.NameOnly {
		out = append(out, m.CVE)
	}
	for _, u := range res.Unchecked {
		out = append(out, u.CVE)
	}
	for _, n := range res.NeedVersion {
		out = append(out, n.CVEs...)
	}
	return out
}

// D-Link writes its firmware's build after the version ("1.14B06"). The generic comparison read the B as a beta of 1.14, so a router on
// 1.14 read as past "up to 1.14b06" and was never asked. In D-Link's notation 1.14B05 is inside, 1.14b07 and 2.01 are outside, and 1.14,
// written without its build, is not ordered against a build of 1.14: unknown, never "not affected".
func TestMatch_DLinkBuildIsNotABeta(t *testing.T) {
	t.Parallel()
	v := notedVuln("CVE-2014-8361", Affected{CPE: "cpe:2.3:o:dlink:dir-605l_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndIncl: "1.14b06"}})
	for _, c := range []struct {
		ver          string
		found, asked bool
	}{
		{"1.14B05", true, false},
		{"1.14b06", true, false},
		{"1.14b07", false, false},
		{"2.01", false, false},
		{"1.14", false, true},
	} {
		res := MatchAsset(notedLine("dlink", "DIR-605L firmware", "dir-605l_firmware", c.ver), []Vuln{v}, nil, t0)
		found := slices.Contains(newCVEs(res), v.CVE)
		asked := slices.Contains(askedOf(res), v.CVE)
		if found != c.found || asked != c.asked {
			t.Errorf("%s: finding %v, asked %v; want %v, %v", c.ver, found, asked, c.found, c.asked)
		}
	}
}

// Check Point counts its hotfix Takes inside each release: "R81.20 Take 43" is inside "R81.20 lessThan R81.20 Take 54", "R81.20 Take 60"
// and R82 are outside, R81.10 is before the range, whatever its Take number. The generic comparison read none of these.
func TestMatch_CheckPointTakeOrdersInsideItsRelease(t *testing.T) {
	t.Parallel()
	v := notedVuln("CVE-2024-24919", Affected{CPE: "cpe:2.3:o:checkpoint:quantum_security_gateway_firmware:*:*:*:*:*:*:*:*",
		Range: VersionRange{StartIncl: "R81.20", EndExcl: "R81.20 Take 54"}})
	for ver, found := range map[string]bool{"R81.20 Take 43": true, "R81.20 Take 60": false, "R82": false, "R81.10 Take 150": false} {
		res := MatchAsset(notedLine("checkpoint", "Quantum Security Gateway firmware", "quantum_security_gateway_firmware", ver), []Vuln{v}, nil, t0)
		if got := slices.Contains(newCVEs(res), v.CVE); got != found {
			t.Errorf("%s: finding %v, want %v", ver, got, found)
		}
	}
}

// The fixed release a finding names is read in the notation too: a gateway on R81.20 Take 20 is fixed by R81.20's Take 54, not by R81.10's
// Take 150, a larger number of another release. The generic comparison read none of these and named no fix.
func TestFixedIn_TheNotationOrdersTheFixChoice(t *testing.T) {
	t.Parallel()
	cpe := "cpe:2.3:o:checkpoint:quantum_security_gateway_firmware:*:*:*:*:*:*:*:*"
	v := notedVuln("CVE-2026-0430", Affected{CPE: cpe, Range: VersionRange{StartIncl: "R81.10", EndExcl: "R81.10 Take 150"}},
		Affected{CPE: cpe, Range: VersionRange{StartIncl: "R81.20", EndExcl: "R81.20 Take 54"}})
	a := notedLine("checkpoint", "Quantum Security Gateway firmware", "quantum_security_gateway_firmware", "R81.20 Take 20")
	if got := FixOf(a, a.Software[0], v); got.Kind != FixUpdate || got.Version != "R81.20 Take 54" {
		t.Errorf("fix %+v, want an update to R81.20 Take 54", got)
	}
}

// A D-Link finding opened on 1.14B05 (fixed in 1.14b06); the device then reports 1.14, its version without the build. The closing gate
// reads the row in D-Link's notation too: 1.14 is not ordered against 1.14b06, so nothing proves the router fixed and the finding is held,
// never closed. On 1.14b07 the row's end proves it fixed.
func TestGate_ANotationRowsProofUsesTheNotation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		to     string
		closed bool
	}{{"1.14", false}, {"1.14b07", true}} {
		e := newEnv(t)
		e.feeds.vulns = []Vuln{notedVuln("CVE-2026-0431", Affected{CPE: "cpe:2.3:o:dlink:dir-605l_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.14b06"}})}
		e.inv.match = map[string]Asset{"a-1": notedLine("dlink", "DIR-605L firmware", "dir-605l_firmware", "1.14B05")}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-1' AND state = 'open'`); n != 1 {
			t.Fatalf("%s: %d findings open on 1.14B05, want 1", c.to, n)
		}
		e.advance(ReconcileEvery)
		e.inv.match = map[string]Asset{"a-1": notedLine("dlink", "DIR-605L firmware", "dir-605l_firmware", c.to)}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		f := e.only(t)
		if closed := f.State != StateOpen; closed != c.closed {
			t.Errorf("on %s: state %s via %s (held %s), want closed %v", c.to, f.State, f.Via, f.Evidence.Held, c.closed)
		}
	}
}

package findings

import (
	"testing"
)

// gateOfWindows is the closing gate's answer for the "not affected" the matcher returns for entry v on device a's Windows row, read with
// list as the rest of the feed (NVD must name the device's release somewhere); ok is false when the matcher returned none.
func gateOfWindows(t *testing.T, a Asset, v Vuln, list ...Vuln) (would string, cause GateCause, producer string, ok bool) {
	t.Helper()
	dm := newDevMatch(a, append([]Vuln{v}, list...), winNow)
	dm.shadowGate()
	res := dm.result(nil, map[string]bool{v.CVE: true})
	for _, m := range res.NotAffected {
		if m.CVE != v.CVE || m.gate == nil {
			continue
		}
		s := a.Software[0]
		in := swInfoOn(s, a)
		in.shadow = true
		would, cause, producer = gateWould(a, s, in, v, []*gateShadow{m.gate})
		return would, cause, producer, true
	}
	return "", "", "", false
}

// A Windows release first shipped after the fix of every release an entry lists carries the fix: the gate reads it as a
// released_after_fix proof of Microsoft's release data (the fix builds NVD states, dated by Microsoft's updates, and the release's first
// public build), for the device's release from that build on. It holds for an exploited CVE (a stated fix, not an inference). An entry
// whose list only leaves the release out (no dated fix) gives the gate nothing to read: the matcher closes nothing.
func TestGateWindows_ReleasedAfterTheFixIsMicrosoftsReleaseData(t *testing.T) {
	pc := winPC(26100, false, "7092", "x64")
	if _, _, _, ok := gateOfWindows(t, pc, cve36884, cve62215); ok {
		t.Fatal("no dated fix: the matcher closed the pair")
	}
	learnAugust2023(t)
	if !cve36884.exploited() {
		t.Fatal("the fixture is not an exploited CVE")
	}
	would, cause, producer, ok := gateOfWindows(t, pc, cve36884, cve62215)
	if !ok {
		t.Fatal("dated fix before 24H2 shipped: the matcher did not close the pair")
	}
	if would != "not_affected" || cause != "" || producer != prodWindowsShipped {
		t.Errorf("gate %s (%s) by %s, want not_affected by %s", would, cause, producer, prodWindowsShipped)
	}
	// the proof itself: its kind, format and scope (the device's release from its first public build)
	dm := newDevMatch(pc, []Vuln{cve36884, cve62215}, winNow)
	dm.shadowGate()
	res := dm.result(nil, map[string]bool{cve36884.CVE: true})
	if len(res.NotAffected) != 1 || res.NotAffected[0].gate == nil || len(res.NotAffected[0].gate.proofs) != 1 {
		t.Fatalf("not affected: %+v", res.NotAffected)
	}
	p := res.NotAffected[0].gate.proofs[0]
	if p.Kind != ProofReleasedAfterFix || p.Src.Format != FormatMSRelease || p.Src.Ref != "KB5029247" || len(p.Scope.Versions.Ranges) != 1 ||
		p.Scope.Versions.Ranges[0].From != "10.0.26100.1742" || !p.Scope.Origin.Upstream {
		t.Errorf("proof: %+v", p)
	}
}

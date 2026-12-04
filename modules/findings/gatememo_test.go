package findings

import (
	"fmt"
	"testing"
	"time"
)

// A device whose kernel row first read an old installed image (its running release came after its first list) opened a finding per
// kernel CVE Ubuntu fixed later; when the running release arrives above every fix, the next match closes them all in one write. The
// closing gate reads each gone finding, and it read the device's whole row list again for each one inside the write transaction: on
// a box with 5,000 such findings the write outlived its deadline and every retry failed the same way, so they stayed open. The rows
// are read once for all of them. Not parallel: it counts the package's derivations.
func TestGate_ManyGoneFindingsReadTheRowsOnce(t *testing.T) {
	e := newEnv(t)
	const n = 60
	kernel := func(full string) Asset {
		a := Asset{ID: "a-1", Name: "web-01", OS: "Ubuntu 26.04.1 LTS", AgentOS: "Ubuntu 26.04.1 LTS", Software: []Software{{ID: "s-k", Display: "Kernel",
			Vendor: "Linux", Product: "Kernel", Version: "7.0.0", Source: "agent", Packaged: true, PkgVersion: full, PkgSource: "linux-signed"}}}
		for i := range 40 { // the rest of the device's packages
			a.Software = append(a.Software, Software{ID: fmt.Sprintf("s-%d", i), Display: fmt.Sprintf("pkg%d", i), Vendor: "Acme", Product: fmt.Sprintf("pkg%d", i),
				Version: "1.0", CPE: fmt.Sprintf("cpe:2.3:a:acme:pkg%d:1.0:*:*:*:*:*:*:*", i), Source: "agent"})
		}
		return a
	}
	var vulns []Vuln
	for i := range n {
		vulns = append(vulns, Vuln{CVE: fmt.Sprintf("CVE-2026-%d", 70000+i), NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(0, -1, 0),
			Affected: []Affected{{CPE: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "7.1"}}},
			Distro:   []DistroFix{{Distro: "ubuntu", Release: "26.04", Package: "linux", Status: "fixed", Fixed: "7.0.0-31.31"}}, DistroOn: map[string]bool{"ubuntu": true}})
	}
	e.feeds.vulns = vulns
	e.inv.match["a-1"] = kernel("7.0.0-30.30")
	if res, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil || len(res.Created) != n {
		t.Fatalf("below Ubuntu's fix: %d created, %v", len(res.Created), err)
	}
	e.advance(time.Minute)
	e.inv.match["a-1"] = kernel("7.0.0-44.44")
	before := rowsDerived.Load()
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if open := e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`); open != 0 {
		t.Errorf("%d findings still open above Ubuntu's fix", open)
	}
	if d := rowsDerived.Load() - before; d > 2 { // the match's own reading and the gate's, never one per gone finding
		t.Errorf("the device's rows were derived %d times for %d gone findings", d, n)
	}
}

package findings

import (
	"strings"
	"testing"
)

// A model a person set is named in the notes that rule a finding out or hold it on a model: whose word it is, and, when the device
// states another model, that the device's own decides (inventory INV-66).
func TestPersonsModelIsNamedInTheNotes(t *testing.T) {
	t.Parallel()
	vulns := loadGolden(t, "testdata/kev-nvd-junos-n23.json")
	var ex Vuln
	for _, v := range vulns {
		if v.CVE == "CVE-2023-36844" { // EX Series only
			ex = v
		}
	}
	if ex.CVE == "" {
		t.Fatal("the EX-only CVE is not in the golden file")
	}
	s := Software{ID: osSoftwareID(labEX4200().ID), Display: "Juniper Junos OS"}

	// the device states no model of its own: a person's MX480 rules the EX-only CVE out, and the note names the person
	a := labEX4200()
	a.Model = "MX480"
	a.ModelCorrection = "op@acme.example set the model to MX480 on 17 Nov 2026"
	m, out := judge(a, s, swInfo{}, ex, keyIDs(ex), t0)
	if out != outRuledOut || !strings.Contains(m.Evidence.Summary, "this device's model is MX480.") || !strings.Contains(m.Evidence.Summary, "op@acme.example set the model to MX480 on 17 Nov 2026.") {
		t.Errorf("no stated model: %v %q", out, m.Evidence.Summary)
	}
	// the device's own model decides: the EX-only CVE is not ruled out, and a series note on another CVE would still name the person
	b := labEX4200()
	b.ModelCorrection = "op@acme.example set the model to MX480 on 17 Nov 2026; the device states EX4200-48T, which decides"
	if _, out := judge(b, s, swInfo{}, ex, keyIDs(ex), t0); out == outRuledOut {
		t.Errorf("a person's model overrode the device's own: %v", out)
	}
	var mxOnly Vuln
	for _, v := range vulns {
		if v.CVE == "CVE-2023-36846" { // SRX Series only: ruled out on an EX whatever the person said
			mxOnly = v
		}
	}
	m, out = judge(b, s, swInfo{}, mxOnly, keyIDs(mxOnly), t0)
	if out != outRuledOut || !strings.Contains(m.Evidence.Summary, "this device's model is EX4200-48T.") || !strings.Contains(m.Evidence.Summary, "the device states EX4200-48T, which decides.") {
		t.Errorf("conflict: %v %q", out, m.Evidence.Summary)
	}
	// without a person, nothing is added
	if m, _ := judge(labEX4200(), s, swInfo{}, mxOnly, keyIDs(mxOnly), t0); strings.Contains(m.Evidence.Summary, "set the model") {
		t.Errorf("a note names a person nobody was: %q", m.Evidence.Summary)
	}

	// the hardware note: the model the device states, and the person when one set it
	n := &HardwareNote{Vendor: "Juniper", Listed: []string{"SRX Series"}, Model: "MX480", Kept: KeptUnverified, Person: "op@acme.example set the model to MX480 on 17 Nov 2026"}
	if why := hardwareWhy(n, Vuln{CVE: "CVE-2099-1"}, "Junos OS"); !strings.Contains(why, "op@acme.example set the model to MX480 on 17 Nov 2026.") {
		t.Errorf("the hardware note does not name the person: %q", why)
	}
	n.Person = ""
	if why := hardwareWhy(n, Vuln{CVE: "CVE-2099-1"}, "Junos OS"); strings.Contains(why, "set the model") {
		t.Errorf("%q", why)
	}
}

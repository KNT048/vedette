package findings

import (
	"slices"
	"testing"

	"github.com/knt048/vedette/core/productid"
)

// cve202430410 is CVE-2024-30410 as the CVE record states it: Juniper's own rows (the CNA's, its whole word) limited to the EX4300,
// and CISA's ADP rows of the same releases with no hardware; with NVD's row of Junos OS when nvd is set (NVD writes it as Junos AND
// EX4300 hardware).
func cve202430410(t *testing.T, nvd bool) Vuln {
	t.Helper()
	key := productid.Key("Juniper", "Junos OS")
	spans := [][3]string{{"", "20.4R3-S10", ""}, {"21.2", "21.2R3-S7", ""}, {"21.4", "21.4R3-S6", ""}}
	cna := schemedRows(t, "juniper-junos", key, spans...)
	for i := range cna {
		cna[i].ModelOnly, cna[i].Platforms, cna[i].Complete, cna[i].VendorCNA = true, []string{"EX4300"}, true, true
	}
	adp := schemedRows(t, "juniper-junos", key, spans...)
	for i := range adp {
		adp[i].Origin = RangeADP
	}
	v := Vuln{CVE: "CVE-2024-30410", NVDAnswered: true, Origin: RangeCNA, Published: uncNew, Schemed: slices.Concat(cna, adp)}
	if nvd {
		v.Affected = []Affected{{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "20.4"},
			Hardware: []string{"juniper:ex4300", "juniper:ex4300-24p"}, HardwareRead: true}}
	}
	return v
}

// A third party's rows add versions, never hardware: when the CNA's own rows of a product all name the hardware they hold on, an ADP's
// rows of that product that name none hold on that hardware too (cnaHardware). On an EX4200 the CISA rows of CVE-2024-30410 no
// longer open it as rows for every device: with NVD's row covering the release it stays open (a wrong match is cheaper than a missed
// one) in the "only on other hardware" group, with the note; without NVD's row, the vendor's record of other hardware decides, as it
// does with the CNA's rows alone. On the EX4300 itself, where the CNA names no hardware, or where the CNA has no row, nothing changes.
func TestMatchAsset_ADPRowsInheritTheCNAsHardware(t *testing.T) {
	t.Parallel()
	ex4300 := func() Asset {
		a := labEX4200()
		a.Model, a.Name = "EX4300-48T", "Juniper Networks EX4300-48T"
		return a
	}
	withNVD := cve202430410(t, true)

	// the reported case: NVD's row covers 15.1R7.9, so the finding stays, now with the note
	r := MatchAsset(labEX4200(), []Vuln{withNVD}, nil, t0)
	if len(r.New) != 1 {
		t.Fatalf("EX4200 with NVD's row: %d findings, want the one NVD's row opens", len(r.New))
	}
	n := r.New[0].Evidence.Hardware
	if n == nil || n.Model != "EX4200-48T" || !slices.Equal(n.Listed, []string{"EX4300"}) || n.Kept != KeptUnverified {
		t.Fatalf("EX4200 with NVD's row: note %+v, want the EX4300 listed, kept unverified", n)
	}

	// only the ADP's rows reach the release: the CNA's record of other hardware decides, as for its own rows
	if r := MatchAsset(labEX4200(), []Vuln{cve202430410(t, false)}, nil, t0); len(r.New) != 0 {
		t.Errorf("EX4200, the record's rows only: %d findings, want none (Juniper lists the EX4300 only)", len(r.New))
	}

	// the hardware the CNA names: the ADP's rows open it as before, with no note
	for _, v := range []Vuln{withNVD, cve202430410(t, false)} {
		r := MatchAsset(ex4300(), []Vuln{v}, nil, t0)
		if len(r.New) != 1 || r.New[0].Evidence.Hardware != nil {
			t.Errorf("EX4300 (NVD's row %v): %+v, want one finding with no note", v.Affected != nil, r.New)
		}
	}

	// a CNA row for every device: no limit to inherit, the ADP's rows open it as before
	every := cve202430410(t, false)
	every.Schemed = slices.Clone(every.Schemed)
	every.Schemed[0].ModelOnly, every.Schemed[0].Platforms = false, nil
	if r := MatchAsset(labEX4200(), []Vuln{every}, nil, t0); len(r.New) != 1 || r.New[0].Evidence.Hardware != nil {
		t.Errorf("a CNA row for every device: %+v, want one finding with no note", r.New)
	}

	// a limit that is not the vendor's whole word (Complete false: a third party's CNA, or no default status): nothing inherited
	partial := cve202430410(t, false)
	partial.Schemed = slices.Clone(partial.Schemed)
	for i := range partial.Schemed {
		if partial.Schemed[i].Origin == RangeCNA {
			partial.Schemed[i].Complete = false
		}
	}
	if r := MatchAsset(labEX4200(), []Vuln{partial}, nil, t0); len(r.New) != 1 {
		t.Errorf("a CNA limit that is not complete: %d findings, want the ADP's rows to open it", len(r.New))
	}

	// no row of the CNA's: the ADP's rows open it, nothing to inherit
	adpOnly := cve202430410(t, false)
	adpOnly.Schemed = slices.DeleteFunc(slices.Clone(adpOnly.Schemed), func(r SchemedRange) bool { return r.Origin == RangeCNA })
	if r := MatchAsset(labEX4200(), []Vuln{adpOnly}, nil, t0); len(r.New) != 1 || r.New[0].Evidence.Hardware != nil {
		t.Errorf("no CNA row: %+v, want one finding with no note", r.New)
	}

	// an exploited CVE on a model only an LLDP frame states: the ADP's rows open it as before (any host may send that model), and the
	// note still says Juniper lists it on the EX4300 only, kept because it is exploited
	kev := func(nvd bool) Vuln {
		v := cve202430410(t, nvd)
		v.Vendor, v.Product, v.Source, v.DateAdded = "Juniper", "Junos OS", "cisa-kev", uncNew
		return v
	}
	for _, nvd := range []bool{false, true} {
		r := MatchAsset(labEX4200(), []Vuln{kev(nvd)}, nil, t0)
		if len(r.New) != 1 {
			t.Fatalf("exploited, LLDP model, NVD's row %v: %d findings, want 1", nvd, len(r.New))
		}
		if n := r.New[0].Evidence.Hardware; n == nil || n.Kept != KeptExploited || !slices.Equal(n.Listed, []string{"EX4300"}) {
			t.Errorf("exploited, LLDP model, NVD's row %v: note %+v, want the EX4300 listed, kept exploited", nvd, n)
		}
	}
	// the model a person set: their word, so the vendor's limit holds for the ADP's rows too (as for the CNA's rows alone)
	person := labEX4200()
	person.ModelCorrection = "admin@example.com"
	if r := MatchAsset(person, []Vuln{kev(false)}, nil, t0); len(r.New) != 0 {
		t.Errorf("exploited, a person's model: %d findings, want none (Juniper lists the EX4300 only)", len(r.New))
	}
	// a Virtual Chassis named by its master: its members may be EX4300s, so the ADP's rows still open it, with no note
	for _, model := range []string{"EX4200-VC", "Virtual Chassis"} {
		vc := labEX4200()
		vc.Model = model
		if r := MatchAsset(vc, []Vuln{cve202430410(t, false)}, nil, t0); len(r.New) != 1 || r.New[0].Evidence.Hardware != nil {
			t.Errorf("model %q, no NVD row: %+v, want one finding with no note", model, r.New)
		}
	}

	// the shared entry is never written: the ADP's rows keep no hardware
	for _, row := range withNVD.Schemed {
		if row.Origin == RangeADP && (row.ModelOnly || row.Platforms != nil) {
			t.Fatalf("the entry's own row changed: %+v", row)
		}
	}
}

package findings

import (
	"strings"
	"testing"
)

// A vendor's "Multiple Products" entry reaches every row of the vendor by its key; when the record's rows name only other products of
// that vendor, the record states which products the CVE is about, and the installed one is not among them. That is a fact about the
// product's identity, not a reading of its version: the pair is an identity exit (others_named), the products the rows name are its
// evidence, and a finding of the pair that is no longer detected closes as data corrected instead of being held as a question. Acme
// Widget Server and Acme Gadget are products no audit names, so only the rows below decide.
func TestOthersNamed_AnIdentityExitOnlyWhenEveryRowNamesAnotherProduct(t *testing.T) {
	t.Parallel()
	const (
		cve       = "CVE-2026-1101"
		gadget    = "cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*"
		stated    = "cpe:2.3:a:acme:widget_server:3.2.5:*:*:*:*:*:*:*"
		renamedAs = "cpe:2.3:a:acme:widget_server_pro:*:*:*:*:*:*:*:*" // a name the line could be under (a later name of it)
	)
	multi := func(rows ...Affected) Vuln {
		return Vuln{CVE: cve, Vendor: "Acme", Product: "Multiple Products", Source: "cisa-kev", NVDAnswered: true, Affected: rows}
	}
	inside := Affected{CPE: widgetCPE, Range: VersionRange{StartIncl: "3.0", EndExcl: "3.3"}}
	onlyGadget := []Affected{{CPE: gadget, Range: VersionRange{StartIncl: "1.0", EndExcl: "1.4.2"}}}
	world := func(t *testing.T, cpe string) (*env, *Asset) {
		t.Helper()
		e, a := widgetWorld(t)
		a.Software[0].CPE, a.Software[0].KevKeys = cpe, []string{"acme|multiple products"}
		if f := widgetPass(t, e, a, multi(inside)); f.State != StateOpen || !f.Detected {
			t.Fatalf("setup: the rows name the line and its version is inside: %+v", f)
		}
		return e, a
	}

	t.Run("the rows name only another product", func(t *testing.T) {
		t.Parallel()
		e, a := world(t, stated)
		f := widgetPass(t, e, a, multi(onlyGadget...))
		if f.State != StateHandled || f.Resolution != ResolutionNotRelevant || f.Via != ViaDataCorrected || f.ResolvedBy != SystemUser || f.held() != "" {
			t.Fatalf("%+v, want closed by Vedette as data corrected, not held", f)
		}
		if !strings.Contains(f.Note, "gadget") || !strings.Contains(f.Note, cve) {
			t.Errorf("closing note %q, want the products the rows name", f.Note)
		}
		// the step the gate reads: an identity exit the record states, naming its products, for an exploited entry too
		v := multi(onlyGadget...)
		s := a.Software[0]
		in := rowInfo(s, *a)
		gs := gateStepsOf(*a, v, nil, s.ID, t0)
		if len(gs) != 1 || gs[0].producer != prodOthersOnly || !gs[0].identity || gs[0].named != "gadget" {
			t.Fatalf("steps %+v, want one identity exit of %s naming gadget", gs, prodOthersOnly)
		}
		if would, cause, by := gateWould(*a, s, in, v, gs); would != gateWouldOthersNamed || cause != "" || by != prodOthersOnly {
			t.Errorf("gate %s (%s) by %s, want %s", would, cause, by, gateWouldOthersNamed)
		}
		if u := unproved(pairState{by: RangeNVD, gate: gateWouldOthersNamed}); u != "" {
			t.Errorf("coverage counts the exit unproved (%s), want decided", u)
		}
	})

	for _, c := range []struct {
		name string
		cpe  string
		rows []Affected
	}{
		{"the rows also name the installed product", stated, append(onlyGadget, Affected{CPE: widgetCPE, Range: widgetOtherLines[0]}, Affected{CPE: widgetCPE, Range: widgetOtherLines[1]})},
		{"the rows also name a product the line could be", stated, append(onlyGadget, Affected{CPE: renamedAs, Range: VersionRange{StartIncl: "2.0", EndExcl: "2.4.5"}})},
		{"the record has no rows", stated, nil},
		{"the line's own names state no product", "", onlyGadget},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, a := world(t, c.cpe)
			f := widgetPass(t, e, a, multi(c.rows...))
			if f.State != StateOpen || f.held() == "" || strings.Contains(f.Note, "not one of them") {
				t.Fatalf("%+v, want held open as before: no identity exit", f)
			}
			v := multi(c.rows...)
			s := a.Software[0]
			if would, _, _ := gateWould(*a, s, rowInfo(s, *a), v, gateStepsOf(*a, v, nil, s.ID, t0)); would == gateWouldOthersNamed {
				t.Errorf("the gate reads an identity exit")
			}
		})
	}
}

// The exit is about the product, not the version: an exploited CVE and one no list names read the same, and a mix of the exit with a
// step that states nothing is no exit.
func TestOthersNamed_TheGateReadsTheExitWhateverTheExploitation(t *testing.T) {
	t.Parallel()
	_, a := widgetWorld(t)
	s := a.Software[0]
	in := rowInfo(s, *a)
	in.shadow = true
	exit := shadowOthersNamed(in, "gadget")
	for _, listed := range []bool{false, true} {
		v := Vuln{CVE: "CVE-2026-1102", Affected: []Affected{{CPE: "cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*"}}}
		if listed {
			v.Vendor, v.Product = "Acme", "Multiple Products"
		}
		if would, _, _ := gateWould(*a, s, in, v, []*gateShadow{exit}); would != gateWouldOthersNamed {
			t.Errorf("exploited %v: gate %s, want %s", v.exploited(), would, gateWouldOthersNamed)
		}
		if would, cause, _ := gateWould(*a, s, in, v, []*gateShadow{exit, shadowStop(in, prodRuledOutNoProof)}); would == gateWouldOthersNamed || would == gateWouldIdentity || cause == "" {
			t.Errorf("exploited %v, beside a step that states nothing: gate %s (%s), want undecided with a cause", v.exploited(), would, cause)
		}
	}
	if g := shadowOthersNamed(rowInfo(s, *a), "gadget"); g != nil {
		t.Errorf("a row that records no shadow: %+v", g)
	}
}

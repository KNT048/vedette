package findings

import (
	"strings"
	"testing"
)

// A vendor's "Multiple Products" entry reaches every row of the vendor by its key. When the record's rows name only other products of
// that vendor than the line, the closing gate says so by name (cause others_named) instead of "no proof": a finding of the pair that is
// no longer detected stays held, its held event names the products the rows name, so a person can close it in one step. The rows of
// NVD's list are not a statement that every product they leave out is unaffected (a product may ship another's code), so for an
// exploited CVE this never closes anything. Acme Widget Server and Acme Gadget are products no audit names: only the rows below decide.
func TestOthersNamed_HeldWithTheProductsTheRowsName(t *testing.T) {
	t.Parallel()
	const (
		cve       = "CVE-2026-1101"
		gadget    = "cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*"
		stated    = "cpe:2.3:a:acme:widget_server:3.2.5:*:*:*:*:*:*:*"
	)
	multi := func(rows ...Affected) Vuln {
		return Vuln{CVE: cve, Vendor: "Acme", Product: "Multiple Products", Source: "cisa-kev", NVDAnswered: true, Affected: rows}
	}
	inside := func(cpe string) Affected { return Affected{CPE: cpe, Range: VersionRange{StartIncl: "3.0", EndExcl: "3.3"}} }
	onlyGadget := []Affected{{CPE: gadget, Range: VersionRange{StartIncl: "1.0", EndExcl: "1.4.2"}}}
	// world opens a finding of the pair: a row names the line (row) and its version is inside, then the rows change to rows.
	world := func(t *testing.T, cpe string, row Affected, rows []Affected) (*env, *Asset, Finding) {
		t.Helper()
		e, a := widgetWorld(t)
		a.Software[0].CPE, a.Software[0].KevKeys = cpe, []string{"acme|multiple products"}
		if f := widgetPass(t, e, a, multi(row)); f.State != StateOpen || !f.Detected {
			t.Fatalf("setup: the rows name the line and its version is inside: %+v", f)
		}
		return e, a, widgetPass(t, e, a, multi(rows...))
	}
	heldNote := func(t *testing.T, e *env, id string) string {
		t.Helper()
		evs, err := eventsOf(t.Context(), e.db.Reader(), `f.id = ?`, id)
		if err != nil {
			t.Fatal(err)
		}
		note := ""
		for _, ev := range evs[id] {
			if ev.Kind == EvHeld {
				note = ev.Detail.Note
			}
		}
		return note
	}

	t.Run("the rows name only another product", func(t *testing.T) {
		t.Parallel()
		e, a, f := world(t, stated, inside(widgetCPE), onlyGadget)
		if f.State != StateOpen || f.held() != CauseOthersNamed || e.heldEvents(t, f.ID) != 1 {
			t.Fatalf("%s held %q, %d held events; want held open by %s, one event", f.State, f.held(), e.heldEvents(t, f.ID), CauseOthersNamed)
		}
		if n := heldNote(t, e, f.ID); !strings.Contains(n, "gadget") || !strings.Contains(n, cve) || !strings.Contains(n, "Acme Widget Server") {
			t.Errorf("held note %q, want the products the rows name, the CVE and the software", n)
		}
		v := multi(onlyGadget...)
		s := a.Software[0]
		gs := gateStepsOf(*a, v, nil, s.ID, t0)
		if len(gs) != 1 || gs[0].producer != prodOthersOnly || gs[0].named != "gadget" {
			t.Fatalf("steps %+v, want one %s step naming gadget", gs, prodOthersOnly)
		}
		if would, cause, by := gateWould(*a, s, rowInfo(s, *a), v, gs); would != GateUndecided.String() || cause != CauseOthersNamed || by != prodOthersOnly {
			t.Errorf("gate %s (%s) by %s, want undecided (%s)", would, cause, by, CauseOthersNamed)
		}
		if u := unproved(pairState{by: RangeNVD, gate: GateUndecided.String(), gateCause: string(CauseOthersNamed)}); u != string(CauseOthersNamed) {
			t.Errorf("coverage detail %q, want undecided %s", u, CauseOthersNamed)
		}
	})

	for _, c := range []struct {
		name string
		cpe  string
		row  Affected // the row of the first pass, which names the line
		rows []Affected
	}{
		{"the rows also name the installed product", stated, inside(widgetCPE),
			append(onlyGadget, Affected{CPE: widgetCPE, Range: widgetOtherLines[0]}, Affected{CPE: widgetCPE, Range: widgetOtherLines[1]})},
		{"a row names a later name of the line", stated, inside(widgetCPE),
			append(onlyGadget, Affected{CPE: "cpe:2.3:a:acme:widget_server_pro:*:*:*:*:*:*:*:*", Range: widgetOtherLines[0]})},
		{"a row names a shorter name the line's extends", stated, inside(widgetCPE),
			[]Affected{{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: widgetOtherLines[0]}}},
		{"a row names the line's product under another vendor", stated, inside(widgetCPE),
			[]Affected{{CPE: "cpe:2.3:a:acmecorp:widget_server:*:*:*:*:*:*:*:*", Range: widgetOtherLines[0]}}},
		{"the record has no rows", stated, inside(widgetCPE), nil},
		{"the line's own names state no product", "", inside(widgetCPE), onlyGadget},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, a, f := world(t, c.cpe, c.row, c.rows)
			if f.State != StateOpen || f.held() == "" || f.held() == CauseOthersNamed {
				t.Fatalf("%s held %q, want held open as before, not by %s", f.State, f.held(), CauseOthersNamed)
			}
			if n := heldNote(t, e, f.ID); n != "" {
				t.Errorf("held note %q, want none", n)
			}
			v := multi(c.rows...)
			s := a.Software[0]
			if _, cause, _ := gateWould(*a, s, rowInfo(s, *a), v, gateStepsOf(*a, v, nil, s.ID, t0)); cause == CauseOthersNamed {
				t.Errorf("the gate names other products")
			}
		})
	}
}

// The gate never closes on another product's rows alone, whatever the exploitation, and a mix with a step that states nothing is
// "no proof".
func TestOthersNamed_TheGateNeverClosesOnOtherProductsRows(t *testing.T) {
	t.Parallel()
	_, a := widgetWorld(t)
	s := a.Software[0]
	in := rowInfo(s, *a)
	in.shadow = true
	named := shadowOthersNamed(in, "gadget")
	for _, listed := range []bool{false, true} {
		v := Vuln{CVE: "CVE-2026-1102", Affected: []Affected{{CPE: "cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*"}}}
		if listed {
			v.Vendor, v.Product = "Acme", "Multiple Products"
		}
		if would, cause, _ := gateWould(*a, s, in, v, []*gateShadow{named}); would != GateUndecided.String() || cause != CauseOthersNamed {
			t.Errorf("exploited %v: gate %s (%s), want undecided (%s)", v.exploited(), would, cause, CauseOthersNamed)
		}
		if would, cause, _ := gateWould(*a, s, in, v, []*gateShadow{named, shadowStop(in, prodRuledOutNoProof)}); would != GateUndecided.String() || cause != CauseNoProof {
			t.Errorf("exploited %v, beside a step that states nothing: gate %s (%s), want undecided (%s)", v.exploited(), would, cause, CauseNoProof)
		}
	}
	if g := shadowOthersNamed(rowInfo(s, *a), "gadget"); g != nil {
		t.Errorf("a row that records no shadow: %+v", g)
	}
	if !strings.Contains(HeldWords(CauseOthersNamed), "other products") {
		t.Errorf("held words %q", HeldWords(CauseOthersNamed))
	}
}

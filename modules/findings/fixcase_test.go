package findings

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/versionscheme"
)

// Letter case never makes another release: two spellings of one fix ("20.4R3-S10" and CISA's "20.4r3-s10", a maker's "V6.1.2" and
// "v6.1.2") are one fix group, order and open alike, and never read as a raised or different fix.
func TestFixCase_TwoSpellingsAreOneRelease(t *testing.T) {
	t.Parallel()
	up, low := Fix{Kind: FixUpdate, Version: "20.4R3-S10"}, Fix{Kind: FixUpdate, Version: "20.4r3-s10"}
	if a, b := FixKey("juniper|junos os", up), FixKey("juniper|junos os", low); a != b || a != "juniper|junos os|update|20.4r3-s10" {
		t.Errorf("fix keys %q and %q, want one", a, b)
	}
	for _, f := range []Fix{up, low, {Kind: FixDistroUpdate, Version: "1.2-3", Channel: ChannelUbuntuPro}} {
		if got := productPart(Finding{FixKey: FixKey("juniper|junos os", f), Fix: f}); got != "juniper|junos os" {
			t.Errorf("product of %+v: %q", f, got)
		}
	}
	if c, ok := compareFix(FixUpdate, "juniper|junos os", up.Version, low.Version); !ok || c != 0 {
		t.Errorf("compareFix: %d %v, want one release", c, ok)
	}
	if !SameVersion("V7.2.8.5", "v7.2.8.5") || SameVersion("7.2.8.5", "7.2.8.6") {
		t.Error("SameVersion")
	}
	for _, c := range [][2]string{{"1.1.1W", "1.1.1w"}, {"V7.2.8.5", "v7.2.8.5"}, {"2.0.0-RC1", "2.0.0-rc1"}} {
		for _, v := range []string{"1.1.1v", "7.2.8.4", "7.2.8.5", "2.0.0-rc1", "2.0.0"} {
			a, b := VersionRange{EndExcl: c[0]}.Contains(v), VersionRange{EndExcl: c[1]}.Contains(v)
			if a != b {
				t.Errorf("%s inside before %s: %v, before %s: %v", v, c[0], a, c[1], b)
			}
		}
		if o, ok := CompareVersions(c[0], c[1]); !ok || o != 0 {
			t.Errorf("CompareVersions(%q, %q) = %d %v", c[0], c[1], o, ok)
		}
	}
	// the product's own scheme: two spellings of one end are one span, never a conflict of two ends
	s, _ := versionscheme.Lookup("juniper-junos")
	a, ok1 := s.Span("21.4", "21.4R3-S7", "")
	b, ok2 := s.Span("21.4", "21.4r3-s7", "")
	if !ok1 || !ok2 || len(versionscheme.Conflicts([]versionscheme.Span{a, b})) != 0 {
		t.Errorf("two spellings of one Junos fix conflict: %v", versionscheme.Conflicts([]versionscheme.Span{a, b}))
	}
	// one line's groups: the two spellings combine into one block, named once
	gs := []lineGroup{groupOf("s", FixUpdate, "V6.1.2", 3), groupOf("s", FixUpdate, "v6.1.2", 1)}
	combine(gs, nil)
	if gs[0].Block != gs[1].Block {
		t.Errorf("blocks %q and %q, want one", gs[0].Block, gs[1].Block)
	}
}

// On a device two CVEs whose ranges end at one release written two ways open alike and are one fix group, named in one spelling;
// a later pass keeps their fixes without a "fix changed" event.
func TestFixCase_OneGroupOnADevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v1 := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{EndExcl: "V6.1.2"}})
	v2 := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{EndExcl: "v6.1.2"}})
	v2.CVE = "CVE-2022-27594"
	e.feeds.vulns = []Vuln{v1, v2}
	e.device(nas("6.1.1"))
	e.match()
	gs, err := e.svc.lineGroups(t.Context(), ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != 1 || gs[0].All != 2 || gs[0].Fix.Version != "V6.1.2" {
		t.Fatalf("groups %+v, want one group of both CVEs named V6.1.2", gs)
	}
	e.match()
	var changed int
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM fnd_finding_event WHERE kind = ?`, string(EvFixChanged)).Scan(&changed); err != nil || changed != 0 {
		t.Fatalf("fix_changed events %d, %v", changed, err)
	}
}

// A fix change names the new release as written, not as its folded key: "20.4R3-S12" and Windows' "24H2" stay as the vendor writes them.
func TestFixCase_HistoryNamesTheFixAsWritten(t *testing.T) {
	t.Parallel()
	for _, f := range []Fix{{Kind: FixUpdate, Version: "20.4R3-S12"}, {Kind: FixFeatureUpdate, Version: "24H2"}} {
		h := historyEntry(Event{Kind: EvFixChanged, Detail: EventDetail{To: FixKey("p|q", f), ToFix: f.Version}})
		if !strings.Contains(h.Note, f.Version) {
			t.Errorf("%s: %q", f.Version, h.Note)
		}
	}
	// a pass that moves the fix stores the release as written on its event
	e := newEnv(t)
	v := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{EndExcl: "V6.1.2"}})
	e.feeds.vulns = []Vuln{v}
	e.device(nas("6.1.1"))
	e.match()
	v.Affected[0].Range.EndExcl = "V6.1.3"
	e.feeds.vulns = []Vuln{v}
	e.match()
	var detail string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT detail FROM fnd_finding_event WHERE kind = ?`, string(EvFixChanged)).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, `"to_fix":"V6.1.3"`) {
		t.Fatalf("event detail %s", detail)
	}
}

// A fix group whose findings spell one release two ways is named as the vendor's own (CNA) rows spell it, even when they are the fewest.
func TestFixCase_TheVendorsSpellingWins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vuln := func(cve, end string) Vuln {
		v := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{EndExcl: end}})
		v.CVE = cve
		return v
	}
	e.feeds.vulns = []Vuln{vuln("CVE-2022-27593", "V6.1.2"), vuln("CVE-2022-27594", "V6.1.2"), vuln("CVE-2022-27595", "v6.1.2")}
	e.device(nas("6.1.1"))
	e.match()
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { // the one row the vendor's own record gave
		_, err := tx.ExecContext(t.Context(), `UPDATE fnd_finding SET range_origin = 'cna' WHERE cve = 'CVE-2022-27595'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	gs, err := e.svc.lineGroups(t.Context(), ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != 1 || gs[0].All != 3 || gs[0].Fix.Version != "v6.1.2" {
		t.Fatalf("groups %+v, want one group named as the CNA's row writes it", gs)
	}
}

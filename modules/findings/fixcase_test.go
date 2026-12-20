package findings

import (
	"database/sql"
	"strings"
	"testing"
	"time"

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

// A reading that only spells the device's release another way ("V6.1.1", then "v6.1.1") changes nothing: no event, the finding stays
// as it was; and a finding a person's version change closed is not reopened in their name by a spelling of the version they set.
func TestFixCase_ASpellingIsNoChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.feeds.vulns = []Vuln{qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{EndExcl: "6.1.2"}})}
	a := nas("V6.1.1")
	a.Software[0].Source = "agent"
	e.device(a)
	e.match()
	events := func() int {
		var n int
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM fnd_finding_event`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := events()
	fs, _ := e.svc.Findings(t.Context(), "a-1")
	if len(fs) != 1 || fs[0].State != StateOpen {
		t.Fatalf("%+v", fs)
	}
	a.Software[0].Version = "v6.1.1"
	e.device(a)
	e.match()
	after, _ := e.svc.Findings(t.Context(), "a-1")
	if n := events(); n != before || len(after) != 1 || after[0].State != StateOpen || after[0].Basis != fs[0].Basis ||
		after[0].FixKey != fs[0].FixKey || after[0].Urgency != fs[0].Urgency {
		t.Fatalf("a spelling made %d events, finding %+v (was %+v)", n-before, after, fs)
	}

	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	moved := fs[0]
	moved.State, moved.Resolution, moved.Via, moved.ResolvedBy, moved.ResolvedAt = StateHandled, ResolutionPatched, ViaVersionMoved, "qa@example.com", at
	moved.FromVersion, moved.ToVersion = "6.1.1", "V6.2"
	d := Detection{SoftwareID: "s-1", Basis: DetectStatement, Verified: VerifiedNo, RangeOrigin: RangeNVD, MatchedVersion: "v6.2",
		SetBy: "qa@example.com", ReadAt: at.Add(time.Hour), Urgency: UrgencyUpdate}
	_, evs, err := Transition(moved, Trigger{Kind: TrDetected, At: at.Add(time.Hour), Detection: d})
	if err != nil {
		t.Fatal(err)
	}
	reopened := false
	for _, ev := range evs {
		if ev.Kind == EvReopened {
			reopened = true
			if ev.Detail.By != "" {
				t.Errorf("reopened by %q for a spelling of the version they set", ev.Detail.By)
			}
		}
	}
	if !reopened {
		t.Fatalf("events %+v, want the finding detected again", evs)
	}
}

// The reading a match compared and the device's own word are found whatever the case of the version's letters: a line read twice
// under one id gives the older reading for a match at "v6.0.16" (its range and fix, not the newer one's), and a row that states the
// device's own word stays the device's word when the reading the match kept spells it "v6.1.1".
func TestFixCase_TheReadingIsFoundInAnySpelling(t *testing.T) {
	t.Parallel()
	newer := Software{ID: "s-1", Display: "Acme Runtime", Vendor: "Acme", Product: "Runtime", Version: "6.0.25", Source: "agent"}
	older := newer
	older.Version = "V6.0.16"
	a := Asset{ID: "a-1", Software: []Software{newer, older}}
	if got := readRow(a, line{sw: newer}, "v6.0.16"); got.Version != "V6.0.16" {
		t.Errorf("read row %q, want the older reading", got.Version)
	}

	own := Software{ID: "s-2", Display: "Acme OS", Vendor: "Acme", Product: "OS", Version: "V6.1.1", Source: "nmap", SelfStated: true}
	lines := map[string]line{"s-2": {sw: own, reading: &Reading{Software: "Acme OS", Source: "nmap", Version: "V6.1.1"}}}
	d := detectionOf(Match{CVE: "CVE-2026-0001", SoftwareID: "s-2", Basis: BasisVersion,
		Evidence: Evidence{Read: &Reading{Software: "Acme OS", Source: "nmap", Version: "v6.1.1"}}}, lines)
	if d.Basis != DetectDeviceVersion {
		t.Errorf("basis %s, want the device's own word", d.Basis)
	}
}

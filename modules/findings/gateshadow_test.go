package findings

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// The ranges producer scopes each row's fix to its own line: a fix holds up to the next row's start, and past the last row only when
// the rows are one line of releases. The gate then closes only a version a fix's span contains; the matcher's own outcome is
// unchanged (the shadow is recorded beside it).
func TestGateShadow_RangesScopeEachFixToItsLine(t *testing.T) {
	t.Parallel()
	branched := []Affected{
		{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.0.5"}},
		{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.1", EndExcl: "6.1.2"}},
	}
	single := []Affected{{CPE: qnapCPE, Range: VersionRange{EndExcl: "6.1.2"}}}
	for _, c := range []struct {
		name, version string
		rows          []Affected
		would         string
		cause         GateCause
	}{
		{"past the fix of its own line", "6.1.4", branched, "not_affected", ""},
		{"between two lines: past the first fix, below the next start", "6.0.7", branched, "not_affected", ""},
		{"a later line no row speaks for", "6.2.1", branched, "undecided", CauseLineNotStated},
		{"older than every row", "5.9", branched, "undecided", CauseLineNotStated},
		{"one line of releases: past its fix", "7.0", single, "not_affected", ""},
	} {
		a := nas(c.version)
		s := a.Software[0]
		in := swInfoOn(s, a)
		in.shadow = true
		v := qnapVuln(c.rows...)
		g := rangeProofs(in, v, keyIDs(v))
		would, cause, producer := gateWould(a, s, in, v, []*gateShadow{g})
		if would != c.would || cause != c.cause || producer != prodRanges {
			t.Errorf("%s (%s): gate %s (%s) by %s, want %s (%s)", c.name, c.version, would, cause, producer, c.would, c.cause)
		}
	}
}

// With the shadow on, every "not affected" the matcher returns carries what the gate reads from the step that decided it; off (the
// default, and every match outside a pass that switched it on), it carries nothing and no proof is built.
func TestGateShadow_NotAffectedCarriesItsStepOnlyWhenOn(t *testing.T) {
	t.Parallel()
	vulns := []Vuln{qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.1", EndExcl: "6.1.2"}})}
	have := map[string]bool{"CVE-2022-27593": true}
	off := MatchAsset(nas("6.1.4"), vulns, have, t0)
	dm := newDevMatch(nas("6.1.4"), vulns, t0)
	dm.shadowGate()
	on := dm.result(nil, have)
	if len(off.NotAffected) != 1 || len(on.NotAffected) != 1 {
		t.Fatalf("not affected = %d off, %d on, want 1 each", len(off.NotAffected), len(on.NotAffected))
	}
	if g := off.NotAffected[0].gate; g != nil {
		t.Errorf("shadow off: gate shadow = %+v, want none", g)
	}
	if g := on.NotAffected[0].gate; g == nil || g.producer != prodRanges || len(g.proofs) == 0 {
		t.Errorf("shadow on: gate shadow = %+v", g)
	}
}

// A pass records the gate's answers in shadow beside its counts, in memory: per group of pairs decided not affected, and per finding it
// closed as gone. The counts and the findings are those of the matcher alone.
func TestGateShadow_PassRecordsTheGateBesideItsCounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.ShadowGate(true)
	e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("nas01"), IP: "192.0.2.10", Kind: "nas", Approved: true}}
	rows := []Affected{{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.0.5"}}, {CPE: qnapCPE, Range: VersionRange{StartIncl: "6.1", EndExcl: "6.1.2"}}}
	e.feeds.vulns = []Vuln{qnapVuln(rows...)}
	e.inv.match = map[string]Asset{"a-1": nas("6.1.0")}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := e.svc.gateShadowReport(); len(r.would) != 0 || len(r.gone) != 0 {
		t.Fatalf("an affected pair has no shadow: %+v", r)
	}
	e.inv.match = map[string]Asset{"a-1": nas("6.1.4")} // updated past the fix of its line: the finding closes as gone
	e.advance(ReconcileEvery)
	res, err := e.svc.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Closed != 1 {
		t.Fatalf("closed %d, want 1: %+v", res.Closed, res)
	}
	r := e.svc.gateShadowReport()
	if len(r.would) != 1 || r.would[0].producer != prodRanges || r.would[0].would != "not_affected" || r.would[0].n != 1 {
		t.Errorf("would = %+v, want one pair the ranges producer proves not affected", r.would)
	}
	if len(r.gone) != 1 || r.gone[0].via != string(ViaVersionMoved) || r.gone[0].would != gateWouldExit {
		t.Errorf("gone = %+v, want the version move the gate also proves", r.gone)
	}
}

// Off by default: a pass with a not-affected pair and a finding closed as gone keeps no report (no gate answers summed, no gone
// record), and its closures are the same. The pass's own match records the steps' shadows either way: the coverage counts a pair "not
// affected" only on the gate's proof. A match that only lists (newDevMatch alone) records none.
func TestGateShadow_OffByDefaultReportsNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("nas01"), IP: "192.0.2.10", Kind: "nas", Approved: true}}
	rows := []Affected{{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.0.5"}}, {CPE: qnapCPE, Range: VersionRange{StartIncl: "6.1", EndExcl: "6.1.2"}}}
	e.feeds.vulns = []Vuln{qnapVuln(rows...)}
	e.inv.match = map[string]Asset{"a-1": nas("6.1.0")}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.inv.match = map[string]Asset{"a-1": nas("6.1.4")}
	e.advance(ReconcileEvery)
	res, err := e.svc.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Closed != 1 {
		t.Fatalf("closed %d, want 1", res.Closed)
	}
	if r := e.svc.gateShadowReport(); r.would != nil || r.gone != nil {
		t.Errorf("shadow off: report = %+v, want nothing", r)
	}
	e.svc.covers.mu.Lock()
	gone, devs := e.svc.covers.gone, e.svc.covers.m
	e.svc.covers.mu.Unlock()
	if gone != nil {
		t.Errorf("shadow off: gone record = %+v, want none", gone)
	}
	for id, d := range devs {
		if len(d.gate) == 0 {
			t.Errorf("device %s: the pass's match recorded no gate answer for its not-affected pair", id)
		}
	}
	if c, _, _ := e.svc.Coverage(t.Context()); len(c.Decided) != 1 || c.Decided[0].NotAffected != 1 {
		t.Errorf("the gate proves the pair not affected: decided %+v, want one not affected", c.Decided)
	}
	dm := newDevMatch(nas("6.1.4"), e.feeds.vulns, t0) // a match that only lists
	for vi := range dm.vulns {
		for _, o := range dm.read(vi).outs {
			if o.gate != nil {
				t.Errorf("a listing match: row %d of %s carries a shadow", o.row, dm.vulns[vi].CVE)
			}
		}
	}
}

// The same match with the closing gate's shadow recorded, as a pass's match records it (BenchmarkMatchAsset_NotAffectedHeavy: a
// match that only lists).
func BenchmarkMatchAsset_NotAffectedHeavyShadowOn(b *testing.B) {
	a, vulns := notAffectedHeavy()
	b.ReportAllocs()
	for b.Loop() {
		dm := newDevMatch(a, vulns, t0)
		dm.shadowGate()
		dm.result(nil, nil)
	}
}

// Switching the shadow between passes never leaves a report of the other setting: a device the next pass would skip as unchanged is
// matched again, so a pass with the shadow on reads every device with it, and a pass with it off reports nothing.
func TestGateShadow_SwitchingBetweenPassesNeverMixesThem(t *testing.T) {
	t.Parallel()
	for _, first := range []bool{true, false} {
		e := newEnv(t)
		e.svc.ShadowGate(first)
		e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("nas01"), IP: "192.0.2.10", Kind: "nas", Approved: true}}
		rows := []Affected{{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.0.5"}}, {CPE: qnapCPE, Range: VersionRange{StartIncl: "6.1", EndExcl: "6.1.2"}}}
		e.feeds.vulns = []Vuln{qnapVuln(rows...)}
		e.inv.match = map[string]Asset{"a-1": nas("6.1.4")} // not affected: the ranges producer proves it
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := len(e.svc.gateShadowReport().would); (n > 0) != first {
			t.Fatalf("shadow %t: first pass reports %d groups", first, n)
		}
		e.svc.ShadowGate(!first)
		e.advance(ReconcileEvery)
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := len(e.svc.gateShadowReport().would); (n > 0) == first {
			t.Errorf("switched to %t: the next pass reports %d groups, as the previous setting did", !first, n)
		}
	}
}

// A fix holds up to the next row's start, read with its build tail: a row from 13.1-49.20 starts after a fix at 13.1-49.15.
func TestGateShadow_NextStartReadsBuildTails(t *testing.T) {
	t.Parallel()
	if got := nextStart("13.1-49.15", []string{"13.1-48.10", "13.1-49.20"}); got != "13.1-49.20" {
		t.Errorf("next start = %q, want 13.1-49.20", got)
	}
}

// A fix holds on its own release line, its first two numbers: on branched rows it never reaches a line between it and the next row's
// start that no row names, nor a newer line past the last row (such a line may have shipped before the fix, beside the fixed one). Rows
// do not tell a product whose lines are majors from one that keeps minors in parallel, so a major's later minor stays undecided too.
func TestGateShadow_AFixHoldsOnItsOwnLine(t *testing.T) {
	t.Parallel()
	const cpe = "cpe:2.3:a:acme:search_server:*:*:*:*:*:*:*:*"
	row := func(from, to string) Affected {
		return Affected{CPE: cpe, Range: VersionRange{StartIncl: from, EndExcl: to}}
	}
	upTo := func(to string) Affected { return Affected{CPE: cpe, Range: VersionRange{EndExcl: to}} }
	for _, c := range []struct {
		name, version string
		rows          []Affected
		would         string
		cause         GateCause
	}{
		{"past the fix of its own minor line", "8.19.20", []Affected{row("8.19.0", "8.19.19"), row("9.3.0", "9.3.8")}, "not_affected", ""},
		{"a minor line between two rows' lines", "9.1.5", []Affected{row("8.19.0", "8.19.19"), row("9.3.0", "9.3.8")}, "undecided", CauseLineNotStated},
		{"a gap minor next to a row spanning minors", "9.2.5", []Affected{row("9.0.0", "9.1.4"), row("9.3.0", "9.3.8")}, "undecided", CauseLineNotStated},
		{"a gap minor, rows from a major's first release", "16.5.2", []Affected{row("16.0.0", "16.4.5"), row("16.6.0", "16.6.2")}, "undecided", CauseLineNotStated},
		{"a newer minor past the last row", "11.3.2", []Affected{row("10.0.0", "10.4.17"), row("11.0.0", "11.2.9")}, "undecided", CauseLineNotStated},
		{"a newer minor, rows spanning majors", "17.1.3", []Affected{row("15.0.0", "16.5.6"), row("16.7.0", "17.0.2")}, "undecided", CauseLineNotStated},
		{"past the fix of the last row's own minor", "17.0.5", []Affected{row("15.0.0", "16.5.6"), row("16.7.0", "17.0.2")}, "not_affected", ""},
		{"a newer minor next to a range with no start", "8.20.3", []Affected{upTo("8.19.19"), row("9.0.0", "9.2.4"), row("9.4.0", "9.4.4")}, "undecided", CauseLineNotStated},
		{"a later minor after a range with no start", "11.1.2", []Affected{upTo("11.0.9"), row("12.0.0", "12.1.4")}, "undecided", CauseLineNotStated},
		{"past the fix of a range with no start, its own minor", "11.0.12", []Affected{upTo("11.0.9"), row("12.0.0", "12.1.4")}, "not_affected", ""},
		{"a line between a range with no start and the next start", "12.2.1", []Affected{upTo("11.0.0"), row("12.4.10", "13.0.0"), row("13.0.8", "13.1.0")}, "undecided", CauseLineNotStated},
		// rows that name lines by their major (every range from a major's first release) and a next row from the next major: the fix
		// holds on its major
		{"lines by major: past the fix on its own major", "153.8.0", []Affected{upTo("115.42.0"), row("116.0", "140.17.0"), row("141.0", "153.4.0"), row("154.0.0", "157.0.0")}, "not_affected", ""},
		{"lines by major: a range with no start up to the next major", "115.50.0", []Affected{upTo("115.42.0"), row("116.0", "140.17.0"), row("141.0", "153.4.0")}, "not_affected", ""},
		{"lines by major: past the last row, its own minor", "157.0.5", []Affected{upTo("115.42.0"), row("116.0", "140.17.0"), row("141.0", "153.4.0"), row("154.0.0", "157.0.0")}, "not_affected", ""},
		{"lines by major: past the last row, a later minor", "157.3.1", []Affected{row("116.0", "140.17.0"), row("141.0", "153.4.0"), row("154.0.0", "157.0.0")}, "undecided", CauseLineNotStated},
		// ranges with no start only (a main line and a long-term line): one line of releases, the highest fix holds on past every row
		{"ranges with no start: past every row", "2.479.1", []Affected{upTo("2.138.3"), upTo("2.153")}, "not_affected", ""},
		{"ranges with no start: inside the main line's range", "2.140.1", []Affected{upTo("2.138.3"), upTo("2.153")}, "affected", ""},
		{"lines by major, each range from its major's first release", "15.20", []Affected{row("14.0", "14.24"), row("15.0", "15.19"), row("16.0", "16.15")}, "not_affected", ""},
		{"lines by major, a range from a patch of the major's first minor", "115.50.0", []Affected{row("115.0.1", "115.42.0"), row("140.0.0", "140.17.0"), row("153.0.0", "153.4.0")}, "not_affected", ""},
		{"lines by major: the next major, below the next row", "116.0.2", []Affected{row("115.0.1", "115.42.0"), row("140.0.0", "140.17.0"), row("153.0.0", "153.4.0")}, "undecided", CauseLineNotStated},
		{"lines by major, past the last row: its two-number line only", "11.3.2", []Affected{row("10.0.0", "10.4.17"), row("11.0.0", "11.2.9")}, "undecided", CauseLineNotStated},
		{"lines by major, past the fix below the next major", "140.20.0", []Affected{row("115.0.1", "115.42.0"), row("140.0.0", "140.17.0"), row("141.0.0", "153.4.0")}, "not_affected", ""},
		{"one range from inside a major: no lines by major", "15.20", []Affected{row("14.0", "14.24"), row("15.0", "15.19"), row("16.2", "16.15")}, "undecided", CauseLineNotStated},
		{"one range from a major's first release only", "11.1.2", []Affected{upTo("11.0.9"), row("12.0.0", "12.1.4")}, "undecided", CauseLineNotStated},
		{"lines by major, a gap below a next start inside the major", "16.6.1", []Affected{row("15.0.0", "16.5.6"), row("16.7.0", "17.0.2")}, "undecided", CauseLineNotStated},
		// a range with no start beside one with a start: two lines (the oldest line's start left off), as with an explicit start
		{"a newer minor past the last row, the first range with no start", "11.3.2", []Affected{upTo("10.4.17"), row("11.0.0", "11.2.9")}, "undecided", CauseLineNotStated},
		{"a newer major past the last row, the first range with no start", "12.1.0", []Affected{upTo("10.4.17"), row("11.0.0", "11.2.9")}, "undecided", CauseLineNotStated},
		{"past the last row's fix on its own minor, the first range with no start", "11.2.12", []Affected{upTo("10.4.17"), row("11.0.0", "11.2.9")}, "not_affected", ""},
		{"a newer minor past the only range with a start, beside a range with no start", "12.2.0", []Affected{upTo("11.0.9"), row("12.0.0", "12.1.4")}, "undecided", CauseLineNotStated},
		// a range with no start that reaches past a row's start is on that row's line: one line of releases
		{"ranges with no start around a long-term line: past every row", "153.8.0", []Affected{upTo("115.31.0"), upTo("146.0"), row("116.0", "140.6.0")}, "not_affected", ""},
		{"a range with no start beside the same bounded range: past every row", "4.0.1", []Affected{upTo("2.1.4"), row("2.0.0", "2.1.4")}, "not_affected", ""},
		{"a range with no start inside the main line, a row above it: past every row", "12.1.0", []Affected{upTo("10.4.17"), row("10.0.0", "10.4.17"), row("11.0.0", "11.2.9")}, "undecided", CauseLineNotStated},
		{"a range with no start ending where the next row starts: past every row", "11.3.2", []Affected{upTo("11.0.0"), row("11.0.0", "11.2.9")}, "undecided", CauseLineNotStated},
		{"a range with no start up to and with a release, a row from after it: past every row", "11.3.2", []Affected{{CPE: cpe, Range: VersionRange{EndIncl: "11.0.0"}}, {CPE: cpe, Range: VersionRange{StartExcl: "11.0.0", EndExcl: "11.2.9"}}}, "undecided", CauseLineNotStated},
		{"a row with both starts beside a second line: past every row", "12.1.0", []Affected{row("10.0.0", "10.4.17"), {CPE: cpe, Range: VersionRange{StartIncl: "0", StartExcl: "11.0.0", EndExcl: "11.2.9"}}}, "undecided", CauseLineNotStated},
		{"a row with two starts beside a range with no start: past every row", "12.1.0", []Affected{upTo("10.4.17"), {CPE: cpe, Range: VersionRange{StartIncl: "10.0.0", StartExcl: "11.0.0", EndExcl: "11.2.9"}}}, "undecided", CauseLineNotStated},
		{"ranges ending at the next minor's first release: a later minor of the fix's major", "16.4.2", []Affected{row("16.0.0", "16.1.0"), row("17.0.0", "17.1.0")}, "undecided", CauseLineNotStated},
		{"lines by major, two-number releases ending at the major's second release", "16.6", []Affected{row("16.0", "16.1"), row("17.0", "17.2")}, "not_affected", ""},
		{"a range with no start over rows on two lines: past every row", "2.3.3", []Affected{upTo("2.2.2"), upTo("2.0.5"), row("2.1.0", "2.1.5"), row("2.2.0", "2.2.2")}, "undecided", CauseLineNotStated},
		{"a range with no start ending at a row's start, a later row on the same line: past every row", "158.0.1", []Affected{row("143.0.7499.41", "143.0.7499.110"), row("143.0.7499.40", "143.0.7499.109"), {CPE: cpe, Range: VersionRange{EndIncl: "143.0.7499.40"}}}, "not_affected", ""},
		// ranges that stay on their major's first minor line name minor lines, not majors
		{"ranges on their major's first minor: a later minor of the fix's major", "16.4.2", []Affected{row("16.0.0", "16.0.8"), row("17.0.0", "17.0.3")}, "undecided", CauseLineNotStated},
		{"ranges on their major's first minor: past the fix on its own minor", "16.0.9", []Affected{row("16.0.0", "16.0.8"), row("17.0.0", "17.0.3")}, "not_affected", ""},
		{"lines by major beside a range on its major's first minor", "16.4.2", []Affected{row("14.0.0", "14.3.1"), row("15.0.0", "15.4.2"), row("16.0.0", "16.0.8"), row("17.0.0", "17.0.3")}, "undecided", CauseLineNotStated},
		{"lines by major, two-number releases: past the fix below the next major", "16.6", []Affected{row("16.0", "16.4"), row("17.0", "17.2")}, "not_affected", ""},
	} {
		a := Asset{ID: "a-1", Name: "srv01", Software: []Software{{ID: "s-search", Display: "Acme Search Server", Vendor: "Acme", Product: "Search Server",
			Version: c.version, Source: "agent", CPE: "cpe:2.3:a:acme:search_server:" + c.version + ":*:*:*:*:*:*:*"}}}
		// the same rows with the product's release lines named by their major (endoflife.date's "16", "153"), then by their first two
		// numbers ("11.2"): a line the data names proves no more than the rows hold here (sameLineFix)
		for _, named := range []struct {
			by    string
			lines []ProductReleases
		}{{"no release-line data", nil}, {"lines named by major", searchLines(c.version, c.rows, 1)}, {"lines named by two numbers", searchLines(c.version, c.rows, 2)}} {
			v := Vuln{CVE: "CVE-2026-1002", NVDAnswered: true, Origin: RangeNVD, Affected: c.rows, Releases: named.lines}
			in := swInfoOn(a.Software[0], a)
			g := rangeProofs(in, v, keyIDs(v))
			would, cause, by := gateWould(a, a.Software[0], in, v, []*gateShadow{g})
			if would != c.would || cause != c.cause {
				t.Errorf("%s (%s), %s: gate %s (%s) by %s, want %s (%s)", c.name, c.version, named.by, would, cause, by, c.would, c.cause)
			}
		}
	}
	if got := fixEnd("8.19.19", []string{"9.3.0", "next"}, true, false); got != "8.20" {
		t.Errorf("an unordered start: the fix's own line, got %q", got)
	}
	if got := fixEnd("8.19.19", []string{"v-next"}, true, false); got != "8.20" {
		t.Errorf("only an unordered start: got %q", got)
	}
	if got := fixEnd("8.19.19", []string{"8.20-49.20"}, true, false); got != "8.19.19" {
		t.Errorf("the fix's line and the next start cannot be ordered: the fix holds nowhere, got %q", got)
	}
}

// An exploited-list entry is matched on NVD's rows; the record of the product's own CNA that states every unlisted version unaffected
// (CVE JSON 5 defaultStatus) reaches the gate as the vendor's list (VendorLists, named as the store names it). A release line newer than
// every listed one is then proved not affected by the vendor's word, and only by it: without the list the gate leaves it undecided. A
// version the vendor lists as affected that NVD's rows leave out is affected for the gate. Below the first listed release the flaw had
// not come in: an inference, refused for an exploited CVE. The list proves nothing about another product of the vendor, nor about a
// distribution's own build.
func TestGateShadow_TheVendorsWholeListProvesUnlistedLines(t *testing.T) {
	t.Parallel()
	const nvdCPE, listCPE = "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*", "cpe:2.3:*:acme:widgetserver:*:*:*:*:*:*:*:*"
	nvd := []Affected{{CPE: nvdCPE, Range: VersionRange{StartIncl: "8.0.0", EndExcl: "8.0.21"}}, {CPE: nvdCPE, Range: VersionRange{StartIncl: "9.0.0", EndExcl: "9.0.4"}}}
	list := []Affected{{CPE: listCPE, Range: VersionRange{StartIncl: "7.0.0", EndExcl: "7.0.9"}, VendorList: true, VendorCNA: true},
		{CPE: listCPE, Range: VersionRange{StartIncl: "8.0.0", EndExcl: "8.0.21"}, VendorList: true, VendorCNA: true},
		{CPE: listCPE, Range: VersionRange{StartIncl: "9.0.0", EndExcl: "9.0.4"}, VendorList: true, VendorCNA: true}}
	server := Software{ID: "s-ws", Display: "Acme Widget Server", Vendor: "Acme", Product: "Widget Server", Source: "agent", KevKeys: []string{"acme|widget server"}}
	client := Software{ID: "s-ws", Display: "Acme Widget Client", Vendor: "Acme", Product: "Widget Client", Source: "agent"}
	distro := server
	distro.Packaged, distro.PkgSource = true, "widget-server"
	for _, c := range []struct {
		name, version, pkg string
		sw                 Software
		list               []Affected
		would              string
		cause              GateCause
	}{
		{"a later line, the vendor's list", "10.2.1", "", server, list, "not_affected", ""},
		{"a later line, no list", "10.2.1", "", server, nil, "undecided", CauseLineNotStated},
		{"past the fix of a listed line", "9.0.7", "", server, list, "not_affected", ""},
		{"a line only the vendor lists as affected", "7.0.3", "", server, list, "affected", ""},
		{"below the first listed release, exploited", "6.5.0", "", server, list, "undecided", ""}, // refused as exploited_kind; the first cause named wins
		{"another product of the vendor", "10.2.1", "", client, list, "", ""},
		{"the distribution's own build", "10.2.1", "10.2.1-1ubuntu0.1", distro, list, "", ""},
	} {
		v := Vuln{CVE: "CVE-2026-1001", Vendor: "Acme", Product: "Widget Server", Source: "cisa-kev", NVDAnswered: true, Origin: RangeNVD,
			Affected: nvd, UnlistedUnaffected: []string{listCPE}, VendorLists: c.list}
		sw := c.sw
		sw.Version, sw.PkgVersion = c.version, c.pkg
		a := Asset{ID: "a-1", Name: "app01", OS: "Ubuntu 24.04.1 LTS", AgentOS: "Ubuntu 24.04.1 LTS", Software: []Software{sw}}
		dm := newDevMatch(a, []Vuln{v}, t0)
		dm.shadowGate()
		var gs []*gateShadow
		for _, x := range dm.read(0).provedEach {
			gs = append(gs, x.gate)
		}
		would, cause := "", GateCause("")
		if len(gs) > 0 {
			would, cause, _ = gateWould(a, dm.sws[0], dm.infos[0], v, gs)
		}
		if would == GateNotAffected.String() && c.would != would || c.would != "" && (would != c.would || c.cause != "" && cause != c.cause) {
			t.Errorf("%s (%s): gate %q (%s), want %q (%s)", c.name, c.version, would, cause, c.would, c.cause)
		}
	}
}

// The gate reads a row as the build the match read it as (swInfo.build): a package release a person gave on a device a person says runs
// Alpine Linux 3.23 is Alpine 3.23's build, so Alpine 3.23's fix speaks for it; the same software with no package release is the
// upstream build, which no distribution's statement closes, on the same device; and another branch's fix says nothing about either.
func TestGateShadow_ARowIsTheBuildTheMatchReadItAs(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-990417"
	v := Vuln{CVE: cve, Vendor: "Larkspur", Product: "Relayd"}
	device := func(pkg string) (Asset, Software) {
		s := Software{ID: "s-1", Display: "Larkspur Relayd 4.1", Vendor: "Larkspur", Product: "Relayd", Version: "4.1", Source: "scan"}
		if pkg != "" {
			s.Source, s.PkgVersion = "manual", pkg
		}
		a := Asset{ID: "a-1", Name: "relay01", OS: "Alpine Linux 3.23", ManualOS: "Alpine Linux 3.23", Software: []Software{s}}
		return a, s
	}
	fix := func(branch, fixed string) *gateShadow {
		p := Proof{Kind: ProofFixedAt, CVE: cve, Says: SaysNotAffected, Producer: prodPlatformFixed, Src: ProofSource{Format: FormatDistroTracker},
			Scope: Scope{Product: ProductRef{Vendor: "larkspur", Product: "relayd"}, Platform: PlatformSet{Any: true},
				Origin:   OriginSet{Builds: []Origin{{Kind: OriginDistro, Distro: DistroAlpine, Release: branch}}},
				Versions: VersionSet{Scheme: SchemeAPK, Ranges: []Span{{From: fixed}}}}}
		return &gateShadow{producer: prodPlatformFixed, proofs: []Proof{p}}
	}
	for _, c := range []struct {
		name, pkg string
		g         *gateShadow
		build     Origin
		would     string
		cause     GateCause
	}{
		{"a person's release at the branch's fix", "4.1-r2", fix("3.23", "4.1-r2"), Origin{Kind: OriginDistro, Distro: DistroAlpine, Release: "3.23"}, "not_affected", ""},
		{"a person's release, another branch's fix", "4.1-r2", fix("3.22", "4.1-r1"), Origin{Kind: OriginDistro, Distro: DistroAlpine, Release: "3.23"}, "undecided", CauseOriginOtherBuild},
		{"no package release: the upstream build", "", fix("3.23", "4.1-r0"), Origin{Kind: OriginUpstream}, "undecided", CauseOriginOtherBuild},
	} {
		a, s := device(c.pkg)
		in := rowInfo(s, a)
		if got := installationOf(a, s, in, nil).Origin; got != c.build {
			t.Errorf("%s: build %+v, want %+v", c.name, got, c.build)
		}
		if would, cause, _ := gateWould(a, s, in, v, []*gateShadow{c.g}); would != c.would || cause != c.cause {
			t.Errorf("%s: gate %s (%s), want %s (%s)", c.name, would, cause, c.would, c.cause)
		}
	}
}

// A distribution's package is the build of the release its revision is marked for, in the pocket its revision names: a build left from
// the release the device was upgraded from is that release's (no statement of the device's release speaks for it), and an Ubuntu Pro
// (ESM) upload, "+esmN" or "~esmN", is of the release's Pro pocket.
func TestGateShadow_APackageIsTheBuildItsRevisionNames(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		os, ver string
		want    Origin
	}{
		{"Ubuntu 24.04.1 LTS", "2.4.1-1ubuntu0.2", Origin{Kind: OriginDistro, Distro: "ubuntu", Release: "24.04"}},
		{"Ubuntu 24.04.1 LTS", "2.4.1-0ubuntu0.24.04.2", Origin{Kind: OriginDistro, Distro: "ubuntu", Release: "24.04"}},
		{"Ubuntu 24.04.1 LTS", "2.4.1-1ubuntu0.2+esm1", Origin{Kind: OriginDistro, Distro: "ubuntu", Release: "24.04", Pocket: pocketESM}},
		{"Ubuntu 24.04.1 LTS", "3.9.2-1ubuntu0.1~esm1", Origin{Kind: OriginDistro, Distro: "ubuntu", Release: "24.04", Pocket: pocketESM}},
		{"Ubuntu 24.04.1 LTS", "2.4.1-0ubuntu0.22.04.3", Origin{Kind: OriginDistro, Distro: "ubuntu", Release: "22.04"}},
		{"Ubuntu 24.04.1 LTS", "2.4.1-1ubuntu0.3~22.04.1", Origin{Kind: OriginDistro, Distro: "ubuntu", Release: "22.04"}},
		{"Ubuntu 24.04.1 LTS", "1.0-1esmtp2ubuntu1", Origin{Kind: OriginDistro, Distro: "ubuntu", Release: "24.04"}}, // "esm" in a name is no mark
		{"Debian GNU/Linux 13 (trixie)", "2.4.1-1+deb13u2", Origin{Kind: OriginDistro, Distro: "debian", Release: "13"}},
		{"Debian GNU/Linux 13 (trixie)", "2.4.1-1~deb12u5", Origin{Kind: OriginDistro, Distro: "debian", Release: "12"}},
	} {
		s := Software{ID: "s-1", Display: "widget", Vendor: "Acme", Product: "Widget", Version: "2.4.1", Source: "agent", Packaged: true,
			PkgVersion: c.ver, PkgSource: "widget"}
		a := Asset{ID: "a-1", Name: "host-a", OS: c.os, AgentOS: c.os, Software: []Software{s}}
		if got := installationOf(a, s, rowInfo(s, a), nil).Origin; got != c.want {
			t.Errorf("%s on %s: build %+v, want %+v", c.ver, c.os, got, c.want)
		}
	}
}

// The platform list's distribution step proves what the distribution's data states: its fixed release of its own source package for
// the device's branch, from that release on (no longer the version as the step read it).
func TestGateShadow_PlatformFixIsTheBranchsStatedFix(t *testing.T) {
	t.Parallel()
	row := sshRow("10.2", "", "manual")
	row.ID, row.PkgVersion, row.ReportedSource = "s-mine", "10.2_p1-r1", "nmap"
	a := Asset{ID: "a", Name: "gw-alpine", ManualOS: "Alpine Linux 3.23", Software: []Software{row}}
	v := sshhole()
	gs := gateStepsOf(a, v, nil, row.ID, t0)
	if len(gs) != 1 || gs[0].producer != prodPlatformFixed || len(gs[0].proofs) != 1 {
		t.Fatalf("steps %+v, want the platform list's distribution step", gs)
	}
	p := gs[0].proofs[0]
	want := Scope{Product: ProductRef{Vendor: DistroAlpine, Product: "openssh"}, Platform: PlatformSet{Any: true},
		Origin:   OriginSet{Builds: []Origin{{Kind: OriginDistro, Distro: DistroAlpine, Release: "3.23"}}},
		Versions: VersionSet{Scheme: SchemeAPK, Ranges: []Span{{From: "10.2_p1-r1"}}}}
	if p.Kind != ProofFixedAt || p.Src.Format != FormatDistroTracker || !reflect.DeepEqual(p.Scope, want) {
		t.Errorf("proof %+v, want Alpine 3.23's fix of openssh %+v", p, want)
	}
	if would, cause, _ := gateWould(a, row, rowInfo(row, a), v, gs); would != GateNotAffected.String() {
		t.Errorf("gate %s (%s), want not affected", would, cause)
	}
}

// searchLines names the release lines of the version and of every row's bounds, each as its first n numbers, for the search server of
// TestGateShadow_AFixHoldsOnItsOwnLine.
func searchLines(ver string, rows []Affected, n int) []ProductReleases {
	pr := ProductReleases{Product: ProductRef{Vendor: "acme", Product: "search_server"}}
	seen := map[string]bool{}
	add := func(v string) {
		nums := leadingNumbers(v, n)
		if v == "" || v == "0" || len(nums) < n {
			return
		}
		parts := make([]string, len(nums))
		for i, x := range nums {
			parts[i] = strconv.FormatUint(x, 10)
		}
		if l := strings.Join(parts, "."); !seen[l] {
			seen[l] = true
			pr.Lines = append(pr.Lines, ReleaseLine{Line: l, Released: day("2026-01-06")})
		}
	}
	add(ver)
	for _, r := range rows {
		add(r.Range.StartIncl)
		add(r.Range.StartExcl)
		add(r.Range.EndExcl)
		add(r.Range.EndIncl)
	}
	return []ProductReleases{pr}
}

package findings

import "testing"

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

// Off by default: a pass with a not-affected pair and a finding closed as gone records no shadow anywhere (no step's shadow, no
// gate answer, no gone record), and its counts and closures are the same.
func TestGateShadow_OffByDefaultDoesNoShadowWork(t *testing.T) {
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
		if d.gate != nil {
			t.Errorf("shadow off: device %s counts gate answers %+v", id, d.gate)
		}
	}
	dm := newDevMatch(nas("6.1.4"), e.feeds.vulns, t0) // as the pass reads the device with the shadow off
	for vi := range dm.vulns {
		for _, o := range dm.read(vi).outs {
			if o.gate != nil {
				t.Errorf("shadow off: row %d of %s carries a shadow", o.row, dm.vulns[vi].CVE)
			}
		}
	}
}

// The same match with the closing gate's shadow on (BenchmarkMatchAsset_NotAffectedHeavy is the default, off).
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
	if got := nextStart("13.1-49.15", []string{"13.1-48.10", "13.1-49.20"}, false); got != "13.1-49.20" {
		t.Errorf("next start = %q, want 13.1-49.20", got)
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

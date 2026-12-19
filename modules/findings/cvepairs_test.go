package findings

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"
)

// decidesFrom is CVEWords' decides as cmd builds it: the device as the match reads it (the fake inventory) and the CVE's entry from the
// catalogue (the fake feeds), no entry deciding nothing.
func decidesFrom(e *env, cve string) func(context.Context, string) (bool, error) {
	i := slices.IndexFunc(e.feeds.vulns, func(v Vuln) bool { return v.CVE == cve })
	v := Vuln{CVE: cve}
	if i >= 0 {
		v = e.feeds.vulns[i]
	}
	return func(_ context.Context, id string) (bool, error) {
		e.inv.mu.Lock()
		a, ok := e.inv.match[id]
		e.inv.mu.Unlock()
		return ok && DecidesClear(a, v, t0), nil
	}
}

// The CVE page asks the findings what they decided for each device a vendor or product name ties to the CVE, before it offers "Maybe":
// a device whose versioned line the CVE's entry names and the matcher decides with nothing open is clear; a finding and a question say
// so; a device a line of which waits for its version has no word, and no device is clear for a CVE the catalogue does not have.
func TestCVEWords_WhatTheFindingsDecidedForEachDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	e.feeds.vulns = []Vuln{v}
	for id, ver := range map[string]string{"a-out": "6.2.0", "a-in": "6.1.1", "a-bare": ""} {
		e.approvedDevice(id, nas(ver))
		if _, err := e.svc.OnMatchChanged(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	e.approvedDevice("a-never", nas("6.2.0")) // not matched yet: the matcher run now decides it all the same
	got, err := CVEWords(t.Context(), e.db, v.CVE, []string{"a-out", "a-in", "a-bare", "a-never"}, decidesFrom(e, v.CVE))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a-out": CVEWordClear, "a-in": CVEWordFinding, "a-bare": CVEWordQuestion, "a-never": CVEWordClear}
	if !maps.Equal(got, want) {
		t.Fatalf("words %v, want %v", got, want)
	}
	// a CVE the catalogue does not have: no device was checked for it, so none is clear, and the bare device's line still waits
	other, err := CVEWords(t.Context(), e.db, "CVE-2026-0009", []string{"a-out", "a-bare"}, decidesFrom(e, "CVE-2026-0009"))
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("words of an uncatalogued CVE %v, want none", other)
	}
}

// A device tied to the CVE by its maker's name alone, whose only line with a version is another product (a camera's Dropbear), was
// matched and checked, but never for this CVE: it has no word and stays a maybe on the CVE page.
func TestCVEWords_AMakerOnlyDeviceWithAnUnrelatedLineHasNoWord(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	dropbear := Vuln{CVE: "CVE-2026-0010", Vendor: "Dropbear SSH Project", Product: "Dropbear SSH", Affected: []Affected{
		{CPE: "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2016.74"}}}}
	e.feeds.vulns = []Vuln{v, dropbear}
	e.approvedDevice("a-cam", Asset{Name: "cam01", Software: []Software{{ID: "s-ssh", Display: "Dropbear SSH", Vendor: "Dropbear SSH Project",
		Product: "Dropbear SSH", Version: "2019.78", KevKeys: []string{"dropbear ssh project|dropbear ssh"}}}})
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-cam"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-cam"]; ck.State != CheckChecked {
		t.Fatalf("check %+v, want checked (its Dropbear line reached the catalogue)", ck)
	}
	got, err := CVEWords(t.Context(), e.db, v.CVE, []string{"a-cam"}, decidesFrom(e, v.CVE))
	if err != nil || len(got) != 0 {
		t.Fatalf("words %v %v, want none: no line of the device is the CVE's product", got, err)
	}
	// its own product's CVE is decided on that line
	if got, err := CVEWords(t.Context(), e.db, dropbear.CVE, []string{"a-cam"}, decidesFrom(e, dropbear.CVE)); err != nil || got["a-cam"] != CVEWordClear {
		t.Fatalf("words of the Dropbear CVE %v %v, want clear", got, err)
	}
}

// An entry whose evidence aged (evidenceAged) is silenced by the match, the version inside its range all the same: the device was not
// found "not affected", so it has no word. A device with no line that has a version has none either, before the matcher runs.
func TestCVEWords_AnAgedEntryOrAnUnversionedDeviceIsNeverClear(t *testing.T) {
	t.Parallel()
	v := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	if !DecidesClear(nas("6.2.0"), v, t0) || DecidesClear(nas("6.1.1"), v, t0) {
		t.Fatal("a fresh entry: 6.2.0 outside its range is clear, 6.1.1 inside it is not")
	}
	old := t0.AddDate(-EvidenceAge-1, 0, 0)
	aged := v
	aged.Published, aged.EvidenceAt = old, old
	if !evidenceAged(aged, t0) {
		t.Fatal("the entry's evidence should be aged")
	}
	if DecidesClear(nas("6.1.1"), aged, t0) {
		t.Fatal("an aged entry with the version inside its range: clear, want no word (the match only chose not to open it)")
	}
	if DecidesClear(nas(""), v, t0) || DecidesClear(Asset{ID: "a-1", Model: "TS-453D"}, v, t0) {
		t.Fatal("a device with no line that has a version: clear, want no word")
	}
}

// One read runs the matcher on at most CVEWordDecideMax devices, in the order asked: the rest have no word and stay a maybe.
func TestCVEWords_TheMatcherRunsOnABoundedNumberOfDevices(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ids := make([]string, CVEWordDecideMax+7)
	for i := range ids {
		ids[i] = fmt.Sprintf("a-%03d", i)
	}
	calls := 0
	got, err := CVEWords(t.Context(), e.db, "CVE-2022-27593", ids, func(context.Context, string) (bool, error) { calls++; return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	if calls != CVEWordDecideMax || len(got) != CVEWordDecideMax || got[ids[0]] != CVEWordClear || got[ids[CVEWordDecideMax-1]] != CVEWordClear || got[ids[CVEWordDecideMax]] != "" {
		t.Fatalf("%d calls, words %v: want the first %d devices decided, the rest without a word", calls, got, CVEWordDecideMax)
	}
}

// A "Multiple Products" entry ties every line of its vendor to the CVE, but it decides only the products its rows name: a PC whose one
// line of the vendor is another product (FortiClient beside rows of FortiOS and FortiProxy) was never compared with a range of the CVE
// and has no word; a FortiOS line past every range is clear.
func TestCVEWords_AVendorLineTheRowsDoNotNameIsNeverClear(t *testing.T) {
	t.Parallel()
	v := Vuln{CVE: "CVE-2026-24858", Vendor: "Fortinet", Product: "Multiple Products", Published: t0.AddDate(0, -1, 0), Affected: []Affected{
		{CPE: "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "7.4.0", EndIncl: "7.4.10"}},
		{CPE: "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "7.6.0", EndExcl: "7.6.6"}},
		{CPE: "cpe:2.3:a:fortinet:fortiproxy:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "7.4.0", EndIncl: "7.4.12"}},
	}}
	for _, keys := range [][]string{{"fortinet|forticlient"}, {"fortinet|forticlient", "fortinet|multiple products"}} {
		pc := Asset{ID: "a-pc", Name: "pc01", Software: []Software{{ID: "s-fc", Display: "FortiClient VPN", Vendor: "Fortinet", Product: "FortiClient",
			Version: "7.4.3.4726", KevKeys: keys}}}
		if DecidesClear(pc, v, t0) {
			t.Fatalf("FortiClient (keys %v) on an entry whose rows name FortiOS and FortiProxy: clear, want no word", keys)
		}
	}
	fgt := Asset{ID: "a-fgt", Name: "fgt01", Software: []Software{{ID: "s-os", Display: "FortiOS", Vendor: "Fortinet", Product: "FortiOS",
		Version: "7.6.6", KevKeys: []string{"fortinet|fortios", "fortinet|multiple products"}}}}
	if !DecidesClear(fgt, v, t0) {
		t.Fatal("FortiOS 7.6.6, past every range of the entry: want clear")
	}
}

// A person's own answer that the line runs on another system than the CVE's rows name (Platform "Another system": outSaid) decided the
// CVE for that line: the CVE page counts the device not affected, as the device page does, and never asks again.
func TestCVEWords_APersonsAnotherSystemAnswerIsClear(t *testing.T) {
	t.Parallel()
	row := Software{ID: "c", Display: "Acme Agent", Vendor: "Acme", Product: "Agent", Version: "5.1", Source: "nmap", KevKeys: []string{"acme|agent"},
		CPE: "cpe:2.3:a:acme:agent:5.1:*:*:*:*:*:*:*", Platform: PlatformSaid{Not: []string{"windows"}}}
	v := Vuln{CVE: "CVE-2099-0100", Vendor: "Acme", Product: "Agent", Published: t0.AddDate(0, -1, 0),
		Affected: []Affected{{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:windows:*:*", Range: VersionRange{EndExcl: "6.0"}}}}
	if !DecidesClear(Asset{ID: "a", Name: "srv", Software: []Software{row}}, v, t0) {
		t.Fatal("a line a person said runs on another system than the CVE's: want clear")
	}
}

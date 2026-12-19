package findings

import (
	"context"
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

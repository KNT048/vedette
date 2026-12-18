package findings

import (
	"maps"
	"testing"
)

// The CVE page asks the findings what they decided for each device a vendor or product name ties to the CVE, before it offers "Maybe":
// a device whose own lines the match read and that has neither a finding nor a question of the CVE is clear (the device page says
// checked); a finding and a question say so; a device not checked yet, or one a line of which waits for its version, has no word.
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
	e.approvedDevice("a-never", nas("6.2.0")) // not matched yet
	got, err := CVEWords(t.Context(), e.db, v.CVE, []string{"a-out", "a-in", "a-bare", "a-never"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a-out": CVEWordClear, "a-in": CVEWordFinding, "a-bare": CVEWordQuestion}
	if !maps.Equal(got, want) {
		t.Fatalf("words %v, want %v", got, want)
	}
	// another CVE: the bare device's line still waits for its version, so it has no word on it either
	other, err := CVEWords(t.Context(), e.db, "CVE-2026-0009", []string{"a-out", "a-bare"})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(other, map[string]string{"a-out": CVEWordClear}) {
		t.Fatalf("words of another CVE %v, want only the checked device clear", other)
	}
}

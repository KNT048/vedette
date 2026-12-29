package findings

import (
	"testing"

	"github.com/knt048/vedette/core/productid"
)

// CVE-2024-35250 as NVD and Microsoft's CVE record state it for Windows before 10: NVD names the releases without builds, the record
// ends each at the fixed revision.
func legacyVuln() Vuln {
	record := func(product, end string) Affected {
		return Affected{CPE: "cpe:2.3:*:microsoft:" + product + ":*:*:*:*:*:*:*:*", VendorCNA: true, Range: VersionRange{EndExcl: end}}
	}
	return Vuln{CVE: "CVE-2024-35250",
		Affected:     []Affected{{CPE: "cpe:2.3:o:microsoft:windows_server_2012:-:*:*:*:*:*:*:*"}, {CPE: "cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*"}},
		VendorRecord: []Affected{record("windowsserver2012", "6.2.9200.24919"), record("windowsserver2012r2", "6.3.9600.22023")},
	}
}

func legacyLine(product, version string) swInfo {
	return newSWInfo(Software{ID: "w", Vendor: "microsoft", Product: "Windows", Version: version, KevKeys: []string{"microsoft|windows"},
		CPE: "cpe:2.3:o:microsoft:" + product + ":" + version + ":*:*:*:*:*:x64:*"}, "")
}

func TestLegacyDecide(t *testing.T) {
	t.Parallel()
	v := legacyVuln()
	for _, c := range []struct {
		product, version string
		want             Tri
		end              string
		ok               bool
	}{
		{"windows_server_2012", "6.3.9600.22000", Yes, "6.3.9600.22023", true},
		{"windows_server_2012", "6.3.9600.22023", No, "", true},
		{"windows_server_2012", "6.2.9200.24000", Yes, "6.2.9200.24919", true},
		{"windows_8.1", "6.3.9600.22000", Yes, "6.3.9600.22023", true}, // one code base, one update
		{"windows_7", "6.1.7601.26000", Unknown, "", false},            // neither named nor dated: the ordinary rules
		{"windows_11_24h2", "10.0.26100.1", Unknown, "", false},
	} {
		w, ok := legacyDecide(legacyLine(c.product, c.version), v)
		if ok != c.ok || ok && (w.t != c.want || w.within.EndExcl != c.end) {
			t.Errorf("%s %s: %v %v %q", c.product, c.version, ok, w.t, w.within.EndExcl)
		}
	}
	v.VendorRecord = nil
	if w, ok := legacyDecide(legacyLine("windows_server_2012", "6.3.9600.22000"), v); !ok || w.t != Unknown || w.note == "" {
		t.Errorf("named with no build: %v %v %q", ok, w.t, w.note)
	}
}

// A 6.x release without its update revision is one question per device, as a 10.0 build without it is.
func TestLegacyBuildOnly(t *testing.T) {
	t.Parallel()
	s := Software{ID: "w", Vendor: "microsoft", Product: "Windows Server 2012 R2", Version: "6.3.9600", KevKeys: []string{"microsoft|windows"},
		CPE: "cpe:2.3:o:microsoft:windows_server_2012:6.3.9600:*:*:*:*:*:x64:*"}
	in := newSWInfo(s, "")
	if winBuildOnlyOf(s, in) != 9600 || !winBuildOnlyReaches(in, legacyVuln(), false, true) {
		t.Fatalf("not read as a build without its revision: %d", winBuildOnlyOf(s, in))
	}
	if w := winPatchWaitOf(newSWInfo(s, "")); w.Build != "6.3.9600" || len(w.Releases) != 1 || w.Releases[0] != "Windows Server 2012 R2" {
		t.Errorf("%+v", w)
	}
}

// What a range source states of a CVE it gives no affected range of: fixed from the builds that hold it, nothing below them.
func TestStatedHeld(t *testing.T) {
	t.Parallel()
	p, ok := productid.ByKey("microsoft|office")
	if !ok {
		t.Fatal("no product")
	}
	c := LineCover{Source: "office-updates", Product: "microsoft|office", Listed: ListedRanges}
	row := func(status, from, before string) LineRow {
		return LineRow{Source: c.Source, Product: c.Product, Status: status, Introduced: from, Fixed: before, Explicit: true}
	}
	held := []LineRow{row("fixed", "16.0.9126.2315", "16.0.9127.0"), row("fixed", "16.0.11002.0", "16.1")}
	for ver, want := range map[string]lineVerdict{"16.0.9126.2315": lineFixed, "16.0.9126.2000": lineNone, "16.0.10000.20000": lineNone, "16.0.20625.20254": lineFixed, "16.0.8000.1": lineNone, "17.0.1.1": lineNone} {
		if got, _ := statedHeld(p, ver, c, held); got != want {
			t.Errorf("%s: %v", ver, got)
		}
	}
	if got, _ := statedHeld(p, "16.0.9126.2000", c, []LineRow{row("unaffected", "16.0.0", "16.1")}); got != lineUnaffected {
		t.Error("an edition apart")
	}
	if got, _ := statedHeld(p, "15.0.5603.1000", c, []LineRow{row("unaffected", "16.0.0", "16.1")}); got != lineNone {
		t.Error("another major version spoken for")
	}
	c.Stale = true
	if got, _ := statedHeld(p, "16.0.20625.20254", c, held); got != lineNone {
		t.Error("a stale source proved it")
	}
}

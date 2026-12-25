package findings

import "testing"

// ParseCPEs reads once what the matcher asks of every row for every software line (a row's normalised names, whether an entry names
// Oracle's Java SE), and gives the same answer as reading it each time; a row or entry changed since is read again.
func TestParseCPEs_ReadsNamesAndJavaOnceAndAgainWhenChanged(t *testing.T) {
	t.Parallel()
	java := Vuln{CVE: "CVE-2026-1", Affected: []Affected{{CPE: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}, {CPE: "cpe:2.3:a:oracle:jdk:1.8.0:update_411:*:*:*:*:*:*"}}}
	other := Vuln{CVE: "CVE-2026-2", Affected: []Affected{{CPE: "cpe:2.3:a:palo_alto_networks:pan-os:*:*:*:*:*:*:*:*"}}}
	vs := []Vuln{java, other}
	ParseCPEs(vs)
	for _, v := range vs {
		if got, want := oracleNamed(v), oracleScan(v.Affected); got != want {
			t.Errorf("%s: oracleNamed %v, its rows say %v", v.CVE, got, want)
		}
		for _, af := range v.Affected {
			c := *af.parsed
			if c.names == nil {
				t.Fatalf("%s: %s was parsed without its names", v.CVE, af.CPE)
			}
			bare, _ := ParseCPE(af.CPE)
			gv, gp, gok := c.normNames()
			wv, wp, wok := bare.normNames()
			if gv != wv || gp != wp || gok != wok {
				t.Errorf("%s: kept names %q %q %v, read %q %q %v", af.CPE, gv, gp, gok, wv, wp, wok)
			}
		}
	}
	if vs[1].Affected[0].parsed.names.list.Vendor != "paloaltonetworks" {
		t.Errorf("vendor read as %q", vs[1].Affected[0].parsed.names.list.Vendor)
	}
	// an entry whose rows were narrowed (the matcher's own copies) reads its rows, not what ParseCPEs read of the whole list
	narrowed := vs[0]
	narrowed.Affected = narrowed.Affected[:1]
	if oracleNamed(narrowed) {
		t.Error("an entry narrowed to Apache's row still reads as naming Java SE")
	}
	moved := vs[1]
	moved.Affected = append([]Affected{{CPE: "cpe:2.3:a:oracle:jre:1.8.0:*:*:*:*:*:*:*"}}, moved.Affected...)
	if !oracleNamed(moved) {
		t.Error("an entry given a Java SE row does not read as naming it")
	}
	// a CPE whose vendor changed after the parse reads its names again
	c := *vs[1].Affected[0].parsed
	c.Vendor = Attr{Kind: Value, Value: "globex"}
	if v, _, ok := c.normNames(); !ok || v != "globex" {
		t.Errorf("a changed vendor reads as %q", v)
	}
}

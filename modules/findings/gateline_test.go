package findings

import "testing"

// A vendor's release-line statement as the closing gate reads it: a fix or a last affected release on the line, in the product's
// version scheme where it reads both (Oracle's Java releases: "8.0.5010.8" is 8u501, past 1.8.0_491; a patch build counts only where the
// bound states one); a line the vendor states unaffected; and a convention for lines the source does not list, which no document
// states about this line, held with line_not_stated.
func TestGateLine_StatementsInTheProductsScheme(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-46917"
	rows := []LineRow{oracleRow("8", "affected", "1.8.0_491", true), oracleRow("11", "affected", "11.0.31", true), oracleRow("21", "unaffected", "", false)}
	patchRows := []LineRow{oracleRow("8", "affected", "1.8.0_511-b33", true)}
	stated21 := []LineRow{oracleRow("21", "unaffected", "", true)}
	for _, c := range []struct {
		name     string
		sw       Software
		rows     []LineRow
		would    string
		cause    GateCause
		producer string
	}{
		{"8u501 past the newest affected 8u491", javaRow("Java 8 Update 501 (64-bit)", "8.0.5010.8"), rows, "not_affected", "", prodLineFixed},
		{"11.0.32 past 11.0.31", javaRow("Java SE Development Kit 11.0.32", "11.0.32"), rows, "not_affected", "", prodLineFixed},
		{"8u511 b34 past the patch build b33", javaRow("Java 8 Update 511 (64-bit)", "8.0.5110.34"), patchRows, "not_affected", "", prodLineFixed},
		{"8u521 past 8u511 b33", javaRow("Java 8 Update 521 (64-bit)", "8.0.5210.8"), patchRows, "not_affected", "", prodLineFixed},
		{"line 21 stated unaffected", javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7"), stated21, "not_affected", "", prodLineUnaffected},
		{"line 21 by the convention", javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7"), rows, "undecided", CauseLineNotStated, prodLineConvention},
	} {
		v := Vuln{CVE: cve, Published: oracleDay, NVDAnswered: true, Lines: c.rows, LineCovers: []LineCover{oracleCover}}
		a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{c.sw}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		in.shadow = true
		m, out := matchOne(a, s, in, v, false, nil, true, lineNow)
		if out != outNotAffected || m.gate == nil {
			t.Fatalf("%s: the line statement no longer rules it out (%v)", c.name, out)
		}
		would, cause, producer := gateWould(a, s, in, v, []*gateShadow{m.gate})
		if would != c.would || cause != c.cause || producer != c.producer {
			t.Errorf("%s: gate %s (%s) by %s, want %s (%s) by %s", c.name, would, cause, producer, c.would, c.cause, c.producer)
		}
	}
}

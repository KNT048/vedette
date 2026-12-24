package findings

import (
	"slices"
	"testing"

	"github.com/knt048/vedette/core/productid"
)

// An entry reads only the device's rows that something of it names, whatever kind of data names them: a vendor's own rows, a release-line
// statement, a by-name statement, a description's statement and Oracle's Java SE each reach the rows of the product they name, never
// every row (a PC with 450 programs was read whole for each of 274 such entries). That a row left out would have said nothing is
// checked by TestMain, on every pair every test of the package leaves out.
func TestSpeakRows_AnEntryReadsTheRowsItNamesAlone(t *testing.T) {
	t.Parallel()
	sw := func(id, vendor, product, display, version string) Software {
		return Software{ID: id, Vendor: vendor, Product: product, Display: display, Version: version, Source: "agent"}
	}
	java, temurin := javaRow("Java 8 Update 501 (64-bit)", "8.0.5010.8"), javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7")
	java.ID, temurin.ID = "java", "temurin"
	java.KevKeys, temurin.KevKeys = nil, nil
	a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{
		sw("mail", "Acme", "Mail", "Acme Mail", "1.0"), java, sw("widget", "Acme", "Widget", "Acme Widget", "3.0.15"), temurin,
		sw("esxi", "VMware", "ESXi", "VMware ESXi 8.0.3 (build 24280767)", "8.0.3"), sw("panos", "Palo Alto Networks", "PAN-OS", "PAN-OS", "11.1.4"),
		sw("zip", "Example", "Zip", "Example Zip", "24.8"),
	}}
	rows := func(cpes ...string) (out []Affected) {
		for _, c := range cpes {
			out = append(out, Affected{CPE: c})
		}
		return out
	}
	for _, tc := range []struct {
		name string
		v    Vuln
		want []string
	}{
		{"NVD's rows", Vuln{Affected: rows("cpe:2.3:a:acme:mail:*:*:*:*:*:*:*:*")}, []string{"mail"}},
		{"a vendor's own rows", Vuln{Origin: RangeCNA, Schemed: schemedRows(t, "vmware-esxi", productid.Key("VMware", "ESXi"), [3]string{"8.0", "ESXi80U3f-24784735", ""})}, []string{"esxi"}},
		{"release lines", Vuln{Lines: []LineRow{oracleRow("8", "affected", "1.8.0_491", true)}, LineCovers: []LineCover{oracleCover}}, []string{"java", "temurin"}},
		{"a maker's own name of the product", Vuln{LineCovers: []LineCover{{Source: "vendor-advisories", Product: "paloalto|pan-os", ByName: true, RaiseOnly: true, Listed: ListedRanges}}},
			[]string{"panos"}},
		{"a description's statement", Vuln{Described: DescribedStatements("Acme Widget 3.0.14 and earlier allows a remote attacker to read files.")}, []string{"widget"}},
		{"Oracle's Java SE", Vuln{Affected: rows("cpe:2.3:a:oracle:jdk:1.8.0:update491:*:*:*:*:*:*")}, []string{"java", "temurin"}},
		{"several kinds", Vuln{Affected: rows("cpe:2.3:a:acme:mail:*:*:*:*:*:*:*:*"), Described: DescribedStatements("Acme Widget 3.0.14 and earlier allows a remote attacker to read files."),
			LineCovers: []LineCover{oracleCover}}, []string{"mail", "java", "widget", "temurin"}},
		{"a vendor NVD does not name", Vuln{Affected: rows("cpe:2.3:a:*:mail:*:*:*:*:*:*:*:*")}, []string{"mail", "java", "widget", "temurin", "esxi", "panos", "zip"}},
	} {
		v := tc.v
		v.CVE, v.Vendor, v.Product, v.Name, v.Source, v.Published, v.DateAdded, v.NVDAnswered = "CVE-2099-0001", "Other", "Thing", "A flaw", "cisa-kev", uncNew, uncNew, true
		d := newDevMatch(a, []Vuln{v}, lineNow)
		var got []string
		for _, i := range d.read(0).visited {
			got = append(got, d.sws[i].ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: the entry reads %q, want %q", tc.name, got, tc.want)
		}
	}
}

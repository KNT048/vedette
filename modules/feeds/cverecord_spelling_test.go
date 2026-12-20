package feeds

import (
	"slices"
	"testing"
)

// CISA's container writes Juniper's releases lower-cased ("21.2r3-s8") next to Juniper's own "21.2R3-S8" in the same record: the
// third party's rows take the CNA's spelling, so one release reads one way and makes one fix step on a device. A version the CNA does
// not write stays as the third party wrote it.
func TestParseCVERecord_ThirdPartyVersionsTakeTheCNASpelling(t *testing.T) {
	t.Parallel()
	data := []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2024-39547","state":"PUBLISHED","assignerShortName":"juniper"},"containers":{` +
		`"cna":{"affected":[{"vendor":"Juniper Networks","product":"Junos OS","defaultStatus":"unaffected","versions":[` +
		`{"version":"0","lessThan":"21.2R3-S8","status":"affected","versionType":"custom"},` +
		`{"version":"21.4","lessThan":"21.4R3-S7","status":"affected","versionType":"custom"}]}]},` +
		`"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"affected":[{"vendor":"juniper","product":"junos","cpes":["cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*"],"defaultStatus":"unknown","versions":[` +
		`{"version":"0","lessThan":"21.2r3-s8","status":"affected","versionType":"custom"},` +
		`{"version":"21.4","lessThan":"21.4r3-s7","status":"affected","versionType":"custom"},` +
		`{"version":"22.1","lessThan":"22.1r3-s6","status":"affected","versionType":"custom"}]}]}]}}`)
	rec, err := ParseCVERecord(data, "CVE-2024-39547")
	if err != nil {
		t.Fatal(err)
	}
	var adp []string
	for _, r := range rec.Ranges {
		if r.Origin == OriginADP && r.EndExcl != "" {
			adp = append(adp, r.EndExcl)
		}
	}
	slices.Sort(adp)
	if want := []string{"21.2R3-S8", "21.4R3-S7", "22.1r3-s6"}; !slices.Equal(adp, want) {
		t.Fatalf("CISA's ends %v, want %v", adp, want)
	}
}

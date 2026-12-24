package findings

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/knt048/vedette/core/api/oas"
)

// Each band of Home's "By severity" opens By fix and By device lists of exactly that many findings, page by page, with every row in
// the band: the LAN's and the public targets', scored and not, several CVEs to a fix.
func TestSeverityFilter_ListsHoldWhatHomeCounts(t *testing.T) {
	e, _ := publicEnv(t)
	// nas01's OpenSSH block gets a low and a score of 0.0 beside its critical; some public CVEs get scores of other bands
	e.feeds.cvss["CVE-2026-1002"] = CVSS{Score: 3.1, Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"}
	e.feeds.cvss["CVE-2026-1003"] = CVSS{Score: 0, Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}
	e.feeds.cvss["CVE-2026-7002"] = CVSS{Score: 5.3, Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}
	o := overviewJSON(t, e)
	sv := o.Open.BySeverity
	want := map[string]int{"critical": sv.Critical, "high": sv.High, "medium": sv.Medium, "low": sv.Low, "unscored": sv.Unscored + sv.None}
	if sv.None == 0 || sv.Unscored == 0 || sv.Low == 0 || sv.Medium == 0 || sv.Critical == 0 {
		t.Fatalf("the fixture must mix the bands: %+v", sv)
	}
	total := 0
	for band, n := range want {
		total += n
		for _, path := range []string{"/findings/devices", "/findings/fixes"} {
			paged, findings := allCards(t, e, path+"?severity="+band)
			if paged != n || findings != n {
				t.Errorf("%s severity=%s: %d findings (pages hold %d), Home says %d", path, band, findings, paged, n)
			}
			_, b := e.raw("GET", path+"?severity="+band+"&limit=100", "viewer", "")
			for _, got := range bandsOfCards(t, b) {
				if !inBand(got, band) {
					t.Errorf("%s severity=%s holds a %s finding", path, band, got)
				}
			}
		}
	}
	if total != o.Open.Findings {
		t.Errorf("the bands hold %d, open %d", total, o.Open.Findings)
	}

	// with the search and a status: what both lists agree on, never more than the band or the search alone
	for _, q := range []string{"q=openssh", "status=exploited", "q=203.0.113&status=exploited"} {
		sum := 0
		_, all := allCards(t, e, "/findings/fixes?"+q)
		for band := range want {
			dp, df := allCards(t, e, "/findings/devices?"+q+"&severity="+band)
			fp, ff := allCards(t, e, "/findings/fixes?"+q+"&severity="+band)
			if dp != df || fp != ff || df != ff {
				t.Errorf("%s severity=%s: by device %d (pages %d), by fix %d (pages %d)", q, band, df, dp, ff, fp)
			}
			sum += ff
		}
		if sum != all || all == 0 {
			t.Errorf("%s: the bands hold %d, the list without severity %d", q, sum, all)
		}
	}
	if _, n := allCards(t, e, "/findings/fixes?q=openssh&severity=critical"); n >= want["critical"]+1 || n == 0 {
		t.Errorf("openssh and critical: %d of %d critical", n, want["critical"])
	}
	conform[oas.FindingsGetFindingsFixesOK](t, e, "GET", "/findings/fixes?severity=unscored&limit=1", "viewer", "")
	conform[oas.FindingsGetFindingsDevicesOK](t, e, "GET", "/findings/devices?severity=unscored&limit=1", "viewer", "")

	for _, bad := range []string{"none", "info", "Critical", "high,low"} {
		for _, path := range []string{"/findings/devices", "/findings/fixes"} {
			if code, b := e.raw("GET", path+"?severity="+bad, "viewer", ""); code != http.StatusBadRequest {
				t.Errorf("%s severity=%s: %d %s", path, bad, code, b)
			}
		}
	}
}

// bandsOfCards is the band of every finding the cards' severity counts hold.
func bandsOfCards(t *testing.T, body []byte) []string {
	t.Helper()
	var v struct {
		Items []struct {
			Severity SeverityCounts `json:"severity"`
			Blocks   []struct {
				Findings []struct {
					CVE      string `json:"cve"`
					Severity *struct {
						Band string `json:"band"`
					} `json:"severity"`
				} `json:"findings"`
			} `json:"blocks"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range v.Items {
		s := c.Severity
		for band, n := range map[string]int{"critical": s.Critical, "high": s.High, "medium": s.Medium, "low": s.Low, "none": s.None, "unscored": s.Unscored} {
			if n > 0 {
				out = append(out, band)
			}
		}
		for _, b := range c.Blocks {
			for _, f := range b.Findings {
				if f.Severity == nil {
					out = append(out, "unscored")
				} else {
					out = append(out, f.Severity.Band)
				}
			}
		}
	}
	if len(out) == 0 {
		t.Fatalf("no findings read from %s", body)
	}
	return out
}

// The lists without a severity are kept and keyed exactly as before the filter existed, so a box upgraded to it serves its kept
// answers at once; a list with a severity is never one of them.
func TestSeverityFilter_LeavesTheKeptListsAsTheyWere(t *testing.T) {
	raw, err := json.Marshal(listArgs{P: Page{Limit: PageDefault}})
	if err != nil {
		t.Fatal(err)
	}
	const before = `{"F":{"Layers":null,"Device":"","Devices":null,"Ignored":false,"Q":"","CVE":""},"P":{"Offset":0,"Limit":20}}`
	if string(raw) != before {
		t.Fatalf("the kept lists' arguments changed:\n%s\nwant\n%s", raw, before)
	}
	for _, d := range keptDefaults {
		if a, ok := d.args.(listArgs); ok && a.F.Severity != "" {
			t.Errorf("a kept default has a severity: %+v", a)
		}
	}
	// (modelEnv, not publicEnv: two services of one public product tie in a fix card's device order, which is not fixed)
	e := modelEnv(t)
	_, first := e.raw("GET", "/findings/fixes?limit=20", "viewer", "")
	_, narrowed := e.raw("GET", "/findings/fixes?limit=20&severity=low", "viewer", "")
	_, again := e.raw("GET", "/findings/fixes?limit=20", "viewer", "")
	if string(first) != string(again) || string(first) == string(narrowed) {
		t.Errorf("the unfiltered answer changed around a narrowed one:\n%s\n%s", first, again)
	}
}

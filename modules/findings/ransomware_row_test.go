package findings

import "testing"

// A CVE row of a list carries the exploited list's ransomware mark (KevInfo.Ransomware), the fact the finding's page shows; a CVE
// the list does not mark carries none.
func TestByDevice_CveRowCarriesTheRansomwareMark(t *testing.T) {
	e := newEnv(t)
	e.match()
	rowOf := func() cveRowJS {
		t.Helper()
		cards, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cards.Items {
			for _, b := range c.Blocks {
				for _, r := range b.Findings {
					if r.CVE == "CVE-2022-27593" {
						return r
					}
				}
			}
		}
		t.Fatalf("no row of CVE-2022-27593 in %+v", cards.Items)
		return cveRowJS{}
	}
	if r := rowOf(); !r.Ransomware {
		t.Errorf("row %s: ransomware false, the exploited list marks it", r.ID)
	}
	k := e.feeds.kev["CVE-2022-27593"]
	k.Ransomware = false
	e.feeds.kev["CVE-2022-27593"] = k
	if r := rowOf(); r.Ransomware {
		t.Errorf("row %s: ransomware true, the exploited list no longer marks it", r.ID)
	}
}

package core_test

import (
	"encoding/csv"
	"strings"
	"testing"
)

// GET /core/audit says where each line came from, filters by address and action, marks a person's first line from a new address,
// and the CSV carries the same columns.
func TestContract_AuditShowsWhereAnActionCameFrom(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	admin := w.setupAdmin()
	other := w.client()
	other.remote = "198.51.100.7:5000"
	wantOK(t, other.login("admin@acme.example"), 200)

	lines := func(query string) []map[string]any {
		r := admin.get("/core/audit?" + query)
		wantOK(t, r, 200)
		var out []map[string]any
		for _, it := range r.JSON["items"].([]any) {
			out = append(out, it.(map[string]any))
		}
		return out
	}
	got := lines("ip=198.51.100.7")
	if len(got) != 1 || got[0]["action"] != "auth.login" || got[0]["via"] != "web" || got[0]["new_address"] != true {
		t.Fatalf("lines of the new address = %v", got)
	}
	for _, l := range lines("action=auth.login") {
		if l["action"] != "auth.login" || l["ip"] == nil {
			t.Fatalf("sign-in line = %v", l)
		}
		if l["ip"] != "198.51.100.7" && l["new_address"] == true {
			t.Fatalf("the first address a person used is not new: %v", l)
		}
	}
	wantStatus(t, admin.get("/core/audit?ip=not-an-address"), 400, "invalid")
	wantStatus(t, admin.get("/core/audit?action=DROP"), 400, "invalid")

	r := admin.get("/core/audit/export?ip=198.51.100.7")
	wantOK(t, r, 200)
	recs, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(r.Raw, "\ufeff"))).ReadAll()
	if err != nil || len(recs) != 2 || recs[1][5] != "198.51.100.7" || recs[1][6] != "web" || !strings.HasPrefix(recs[1][7], "ses-") {
		t.Fatalf("csv = %q, %v", recs, err)
	}
}

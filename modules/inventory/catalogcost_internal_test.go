package inventory

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

// The catalogue's cost is held by counting allocations, never by a clock: building it reads every exploited-list name and every curated
// fragment once, so its allocations grow with their number, not with their product (reading a name again for each fragment cost
// 4.5 million allocations and five seconds under -race); a CSV cell is searched without allocating per catalogue entry, so a hostile
// file of 500 rows costs 500 small searches.
//
// Not parallel: AllocsPerRun counts the allocations of the whole process.
func TestCatalogCostIsBoundedByAllocations(t *testing.T) {
	_, list, err := EmbeddedKEV{}.Products(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var rows []curatedRow
	if err := json.Unmarshal(catalogdata.Curated, &rows); err != nil {
		t.Fatal(err)
	}
	// about 80k today for 733 names and 159 rows; reading the names per fragment was 4.5M
	limit := 200 * float64(len(list)+len(rows))
	if got := testing.AllocsPerRun(2, func() {
		if _, err := NewCatalog(catalogdata.Curated, list); err != nil {
			t.Fatal(err)
		}
	}); got > limit {
		t.Errorf("building the catalogue made %.0f allocations, want at most %.0f (linear in its %d list names and %d rows)", got, limit, len(list), len(rows))
	}

	c := embeddedCatalog(t)
	for _, cell := range []string{
		strings.Repeat("zq ", 21) + "x", // an unknown product of 64 characters, the longest a row may hold
		"linux",                         // a word several makers' operating systems share: both searches find hits
		"FortiGate",
	} {
		got := testing.AllocsPerRun(20, func() { c.find(cell); c.operatingSystems(cell) })
		if got > 64 { // 8 to 19 today; one allocation per entry would be over 600
			t.Errorf("searching %q made %.0f allocations for %d catalogue entries, want at most 64", cell, got, len(c.entries))
		}
	}
}

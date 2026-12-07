package inventory

import (
	"strings"
	"testing"
)

// A product cell longer than a label is refused before the catalog is searched, whatever its size: the row is judged with no
// catalog at all, so a search would fail the test instead of costing a hostile file's time.
func TestPrepareRowRefusesALongProductBeforeTheSearch(t *testing.T) {
	t.Parallel()
	for _, product := range []string{strings.Repeat("a", maxLabel+1), strings.Repeat("ab ", 60_000)} {
		msg, _, _ := prepareRow(nil, func(k string) string {
			if k == "product" {
				return product
			}
			return ""
		}, false)
		if !strings.Contains(msg, "too long") {
			t.Fatalf("a %d-byte product: %q, want it refused as too long", len(product), msg)
		}
	}
}

package feeds

import (
	"os"
	"strings"
	"testing"
)

// A maker's record that lists hundreds of models (605 printers) is read whole: every model keeps its row, the device's among them.
func TestParseCVERecord_HundredsOfModels(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("testdata/cverecord-many-models.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseCVERecord(b, "CVE-2024-51978")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Ranges) < 600 {
		t.Fatalf("rows %d, want every listed model", len(r.Ranges))
	}
	for _, g := range r.Ranges {
		if strings.EqualFold(g.Product, "dcpt720dw") {
			if g.EndIncl != "1.20(L)" {
				t.Fatalf("the model's row %+v", g)
			}
			return
		}
	}
	t.Fatal("no row for the listed model DCP-T720DW")
}

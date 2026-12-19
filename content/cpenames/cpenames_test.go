package cpenames

import "testing"

// NVD's own name of iLO 4 is found as written and in a loose spelling (case, spaces, punctuation); a made-up product and a known
// product under another vendor are not.
func TestLookup_DictionaryNamesOnly(t *testing.T) {
	t.Parallel()
	ilo := Name{"hp", "integrated_lights-out_4"}
	got := Lookup([]Name{ilo, {"HP", "Integrated Lights-Out 4"}, {"hp", "integrated_lights-out_99_no_such"}, {"acme-no-such", "integrated_lights-out_4"}, {"", "x"}})
	if got[ilo] != ilo {
		t.Errorf("exact name: got %v, want %v", got[ilo], ilo)
	}
	if loose := (Name{"hp", "integrated lights-out 4"}); got[loose] != ilo {
		t.Errorf("loose name: got %v, want %v", got[loose], ilo)
	}
	if len(got) != 2 {
		t.Errorf("found %d names, want 2: %v", len(got), got)
	}
}

// The embedded list is the whole dictionary's (about 150,000 product names), not a sample.
func TestLen_WholeDictionary(t *testing.T) {
	t.Parallel()
	if n := Len(); n < 100000 {
		t.Fatalf("the list has %d product names, want the whole dictionary", n)
	}
}

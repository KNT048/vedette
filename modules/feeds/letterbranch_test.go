package feeds

import "testing"

// A letter-release branch ("1.1.1" before "1.1.1zk") is read by its letters, as the comparison of an installed version orders them. For a
// product with a version scheme that cannot read the range it is left out alone; one whose scheme reads it keeps the product's rows as the
// vendor states them, so no vendor row the scheme could match is lost.
func TestEntryRows_ALetterBranchIsReadByItsLettersOrItsScheme(t *testing.T) {
	t.Parallel()
	end := "1.1.1zk"
	a := cnaAffected{Vendor: "Acme", Product: "Gateway", DefaultStatus: "unaffected", Versions: []cnaVersion{
		{Version: "3.5.0", Status: "affected", LessThan: ptr("3.5.10")},
		{Version: "1.1.1", Status: "affected", LessThan: &end},
	}}
	rows, _, complete, ok := entryRows(a, nil)
	if !ok || !complete || len(rows) != 2 || rows[1].StartIncl != "1.1.1" || rows[1].EndExcl != end {
		t.Fatalf("no scheme: %+v complete %v ok %v", rows, complete, ok)
	}
	never := func(string, string, bool) bool { return false }
	if rows, _, complete, ok := entryRows(a, never); !ok || complete || len(rows) != 1 || rows[0].StartIncl != "3.5.0" {
		t.Fatalf("a scheme that cannot read it: %+v ok %v", rows, ok)
	}
	reads := func(start, end string, incl bool) bool { return start == "1.1.1" && end == "1.1.1zk" && !incl }
	if _, _, _, ok := entryRows(a, reads); ok {
		t.Fatal("a scheme that reads the range: the entry must stay as the vendor states it (unusable for the generic rules)")
	}
}

func ptr(s string) *string { return &s }

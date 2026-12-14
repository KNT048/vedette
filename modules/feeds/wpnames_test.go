package feeds

import (
	"database/sql"
	"encoding/json"
	"os"
	"testing"

	_ "modernc.org/sqlite"
)

// TestWPNames_Generate makes wpnames.json from a box's stored CVE records. It runs only when WPNAMES_DB names a database file (opened
// read-only) and writes the table to the path in WPNAMES_OUT:
//
//	WPNAMES_DB=vedette.db WPNAMES_OUT=$PWD/wpnames.json go test ./modules/feeds -run '^TestWPNames_Generate$'
//
// A name is learned from the records of one CNA whose entry names its folder itself (packageName, or the one folder a record with one
// entry names in a reference); it is kept only when every such record names the same folder.
func TestWPNames_Generate(t *testing.T) {
	path, out := os.Getenv("WPNAMES_DB"), os.Getenv("WPNAMES_OUT")
	if path == "" || out == "" {
		t.Skip("WPNAMES_DB and WPNAMES_OUT name the database and the table to write")
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`SELECT c.cve, cp.body FROM feeds_cve c JOIN feeds_cve_copy cp ON cp.cve = c.cve
		WHERE c.assigner IN ('wordfence', 'patchstack', 'wpscan') AND cp.body IS NOT NULL ORDER BY c.cve`)
	if err != nil {
		t.Fatal(err)
	}
	var votes []learnedName
	for rows.Next() {
		var cve string
		var packed []byte
		if err := rows.Scan(&cve, &packed); err != nil {
			t.Fatal(err)
		}
		raw, err := unpackRecord(packed)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := ParseCVERecord(raw, cve)
		if err != nil {
			t.Fatal(err)
		}
		var r rawRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		h := newWPHints(refURLs(rec.Refs))
		list := r.Containers.CNA.Affected
		for _, a := range list {
			if k, s, ok := h.slugOf(a, rec.Assigner, len(list), true); ok {
				votes = append(votes, learnedName{cna: rec.Assigner, vendor: a.Vendor, product: a.Product, kind: k, slug: s})
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	names := learnNames(votes)
	b := []byte("[\n") // one name a line: a regenerated table changes only the lines of the names that changed
	for i, n := range names {
		line, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		b = append(b, line...)
		if i < len(names)-1 {
			b = append(b, ',')
		}
		b = append(b, '\n')
	}
	if err := os.WriteFile(out, append(b, ']', '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d votes, %d names", len(votes), len(names))
}

func TestWPNames_AnAmbiguousNameIsNotLearned(t *testing.T) {
	got := learnNames([]learnedName{
		{"wordfence", "Acme", "Widget", "plugin", "acme-widget"},
		{"wordfence", " acme ", "WIDGET", "plugin", "acme-widget"}, // case and blanks only
		{"wordfence", "Acme", "Gadget", "plugin", "gadget-a"},
		{"wordfence", "Acme", "Gadget", "plugin", "gadget-b"}, // two folders: left out
		{"wordfence", "Acme", "Kit", "plugin", "kit"},
		{"wordfence", "Acme", "Kit", "theme", "kit"}, // two kinds: left out
	})
	if len(got) != 1 || got[0].Slug != "acme-widget" {
		t.Fatalf("learned %+v, want only acme-widget", got)
	}
}

func TestWPNames_TheShippedTableReads(t *testing.T) {
	var rows []wpName
	if err := json.Unmarshal(wpNamesJSON, &rows); err != nil {
		t.Fatalf("wpnames.json does not read: %v", err)
	}
	if got := len(wpNames()); got != len(rows) {
		t.Fatalf("%d rows read of %d: the table holds a row that is no folder of a WordPress CNA", got, len(rows))
	}
}

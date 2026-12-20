package inventory

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// The API's ObsSource enum (web/src/features/inventory/contract.ts) holds every source the database keeps for a value the API sends
// with it (an observation: maker, model, OS, name, MAC, type; a service; a discovery source): a value the database accepts but the enum
// lacks reaches the pages as a raw code ("ask" on the device page). The web side then holds every value of the enum to its words
// (SourceBadge.test.tsx, SourceBadge's SourceId type). The identification tables' sources (recog, ai) are another vocabulary.
func TestObsSource_TheAPIEnumHoldsEverySourceTheDatabaseKeeps(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/features/inventory/contract.ts")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`export const ObsSource = z\.enum\(\[([^\]]*)\]\)`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("ObsSource enum not found in contract.ts")
	}
	enum := quoted(string(m[1]))
	if len(enum) == 0 {
		t.Fatal("ObsSource enum is empty")
	}

	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "inventory", FS: Migrations})
	tables := []string{"inv_observation", "inv_service", "inv_source"}
	rows, err := db.Reader().QueryContext(t.Context(), `SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name IN (?, ?, ?)`, tables[0], tables[1], tables[2])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	in := regexp.MustCompile(`\bsource\s+IN\s*\(([^)]*)\)`)
	checked := map[string]bool{}
	for rows.Next() {
		var name, sql string
		if err := rows.Scan(&name, &sql); err != nil {
			t.Fatal(err)
		}
		for _, c := range in.FindAllStringSubmatch(sql, -1) {
			checked[name] = true
			for _, v := range quoted(c[1]) {
				if !slices.Contains(enum, v) {
					t.Errorf("%s accepts source %q, which the API enum ObsSource %v does not name", name, v, enum)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, name := range tables {
		if !checked[name] {
			t.Errorf("%s has no source CHECK the test reads", name)
		}
	}
	// an address row's source (free text in the table, held by validAddrSource): merge has its own words, the rest are sources
	for _, v := range addrSources {
		if v != addrMerge && !slices.Contains(enum, v) {
			t.Errorf("an address may carry source %q, which the API enum ObsSource %v does not name", v, enum)
		}
	}
}

// quoted are the values a list of quoted words names ("'a', 'b'" or "'a', \"b\"").
func quoted(list string) []string {
	var out []string
	for _, w := range strings.Split(list, ",") {
		if w = strings.Trim(strings.TrimSpace(w), `'"`); w != "" {
			out = append(out, w)
		}
	}
	return out
}

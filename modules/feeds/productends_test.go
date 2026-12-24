package feeds

import (
	"database/sql"
	"reflect"
	"testing"
)

// ProductEnds reads every origin's rows of a product, the ones the match does not compare included.
func TestProductEnds_EveryOriginCounts(t *testing.T) {
	t.Parallel()
	const exact = "cpe:2.3:a:acme:widget_server:3.4.2:*:*:*:*:*:*:*"
	db := migratedDB(t)
	write(t, db, func(tx *sql.Tx) error {
		for _, cve := range []string{"CVE-2026-100901", "CVE-2026-100902", "CVE-2026-100903"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, assigner, updated_at) VALUES (?, 'acme', '2026-11-01T00:00:00.000Z')`, cve); err != nil {
				return err
			}
		}
		for _, q := range []string{
			// NVD's exact release and last affected release, and an ADP's fix
			rangeSQL("CVE-2026-100901", "nvd", "acme", "widget_server", exact, "", ""),
			rangeSQL("CVE-2026-100901", "adp", "acme", "widget_server", widgetCPE, "", "3.6.0"),
			// an ADP's row with no end, beside NVD's ended one
			rangeSQL("CVE-2026-100902", "nvd", "acme", "widget_server", exact, "", ""),
			rangeSQL("CVE-2026-100902", "adp", "acme", "widget_server", widgetCPE, "1.0", ""),
			// every version
			rangeSQL("CVE-2026-100903", "nvd", "acme", "widget_server", widgetCPE, "", ""),
		} {
			if _, err := tx.ExecContext(t.Context(), q); err != nil {
				return err
			}
		}
		return nil
	})
	got, err := NewStore(db).ProductEnds(t.Context(), []string{"CVE-2026-100901", "CVE-2026-100902", "CVE-2026-100903"})
	if err != nil {
		t.Fatal(err)
	}
	end := func(e ProductEnds) []ProductEnds {
		e.Vendor, e.Product = "acme", "widget_server"
		return []ProductEnds{e}
	}
	want := map[string][]ProductEnds{
		"CVE-2026-100901": end(ProductEnds{Before: []string{"3.6.0"}, UpTo: []string{"3.4.2"}}),
		"CVE-2026-100902": end(ProductEnds{Open: true, UpTo: []string{"3.4.2"}}),
		"CVE-2026-100903": end(ProductEnds{Open: true}),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ends %+v, want %+v", got, want)
	}
}

// What the ends of a product are read from: an exact version's release whatever its update, a bound in the vendor's notation when it
// reads as a release and says no more, a release written into the product's name; a record row about another product of the maker the
// entry names by CPE does not count.
func TestProductEndsOf_WhatARowSaysOfTheProduct(t *testing.T) {
	t.Parallel()
	nvd := func(product, version, update, end string) Range {
		return Range{CVE: "CVE-2026-100904", Origin: OriginNVD, Part: "a", Vendor: "acme", Product: product,
			CPE: "cpe:2.3:a:acme:" + product + ":" + version + ":" + update + ":*:*:*:*:*:*", EndExcl: end}
	}
	stated := func(product, text string) Range { // one release, in words
		return Range{Origin: OriginCNA, Vendor: "acme", Product: product, StartIncl: text, EndIncl: text, VersionType: "vendor:text"}
	}
	fixed := func(product, end string) Range {
		return Range{Origin: OriginCNA, Vendor: "acme", Product: product, EndExcl: end, VersionType: "vendor:custom"}
	}
	unread := func(product string) Range {
		return Range{Origin: OriginCNA, Vendor: "acme", Product: product, VersionType: UnreadNotation}
	}
	server := nvd("widget_server", "2012", "sp4", "")
	for _, c := range []struct {
		name string
		rows []Range
		want ProductEnds // of widget_server
	}{
		{"an exact version with an update", []Range{server}, ProductEnds{UpTo: []string{"2012"}}},
		{"every version", []Range{server, nvd("widget_server", "*", "*", "")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
		{"a build of a release in words", []Range{server, stated("widgetserver", "2014 Service Pack 2 for 32-bit Systems (CU)")},
			ProductEnds{UpTo: []string{"2012", "2014"}}},
		{"and later", []Range{server, stated("widgetserver", "3.0 and later")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
		{"plus", []Range{server, stated("widgetserver", "3.0+")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
		{"a range in one word", []Range{server, stated("widgetserver", "1.0-1.23")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
		{"two releases", []Range{server, stated("widgetserver", "7.0/7.1")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
		{"a list", []Range{server, stated("widgetserver", "7.0 5.3")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
		{"words first", []Range{server, stated("widgetserver", "before 7.0")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
		{"a fix", []Range{server, fixed("widgetserver", "7.1.4")}, ProductEnds{Before: []string{"7.1.4"}, UpTo: []string{"2012"}}},
		{"a patch of a release as the fix", []Range{server, fixed("widgetserver", "7.1.4-p3")}, ProductEnds{UpTo: []string{"2012", "7.1.4"}}},
		{"a list the reader did not keep whole", []Range{server, unread("widgetserver")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
		{"the release in the name", []Range{server, unread("widgetserver2014servicepack3for32bitsystems")}, ProductEnds{UpTo: []string{"2012", "2014"}}},
		{"the release in the name, the system in the version", []Range{server, stated("widgetserver2014", "Anvil 7 for 32-bit Systems")},
			ProductEnds{UpTo: []string{"2012", "2014"}}},
		{"another product by its CPE name", []Range{server, nvd("widget_client", "5.0", "*", ""), unread("widgetclientpro")}, ProductEnds{UpTo: []string{"2012"}}},
		{"another name of the maker's", []Range{server, unread("gadget")}, ProductEnds{Open: true, UpTo: []string{"2012"}}},
	} {
		var got ProductEnds
		for _, e := range productEndsOf(c.rows) {
			if e.Product == "widget_server" {
				got = e
			}
		}
		c.want.Vendor, c.want.Product = "acme", "widget_server"
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

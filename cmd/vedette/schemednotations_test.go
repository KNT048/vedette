package main

import (
	"testing"

	"github.com/knt048/vedette/modules/feeds"
)

// A row a scheme reads from words reaches findings as an unread row that also raises (its span is marked Words), and a row read from
// release notation, a fix list split per branch included, as the exact range it always was.
func TestSchemedRange_RowsReadFromWordsStayUnread(t *testing.T) {
	t.Parallel()
	row := func(start, endExcl, endIncl string) feeds.Range {
		return feeds.Range{CVE: "CVE-2026-1000", Origin: feeds.OriginCNA, Vendor: "juniper", Product: "junosos", StartIncl: start, EndExcl: endExcl, EndIncl: endIncl,
			VersionType: "vendor:custom", VendorCNA: true}
	}
	for _, tc := range []struct {
		name       string
		r          feeds.Range
		ok, unread bool
		words      bool
	}{
		{"a line wildcard", row("22.2", "22.2*", ""), true, true, true},
		{"a bare line", row("23.4", "", "23.4"), true, true, true},
		{"prose", row("12.3 prior to 12.3R11", "", "12.3 prior to 12.3R11"), true, true, true},
		{"a release range", row("18.4R2", "18.4R3-S2", ""), true, false, false},
		{"an X-D list", row("12.3X48", "12.3X48-D101, 12.3X48-D105", ""), true, true, false},
		{"prose with a qualifier", row("15.1 versions prior to 15.1R2 on EX4300 Series", "", "15.1 versions prior to 15.1R2 on EX4300 Series"), true, true, false},
	} {
		sr, ok := schemedRange(tc.r)
		if ok != tc.ok {
			t.Errorf("%s: ok %v, want %v", tc.name, ok, tc.ok)
			continue
		}
		if sr.Unread != tc.unread || sr.Span.Words != tc.words {
			t.Errorf("%s: unread %v, words %v; want %v, %v", tc.name, sr.Unread, sr.Span.Words, tc.unread, tc.words)
		}
		if sr.Span.Words && (sr.Complete || sr.VendorCNA || sr.Unaffected || sr.ModelOnly) {
			t.Errorf("%s: a row read from words carries a closing flag: %+v", tc.name, sr)
		}
	}
}

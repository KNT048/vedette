package main

import (
	"testing"

	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// withLines copies a line source's rank and what its rows state from feeds to findings as text: both modules must name them alike, or
// a reviewed database would read as a vendor's line source whose rows match no release line.
func TestLineSourceNamesAgree(t *testing.T) {
	t.Parallel()
	if feeds.RankVendor != findings.LineRankVendor || feeds.RankReviewedDatabase != findings.LineRankReviewedDatabase ||
		feeds.ListedOSVRanges != findings.ListedOSVRanges || feeds.ListedFixedRelease != findings.ListedFixedRelease {
		t.Fatalf("feeds %q %q %q %q, findings %q %q %q %q", feeds.RankVendor, feeds.RankReviewedDatabase, feeds.ListedOSVRanges, feeds.ListedFixedRelease,
			findings.LineRankVendor, findings.LineRankReviewedDatabase, findings.ListedOSVRanges, findings.ListedFixedRelease)
	}
}

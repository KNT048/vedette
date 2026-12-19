package findings

import (
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
)

// What a new research feed would close is counted before it is applied: a CVE whose open finding stands on a shared reading the new
// feed no longer carries; the same feed closes nothing.
func TestCommunity_ClosingCountsWhatANewFeedTakesAway(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	b, fc := quillWorld(t, "115.3.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	rec.Refs = []RefLink{{URL: "https://quillfeather.example/security/"}}
	fc.records[cveQuill] = rec
	fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSharedText}}
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	runCheck(t, b)
	if quillFindings(t, b) != 1 {
		t.Fatal("the shared affected item opened no finding")
	}
	closing, standing, err := b.svc.CommunityClosing(t.Context(), []communityfeed.FeedClaim{item})
	if err != nil || closing != 0 || standing != 1 {
		t.Fatalf("the same feed: closing %d standing %d %v", closing, standing, err)
	}
	closing, standing, err = b.svc.CommunityClosing(t.Context(), nil)
	if err != nil || closing != 1 || standing != 1 {
		t.Fatalf("an empty feed: closing %d standing %d %v", closing, standing, err)
	}
	// counting changes nothing: the finding is still open
	if quillFindings(t, b) != 1 {
		t.Fatal("counting closed the finding")
	}
}

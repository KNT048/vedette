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
	if err != nil || len(closing) != 0 || standing != 1 {
		t.Fatalf("the same feed: closing %v standing %d %v", closing, standing, err)
	}
	closing, standing, err = b.svc.CommunityClosing(t.Context(), nil)
	if err != nil || len(closing) != 1 || closing[0] != cveQuill || standing != 1 {
		t.Fatalf("an empty feed: closing %v standing %d %v", closing, standing, err)
	}
	// counting changes nothing: the finding is still open
	if quillFindings(t, b) != 1 {
		t.Fatal("counting closed the finding")
	}
}

// What a new identity feed would close is counted before it is applied: a name the applied feed gives a product, on a device with an
// open finding, that the new feed drops or gives another product. The same feed closes nothing; a name on no device with an open
// finding does not stand; counting changes nothing.
func TestCommunity_IdentityClosingCountsWhatANewFeedTakesAway(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	item := widgetItem(widgetKey)
	if closing, standing, err := e.svc.IdentityClosing(t.Context(), nil); err != nil || len(closing) != 0 || standing != 0 {
		t.Fatalf("no feed applied yet: closing %v standing %d %v", closing, standing, err)
	}
	e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{item})
	if n := sharedWidgetFindings(t, e); n != 2 {
		t.Fatalf("%d open findings from the shared identification, want 2", n)
	}
	other := widgetItem(communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "acme", Product: "widget_studio_pro"})
	for name, c := range map[string]struct {
		next              []communityfeed.FeedIdentity
		closing, standing int
	}{
		"the same feed":       {[]communityfeed.FeedIdentity{item}, 0, 1},
		"an empty feed":       {nil, 1, 1},
		"another product":     {[]communityfeed.FeedIdentity{other}, 1, 1},
		"the name stays kept": {[]communityfeed.FeedIdentity{item, feedItem("zyxo labs", "zyxo orbital notes", communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "zyxo", Product: "orbital_notes"})}, 0, 1},
	} {
		closing, standing, err := e.svc.IdentityClosing(t.Context(), c.next)
		if err != nil || len(closing) != c.closing || standing != c.standing {
			t.Errorf("%s: closing %v standing %d %v, want %d of %d", name, closing, standing, err, c.closing, c.standing)
		}
	}
	if n := sharedWidgetFindings(t, e); n != 2 {
		t.Fatalf("counting changed the findings: %d open, want 2", n)
	}
	// once no device with the name has an open finding, nothing stands on the name
	e.exec(`UPDATE fnd_finding SET state = 'handled', resolution = 'not_relevant', via = 'data_corrected', resolved_by = 'system',
		resolved_at = '2026-11-01T00:00:00.000Z' WHERE state = 'open'`)
	if closing, standing, err := e.svc.IdentityClosing(t.Context(), nil); err != nil || len(closing) != 0 || standing != 0 {
		t.Errorf("no open finding: closing %v standing %d %v, want nothing", closing, standing, err)
	}
}

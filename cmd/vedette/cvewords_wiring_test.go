package main

import (
	"testing"

	"github.com/knt048/vedette/modules/feeds"
)

// The CVE page reads the findings' word on the devices it matched by a vendor's name (feeds.FindingsWord) from the box's own feeds
// service; with the findings module off it has no word, and the page answers by name as before.
func TestWiringCVEPageReadsTheFindingsWord(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	svc, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	fw, ok := svc.Inventory.(feeds.FindingsWord)
	if !ok {
		t.Fatalf("the feeds service's inventory %T reads no findings word", svc.Inventory)
	}
	if _, ok := svc.Inventory.(feeds.PlatformChecker); !ok {
		t.Fatal("the platform check is lost")
	}
	if got, err := fw.FindingsWord(t.Context(), "CVE-2017-7921", []string{"a-none"}); err != nil || len(got) != 0 {
		t.Fatalf("a device never matched: %v %v, want no word", got, err)
	}
	off := feedsInventoryWord{feedsInventory: feedsInventory{s.d.Inventory}, db: s.d.DB, on: func() bool { return false }}
	if got, err := off.FindingsWord(t.Context(), "CVE-2017-7921", []string{"a-none"}); err != nil || len(got) != 0 {
		t.Fatalf("findings off: %v %v", got, err)
	}
}

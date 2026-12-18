package main

import (
	"testing"

	"github.com/knt048/vedette/modules/feeds"
)

// A text's candidates are the products of the vendors it names as whole words, the products whose own words it holds first; a vendor
// inside another word ("hp" in "php") names nothing.
func TestDeviceCandidatesByVendorWords(t *testing.T) {
	t.Parallel()
	ix := newVendorIndex([]feeds.CatalogueProduct{
		{Vendor: "brother", Product: "hl-l2350dw_firmware", CVEs: 9},
		{Vendor: "brother", Product: "dcp-t720dw_firmware", CVEs: 1},
		{Vendor: "tp-link", Product: "archer_c7", CVEs: 4},
		{Vendor: "hp", Product: "laserjet", CVEs: 40},
		{Vendor: "brother", Product: "dcp-t720dw_firmware", Record: true, CVEs: 3},
	})
	got := ix.candidates("ty=Brother DCP-T720DW")
	if len(got) != 2 || got[0].Product != "brother:dcp-t720dw_firmware" || got[0].ID != "c1" || got[1].Product != "brother:hl-l2350dw_firmware" {
		t.Errorf("candidates %+v: the named model first, one per product", got)
	}
	if got[0].Title != "brother dcp t720dw firmware" {
		t.Errorf("title %q", got[0].Title)
	}
	if got := ix.candidates("TP-Link Archer C7 v5"); len(got) != 1 || got[0].Product != "tp-link:archer_c7" {
		t.Errorf("candidates %+v: a vendor of two words", got)
	}
	if got := ix.candidates("Apache/2.4 PHP/8.1"); len(got) != 0 {
		t.Errorf("candidates %+v: no vendor is named", got)
	}
}

package main

import (
	"database/sql"
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/inventory"
)

// The CVE page reads the findings' word on the devices it matched by a vendor's name (feeds.FindingsWord) from the box's own feeds
// service; with the findings module off it has no word, and the page answers by name as before. A device the findings checked (a
// versioned line reached the catalogue) is not "not affected" by a CVE whose entry names none of its lines: it has no word.
func TestWiringCVEPageReadsTheFindingsWord(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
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
	if got, err := fw.FindingsWord(ctx, "CVE-2017-7921", []string{"a-none"}); err != nil || len(got) != 0 {
		t.Fatalf("a device never matched: %v %v", got, err)
	}
	// a camera known by its maker, whose only versioned line is its SSH server: checked, and never for the camera's CVE
	ip := netip.MustParseAddr("192.168.40.21")
	if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.Hostname, Value: "cam01", Source: observe.Passive, Confidence: 0.6, SeenAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	addrs, err := s.d.Inventory.AddressMap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := addrs[ip.String()]
	if err := s.d.Inventory.UpsertSoftware(ctx, id, []inventory.SoftwareItem{{Display: "Dropbear SSH", Vendor: "Dropbear SSH Project", Product: "Dropbear SSH",
		Version: "2019.78", KevKeys: []string{"dropbear ssh project|dropbear ssh"}, Confidence: 0.8}}, "scan"); err != nil {
		t.Fatal(err)
	}
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO fnd_device_check (device_id, checked_at, readable, known, lines) VALUES (?, ?, 1, 1, 1)
			ON CONFLICT (device_id) DO UPDATE SET readable = 1, failed_at = NULL`, id, store.FormatTS(time.Now()))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := fw.FindingsWord(ctx, "CVE-2017-7921", []string{id}); err != nil || len(got) != 0 {
		t.Fatalf("a checked device none of whose lines the CVE names: %v %v, want no word (it stays a maybe)", got, err)
	}
	off := feedsInventoryWord{feedsInventory: feedsInventory{s.d.Inventory}, db: s.d.DB, on: func() bool { return false }}
	if got, err := off.FindingsWord(ctx, "CVE-2017-7921", []string{"a-none"}); err != nil || len(got) != 0 {
		t.Fatalf("findings off: %v %v", got, err)
	}
}

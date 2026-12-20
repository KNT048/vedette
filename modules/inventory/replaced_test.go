package inventory_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// noteOf is the replaced note the device page shows on the device's line of a product (nil when none).
func (c *lineCase) noteOf(product string) *inventory.Replaced {
	c.t.Helper()
	d, err := c.e.svc.Detail(c.e.ctx(), c.dev())
	if err != nil {
		c.t.Fatal(err)
	}
	var out *inventory.Replaced
	n := 0
	for _, l := range d.Asset.Software {
		if l.Product == product && l.Replaced != nil {
			out = l.Replaced
			n++
		}
	}
	if n > 1 {
		c.t.Fatalf("%d notes for %s, want one at most", n, product)
	}
	return out
}

// setVersion gives the device's OpenSSH line a version, as a person does on the device page.
func (c *lineCase) setVersion(v string) {
	c.t.Helper()
	c.e.tick(time.Minute)
	if err := c.e.svc.EditSoftware(c.e.ctx(), "op@example.test", c.dev(), c.line("OpenSSH").ID, inventory.SoftwareEdit{Version: &v}); err != nil {
		c.t.Fatal(err)
	}
}

// One lapse is one note: the source reading the same release again, many times, adds no note and no history row; a newer release
// of the source alone (no person's value any more) adds none either. The note says what the person gave, who, when, and what replaced
// it, and the matcher's input carries it for the findings history.
func TestINV73_OneNotePerLapse(t *testing.T) {
	t.Parallel()
	c := newLineCase(t)
	c.send(observe.Nmap, nil, ssh("9.6", "tcp/22"))
	c.setVersion("9.6p1")
	setAt := c.line("OpenSSH")
	if c.noteOf("OpenSSH") != nil {
		t.Fatalf("no note while the person's version holds: %+v", setAt)
	}
	c.send(observe.Nmap, nil, ssh("10.2", "tcp/22"))
	n := c.noteOf("OpenSSH")
	if n == nil || n.Entered != "9.6p1" || n.EnteredBy != "op@example.test" || n.Reads != "10.2" || n.Source != "nmap" || n.At == "" || n.EnteredAt == "" ||
		n.EnteredAt >= n.At {
		t.Fatalf("note after the lapse: %+v", n)
	}
	events := c.e.count(`SELECT count(*) FROM inv_software_event`)
	for range 5 {
		c.send(observe.Nmap, nil, ssh("10.2", "tcp/22"))
	}
	if again := c.noteOf("OpenSSH"); again == nil || *again != *n {
		t.Fatalf("after 5 reads of the same release: %+v, want the one note %+v", again, n)
	}
	if got := c.e.count(`SELECT count(*) FROM inv_replaced`); got != 1 {
		t.Fatalf("%d notes stored, want 1", got)
	}
	if got := c.e.count(`SELECT count(*) FROM inv_software_event`); got != events {
		t.Fatalf("%d history rows after the re-reads, want %d", got, events)
	}
	var match *inventory.ReplacedEntry
	for _, m := range matchRows(t, c.e, c.dev()) {
		if m.Product == "OpenSSH" && m.Replaced != nil {
			match = m.Replaced
		}
	}
	if match == nil || match.Entered != "9.6p1" || match.Reads != "10.2" || match.EnteredBy != "op@example.test" || match.Source != "nmap" {
		t.Fatalf("matcher input: %+v", match)
	}
	c.send(observe.Nmap, nil, ssh("10.3", "tcp/22")) // a source-only move: no person's value is replaced
	if got := c.e.count(`SELECT count(*) FROM inv_replaced`); got != 1 {
		t.Fatalf("%d notes after a source-only update, want 1", got)
	}
}

// A line no person gave a version follows its sources with no note at all.
func TestINV73_ASourceOnlyChangeHasNoNote(t *testing.T) {
	t.Parallel()
	c := newLineCase(t)
	c.send(observe.Nmap, nil, ssh("9.6", "tcp/22"))
	c.send(observe.Nmap, nil, ssh("10.2", "tcp/22"))
	c.send(observe.Osquery, nil, ssh("10.3", ""))
	if n := c.noteOf("OpenSSH"); n != nil {
		t.Fatalf("a source-only change shows %+v", n)
	}
	if got := c.e.count(`SELECT count(*) FROM inv_replaced`); got != 0 {
		t.Fatalf("%d notes stored, want 0", got)
	}
	for _, m := range matchRows(t, c.e, c.dev()) {
		if m.Replaced != nil {
			t.Fatalf("matcher input carries %+v", m.Replaced)
		}
	}
}

// A note a person hid never comes back: not on later reads, not on a second hide (which writes nothing); one audit row says who hid
// it. A note of another device, or one that does not exist, is 404.
func TestINV73_DismissedStaysGone(t *testing.T) {
	t.Parallel()
	c := newLineCase(t)
	c.send(observe.Nmap, nil, ssh("9.6", "tcp/22"))
	c.setVersion("9.6p1")
	c.send(observe.Osquery, nil, ssh("10.2", ""))
	n := c.noteOf("OpenSSH")
	if n == nil || n.Source != "agent" {
		t.Fatalf("note: %+v", n)
	}
	var ae *apierr.Error
	if err := c.e.svc.DismissReplaced(c.e.ctx(), "op@example.test", "other-device", n.ID); !errors.As(err, &ae) || ae.Status != 404 {
		t.Fatalf("another device's note: %v, want 404", err)
	}
	if err := c.e.svc.DismissReplaced(c.e.ctx(), "op@example.test", c.dev(), "x"); !errors.As(err, &ae) || ae.Status != 404 {
		t.Fatalf("a bad id: %v, want 404", err)
	}
	for range 2 {
		if err := c.e.svc.DismissReplaced(c.e.ctx(), "op@example.test", c.dev(), n.ID); err != nil {
			t.Fatal(err)
		}
	}
	if got := countOf(c.e.auditActions(), "inventory.replaced_note_dismissed"); got != 1 {
		t.Fatalf("%d audit rows, want 1", got)
	}
	for range 3 {
		c.send(observe.Osquery, nil, ssh("10.2", ""))
	}
	if again := c.noteOf("OpenSSH"); again != nil {
		t.Fatalf("a hidden note came back: %+v", again)
	}
}

// A person who gives the line a version again answers the note; when a newer release replaces that version too, it is a new note.
func TestINV73_ASecondLapseAfterReEntryIsANewNote(t *testing.T) {
	t.Parallel()
	c := newLineCase(t)
	c.send(observe.Nmap, nil, ssh("9.6", "tcp/22"))
	c.setVersion("9.6p1")
	c.send(observe.Nmap, nil, ssh("10.2", "tcp/22"))
	first := c.noteOf("OpenSSH")
	if first == nil {
		t.Fatal("no note after the first lapse")
	}
	c.setVersion("10.2p1")
	if n := c.noteOf("OpenSSH"); n != nil {
		t.Fatalf("the person set a version again, the note stays: %+v", n)
	}
	c.send(observe.Nmap, nil, ssh("10.2", "tcp/22")) // not newer: the new entry holds, no note
	if n := c.noteOf("OpenSSH"); n != nil {
		t.Fatalf("a reading that is not newer shows %+v", n)
	}
	c.send(observe.Nmap, nil, ssh("10.3", "tcp/22"))
	second := c.noteOf("OpenSSH")
	if second == nil || second.ID == first.ID || second.Entered != "10.2p1" || second.Reads != "10.3" {
		t.Fatalf("second lapse: %+v (first %+v)", second, first)
	}
	if got := c.e.count(`SELECT count(*) FROM inv_replaced`); got != 2 {
		t.Fatalf("%d notes stored, want 2", got)
	}
	c.e.tick(31 * 24 * time.Hour) // a note shows for 30 days
	if n := c.noteOf("OpenSSH"); n != nil {
		t.Fatalf("a note older than 30 days shows: %+v", n)
	}
}

// The OS a person set that a newer reading of the device replaced is said once at the OS; setting an OS again answers it; deleting
// the device removes its notes.
func TestINV73_ReplacedOSIsSaidAtTheOS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.0.2.71")
	rec := func(v string, src observe.Source) {
		t.Helper()
		e.tick(time.Minute)
		if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: v, Source: src, Confidence: 0.9}}); err != nil {
			t.Fatal(err)
		}
	}
	rec("Alpine Linux 3.15", observe.SNMP)
	dev := deviceAt(t, e, ip)
	e.tick(time.Minute)
	if err := e.svc.PatchDevice(e.ctx(), "op@example.test", dev, inventory.Patch{OS: ptr("Alpine Linux 3.20")}); err != nil {
		t.Fatal(err)
	}
	note := func() *inventory.Replaced {
		t.Helper()
		d, err := e.svc.Detail(e.ctx(), dev)
		if err != nil {
			t.Fatal(err)
		}
		return d.Asset.OSReplaced
	}
	if n := note(); n != nil {
		t.Fatalf("no note while the person's OS holds: %+v", n)
	}
	rec("Alpine Linux 3.23", observe.Agent)
	n := note()
	if n == nil || n.Entered != "Alpine Linux 3.20" || n.EnteredBy != "op@example.test" || n.Reads != "Alpine Linux 3.23" || n.Source != "agent" {
		t.Fatalf("OS note: %+v", n)
	}
	for range 3 {
		rec("Alpine Linux 3.23", observe.Agent)
	}
	if got := e.count(`SELECT count(*) FROM inv_replaced`); got != 1 {
		t.Fatalf("%d notes stored after re-reads, want 1", got)
	}
	e.tick(time.Minute)
	if err := e.svc.PatchDevice(e.ctx(), "op@example.test", dev, inventory.Patch{OS: ptr("Alpine Linux 3.24")}); err != nil {
		t.Fatal(err)
	}
	if n := note(); n != nil {
		t.Fatalf("the person set an OS again, the note stays: %+v", n)
	}
	if err := e.svc.DeleteDevice(e.ctx(), "op@example.test", dev, ""); err != nil {
		t.Fatal(err)
	}
	if got := e.count(`SELECT count(*) FROM inv_replaced`); got != 0 {
		t.Fatalf("%d notes left after the device was deleted", got)
	}
}

// The OS a person set on a network device is also the line of its stated OS (syncStatedOS): when a newer statement replaces it, the
// person is told once, at the OS, and not again on the line.
func TestINV73_AStatedOSIsToldOnceAtTheOS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.0.2.92")
	poll := func() {
		t.Helper()
		e.tick(time.Minute)
		if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: "FortiOS 7.0.1", Source: observe.SNMP, Confidence: 0.9}}); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	dev := deviceAt(t, e, ip)
	e.tick(time.Minute)
	if err := e.svc.PatchDevice(e.ctx(), "op@example.test", dev, inventory.Patch{OS: ptr("FortiOS 7.4.5")}); err != nil {
		t.Fatal(err)
	}
	e.tick(time.Minute)
	if err := e.svc.ReplaceSoftware(e.ctx(), observe.AssetHint{IP: ip}, observe.Nmap, []string{"stated"}, []observe.Software{{Display: "FortiOS 7.4.6", Vendor: "fortinet",
		Product: "fortios", Version: "7.4.6", CPE: "cpe:2.3:o:fortinet:fortios:7.4.6:*:*:*:*:*:*:*", Instance: "stated", Confidence: 0.95}}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		poll()
	}
	d, err := e.svc.Detail(e.ctx(), dev)
	if err != nil {
		t.Fatal(err)
	}
	n := d.Asset.OSReplaced
	if n == nil || n.Entered != "FortiOS 7.4.5" || n.EnteredBy != "op@example.test" || n.Source != "nmap" {
		t.Fatalf("OS note: %+v", n)
	}
	for _, l := range d.Asset.Software {
		if l.Replaced != nil {
			t.Fatalf("the line %s tells it again: %+v", l.Display, l.Replaced)
		}
	}
	if got := e.count(`SELECT count(*) FROM inv_replaced`); got != 1 {
		t.Fatalf("%d notes stored, want 1", got)
	}
}

// The daily summary's count (notify SummarySources.Replaced): each lapse in the one span it falls in, with its device; none once a
// person hid it.
func TestINV73_ReplacedSinceCountsEachLapseInItsSpan(t *testing.T) {
	t.Parallel()
	c := newLineCase(t)
	c.send(observe.Nmap, nil, ssh("9.6", "tcp/22"))
	c.setVersion("9.6p1")
	before := c.e.now
	c.send(observe.Nmap, nil, ssh("10.2", "tcp/22"))
	after := c.e.now.Add(time.Second)
	if n, dev, err := c.e.svc.ReplacedSince(c.e.ctx(), before, after); err != nil || n != 1 || dev != c.dev() {
		t.Fatalf("in its span: %d %q %v, want 1 on %s", n, dev, err, c.dev())
	}
	if n, _, err := c.e.svc.ReplacedSince(c.e.ctx(), after, after.Add(24*time.Hour)); err != nil || n != 0 {
		t.Fatalf("the next span: %d %v, want 0", n, err)
	}
	if err := c.e.svc.DismissReplaced(c.e.ctx(), "op@example.test", c.dev(), c.noteOf("OpenSSH").ID); err != nil {
		t.Fatal(err)
	}
	if n, _, err := c.e.svc.ReplacedSince(c.e.ctx(), before, after); err != nil || n != 0 {
		t.Fatalf("after the person hid it: %d %v, want 0", n, err)
	}
}

// The OS a person set on a network device that its own SNMP answer replaces: one note, at the OS only, and the matcher's input carries
// it on the stated OS's line, so the findings of that line say why they closed or opened (findings INV-6d).
func TestINV73_ASNMPStatedOSLapseReachesTheLine(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.0.2.93")
	poll := func(v string) {
		t.Helper()
		e.tick(time.Minute)
		if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: v, Source: observe.SNMP, Confidence: 0.9}}); err != nil {
			t.Fatal(err)
		}
	}
	poll("FortiOS 7.0.1")
	dev := deviceAt(t, e, ip)
	e.tick(time.Minute)
	if err := e.svc.PatchDevice(e.ctx(), "op@example.test", dev, inventory.Patch{OS: ptr("FortiOS 7.4.5")}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		poll("FortiOS 7.4.6")
	}
	d, err := e.svc.Detail(e.ctx(), dev)
	if err != nil {
		t.Fatal(err)
	}
	if n := d.Asset.OSReplaced; n == nil || n.Entered != "FortiOS 7.4.5" || n.Source != "snmp" {
		t.Fatalf("OS note: %+v", n)
	}
	for _, l := range d.Asset.Software {
		if l.Replaced != nil {
			t.Fatalf("the line %s tells it again: %+v", l.Display, l.Replaced)
		}
	}
	if got := e.count(`SELECT count(*) FROM inv_replaced`); got != 1 {
		t.Fatalf("%d notes stored, want 1", got)
	}
	var carried *inventory.ReplacedEntry
	for _, m := range matchRows(t, e, dev) {
		if m.Replaced != nil {
			carried = m.Replaced
		}
	}
	if carried == nil || carried.Entered != "FortiOS 7.4.5" || carried.Source != "snmp" {
		t.Fatalf("matcher input: %+v, want the person's OS on the stated OS's line", carried)
	}
}

// A note goes after its 30 days and the two a late daily summary may count it, with who entered it; an ignored device's note is not
// counted by the summary.
func TestINV73_NotesArePrunedAndIgnoredDevicesNotCounted(t *testing.T) {
	t.Parallel()
	c := newLineCase(t)
	c.send(observe.Nmap, nil, ssh("9.6", "tcp/22"))
	c.setVersion("9.6p1")
	before := c.e.now
	c.send(observe.Nmap, nil, ssh("10.2", "tcp/22"))
	after := c.e.now.Add(time.Second)
	if err := c.e.svc.SetIgnored(c.e.ctx(), "op@example.test", c.dev(), true); err != nil {
		t.Fatal(err)
	}
	if n, _, err := c.e.svc.ReplacedSince(c.e.ctx(), before, after); err != nil || n != 0 {
		t.Fatalf("an ignored device's note: %d %v, want 0", n, err)
	}
	if err := c.e.svc.PruneAgentSoftware(c.e.ctx()); err != nil {
		t.Fatal(err)
	}
	if got := c.e.count(`SELECT count(*) FROM inv_replaced`); got != 1 {
		t.Fatalf("%d notes after a prune within their life, want 1", got)
	}
	c.e.tick(33 * 24 * time.Hour)
	if err := c.e.svc.PruneAgentSoftware(c.e.ctx()); err != nil {
		t.Fatal(err)
	}
	if got := c.e.count(`SELECT count(*) FROM inv_replaced`); got != 0 {
		t.Fatalf("%d notes after their life, want 0", got)
	}
}

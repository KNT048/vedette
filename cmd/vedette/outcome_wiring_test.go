package main

import (
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/outcome"
	"github.com/knt048/vedette/modules/inventory"
)

// A person's write that changes what findings reads of a device answers what came of it, through the real API, inventory, bus and
// findings: software a person says is not installed closes its findings and says which; a note changes nothing findings reads and
// says so; with findings off the write is saved and the outcome says nothing was matched. The outcome is read again later by any role
// that reads the device; a viewer may not write.
func TestWiringAPersonsWriteAnswersItsOutcome(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	s.kev("CVE-2026-1001", "Fortinet", "FortiOS")
	s.kev("CVE-2026-1002", "Fortinet", "FortiOS")
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.168.30.8")}
	if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.Hostname, Value: "fw-02", Source: observe.Nmap, Confidence: 0.6}}); err != nil {
		t.Fatal(err)
	}
	if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Nmap, nil, []observe.Software{
		{Display: "FortiOS", Vendor: "Fortinet", Product: "FortiOS", Version: "7.2.5", KevKeys: []string{"fortinet|fortios"}, Confidence: 0.9},
	}); err != nil {
		t.Fatal(err)
	}
	addrs, err := s.d.Inventory.AddressMap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := addrs["192.168.30.8"]
	if n := s.nf(id, ""); n != 2 {
		t.Fatalf("seed: %d findings", n)
	}
	m, _, err := s.d.Inventory.MatchInput(ctx, id)
	if err != nil || len(m.Software) != 1 {
		t.Fatalf("match input %+v %v", m, err)
	}
	path := "/inventory/devices/" + id + "/software/" + m.Software[0].ID

	if c, b := s.do("PATCH", path, "viewer", `{"not_installed":true}`); c != 403 {
		t.Fatalf("a viewer must not write: %d %v", c, b)
	}
	c, b := s.do("PATCH", path, "operator", `{"not_installed":true}`)
	if c != 200 || at(b, "outcome", "state") != "settled" || at(b, "outcome", "closed", "count") != 2.0 ||
		at(b, "outcome", "closed", "cves", 0) != "CVE-2026-1001" || at(b, "outcome", "closed", "cves", 1) != "CVE-2026-1002" {
		t.Fatalf("not installed: %d %v", c, at(b, "outcome"))
	}
	if at(b, "outcome", "other_changes") != false || at(b, "outcome", "devices", 0) != id || at(b, "outcome", "follow") != nil {
		t.Fatalf("outcome: %v", at(b, "outcome"))
	}
	since, _ := at(b, "outcome", "since").(string)

	// read later by a viewer: the same closings, from the history
	q := "/findings/outcome?device=" + url.QueryEscape(id) + "&since=" + url.QueryEscape(since)
	if c, b := s.do("GET", q, "viewer", ""); c != 200 || at(b, "state") != "settled" || at(b, "closed", "count") != 2.0 || at(b, "questions", "removed") != nil {
		t.Fatalf("GET outcome: %d %v", c, b)
	}
	// the person who wrote reads no other change: the rows of the software history are theirs; to another person they are not
	if _, b := s.do("GET", q, "operator", ""); at(b, "other_changes") != false {
		t.Fatalf("the writer's own change read as another's: %v", b)
	}
	if _, b := s.do("GET", q, "viewer", ""); at(b, "other_changes") != true {
		t.Fatalf("another person's change not told: %v", b)
	}
	if c, b := s.do("GET", "/findings/outcome?device=a-none&since="+url.QueryEscape(since), "viewer", ""); c != 404 {
		t.Fatalf("an unknown device: %d %v", c, b)
	}
	if c, b := s.do("GET", "/findings/outcome?device="+id+"&since=yesterday", "viewer", ""); c != 400 {
		t.Fatalf("since not a time: %d %v", c, b)
	}

	// a note: nothing findings reads, nothing matched, said in words
	c, b = s.do("PATCH", "/inventory/devices/"+id, "operator", `{"notes":"in the server room"}`)
	if c != 200 || at(b, "outcome", "state") != "settled" || at(b, "outcome", "unchanged_why") == nil || at(b, "outcome", "closed", "count") != 0.0 {
		t.Fatalf("notes: %d %v", c, at(b, "outcome"))
	}

	// findings off: the write is saved, the outcome says nothing was matched
	s.setFindings(false)
	c, b = s.do("DELETE", "/inventory/devices/"+id+"/software/"+correctionOf(t, s, id), "operator", "")
	if c != 200 || at(b, "outcome", "state") != "findings_off" {
		t.Fatalf("findings off: %d %v", c, b)
	}
	if ts, err := time.Parse(outcome.MillisLayout, since); err != nil || ts.IsZero() {
		t.Fatalf("since %q is not to the millisecond: %v", since, err)
	}
}

// correctionOf is the id of the device's software row that is a person's correction.
func correctionOf(t *testing.T, s *stack, id string) string {
	t.Helper()
	_, detail := s.do("GET", "/inventory/devices/"+id, "viewer", "")
	for _, sw := range at(detail, "asset", "software").([]any) {
		if at(sw, "correction") != nil {
			if cid, ok := at(sw, "id").(string); ok {
				return cid
			}
		}
	}
	t.Fatalf("no correction on %s: %v", id, detail)
	return ""
}

// A device merged into another that has the same CVE open: the merged device's finding folds into the kept one's, and the CVE is still
// open, so the outcome closes nothing (a CVE counts, not a row).
func TestWiringAMergeClosesNoCVEThatStaysOpen(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.kev("CVE-2026-1001", "Fortinet", "FortiOS")
	add := func(ip string) string {
		t.Helper()
		r, err := s.d.Inventory.AddDevice(t.Context(), "it@acme.example", inventory.AddInput{CatalogID: "fortigate", Version: "7.2.5", IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	a, b := add("192.168.30.11"), add("192.168.30.12")
	if s.nf(a, "CVE-2026-1001") != 1 || s.nf(b, "CVE-2026-1001") != 1 {
		t.Fatalf("seed: %d and %d findings", s.nf(a, ""), s.nf(b, ""))
	}
	c, body := s.do("POST", "/inventory/devices/"+a+"/merge", "admin", `{"from":["`+b+`"]}`)
	if c != 200 {
		t.Fatalf("merge: %d %v", c, body)
	}
	if at(body, "outcome", "closed", "count") != 0.0 || at(body, "outcome", "opened", "count") != 0.0 {
		t.Fatalf("merge outcome %v: the CVE is still open on the kept device", at(body, "outcome"))
	}
	if n := s.nf(a, "CVE-2026-1001"); n != 1 || s.count(`SELECT count(*) FROM fnd_finding WHERE cve = 'CVE-2026-1001' AND state = 'open'`) != 1 {
		t.Fatalf("the kept device has %d findings of the CVE: the merge did not fold them", n)
	}
}

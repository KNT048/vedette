package exposure

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// exposure.scan.written is written in the scan's own transaction: however much a scan finds (a firewall that answers on every port
// fills a list of maxContentRows, each row with its longest page title, server and certificate names), its event stays far below the
// event log's cap, so the scan's rows are always saved; the counts say how many there are in all.
func TestScanWrittenEventStaysSmallWithTheMostAScanCanOpen(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 4096)
	opened := make([]OpenedService, maxContentRows)
	fresh := make([]NewIssue, maxContentRows)
	for i := range opened {
		opened[i] = OpenedService{TargetID: "xt-" + long[:60], PortRow: PortRow{IP: "2001:db8::ffff:ffff:ffff:ffff", Port: i + 1, Service: long, Product: long,
			Ident: long, CertNames: []string{long, long, long}, Title: long, Server: long, Location: long}}
		fresh[i] = NewIssue{ID: fmt.Sprint("xi-", i, long[:50]), TargetID: "xt-" + long[:60], Again: "mitigated"}
	}
	counts := ScanCounts{NewServices: len(opened), NewIssues: len(fresh)}
	ev := scanWrittenEvent("xt-1", "run-1", "2026-12-04T10:00:00.000Z", true, counts, opened, fresh)
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 32<<10 {
		t.Fatalf("the event of %d new ports and %d new issues is %d bytes, want far below the 256 KiB cap", len(opened), len(fresh), len(raw))
	}
	if len(ev.Opened) != MaxEventRows || len(ev.NewIssues) != MaxEventRows || ev.Counts.NewServices != maxContentRows || ev.Opened[0].Port != 1 {
		t.Fatalf("lists %d and %d, counts %+v: want the first %d of each and the full counts", len(ev.Opened), len(ev.NewIssues), ev.Counts, MaxEventRows)
	}
	empty := scanWrittenEvent("xt-1", "run-1", "2026-12-04T10:00:00.000Z", false, ScanCounts{}, nil, nil)
	if empty.Opened == nil || empty.NewIssues == nil {
		t.Fatal("an empty list is [] in the event, not null")
	}
}

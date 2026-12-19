package findings

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/events"
)

// The hourly pass writes a device in two parts (upsertSplit): the backlog, then the recent exploited-list entries, each storing the
// questions of the whole match. A question about a CVE of the other part is keyed with that CVE's record stamp all the same, so the
// stored question names the record the research reads (and stores its reading under): a line read once is not due again until its
// record changes, and the pass's last write never turns every question back to "record unknown".

// splitQuillWorld is quillWorld on a service whose pass splits backlog from recent entries, with the quill CVE (on no exploited list:
// backlog) under record stamp "rec-1" and one recent exploited-list entry of a product the workstation does not run, so the recent
// write runs last and holds no entry of the quill CVE.
func splitQuillWorld(t *testing.T) (*env, *fakeChecker) {
	t.Helper()
	e, fc := quillWorld(t, "115.9.0")
	svc, err := NewService(ServiceConfig{DB: e.db, Audit: audit.New(func() time.Time { return *e.clock }), Publisher: e.pub, Inventory: e.inv, Feeds: e.feeds,
		Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return *e.clock }, Backlog: events.WithBaseline})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetChecker(fc)
	e.svc = svc
	e.feeds.vulns[0].Stamp = "rec-1"
	r := fc.records[cveQuill]
	r.Stamp = "rec-1"
	fc.records[cveQuill] = r
	e.feeds.vulns = append(e.feeds.vulns, Vuln{CVE: "CVE-2026-991002", Vendor: "Otherco", Product: "Gateway", NVDAnswered: true, Origin: RangeNVD,
		DateAdded: t0.Add(-48 * time.Hour), Affected: []Affected{{CPE: "cpe:2.3:a:otherco:gateway:-:*:*:*:*:*:*:*"}}})
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	return e, fc
}

// setQuillStamp moves the quill CVE's record to stamp, in the catalogue and in the record the research reads.
func setQuillStamp(e *env, fc *fakeChecker, stamp string) {
	e.feeds.vulns[0].Stamp = stamp
	fc.mu.Lock()
	r := fc.records[cveQuill]
	r.Stamp = stamp
	fc.records[cveQuill] = r
	fc.mu.Unlock()
}

func TestCheckKey_SplitPassKeysEveryQuestionWithItsRecord(t *testing.T) {
	t.Parallel()
	e, _ := splitQuillWorld(t)
	it := quillItem(t, e)
	if it.Question.Detail.Check == nil {
		t.Fatalf("the quill question has no check identity: %+v", it.Question)
	}
	if got, want := it.Question.Detail.Check.Record, recordHash("rec-1"); got != want {
		t.Fatalf("the stored question names record %s, want the record's own %s (the recent write keyed it with no record)", got, want)
	}
	// both writes of a pass key it alike, whatever part it is in: the same key as a single device's rematch gives
	before := it.Question.CheckKey
	if _, err := e.svc.OnMatchChanged(t.Context(), "pc-01"); err != nil {
		t.Fatal(err)
	}
	if after := quillItem(t, e).Question.CheckKey; after != before {
		t.Errorf("a device's rematch keyed the question %s, the pass %s: the keys flip between the two", after, before)
	}
}

// A line the research answered is not taken again by the worker while its record stands, even when the record's text moves without
// a new stamp; a new record makes it due once, and once read again it is not due.
func TestCheckKey_AnsweredLineIsDueOnlyOnANewRecord(t *testing.T) {
	t.Parallel()
	e, fc := splitQuillWorld(t)
	runCheck(t, e)
	if len(fc.sent) != 1 {
		t.Fatalf("%d AI calls, want the line read once", len(fc.sent))
	}
	if n := e.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cveQuill + `' AND record_hash = '` + recordHash("rec-1") + `'`); n != 1 {
		t.Fatalf("%d readings under the record's stamp, want 1", n)
	}
	// the next passes, with the record's text reworded but the same record (a source page's text that moved, a date, a counter)
	fc.mu.Lock()
	r := fc.records[cveQuill]
	r.Description = strings.Replace(r.Description, "layout engine", "layout engine (updated)", 1)
	fc.records[cveQuill] = r
	fc.mu.Unlock()
	for range 3 {
		e.advance(15 * time.Minute)
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if it := quillItem(t, e); it.Checkable() || it.Due {
			t.Fatalf("an answered line with the same record is due again: checkable %t due %t, question record %s, reading record %s",
				it.Checkable(), it.Due, it.Question.Detail.Check.Record, recordHash("rec-1"))
		}
		runCheck(t, e)
	}
	if len(fc.sent) != 1 {
		t.Fatalf("%d AI calls, want the answered line asked once", len(fc.sent))
	}
	// a new record: due once, read once, then settled again
	setQuillStamp(e, fc, "rec-2")
	e.advance(time.Hour)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if it := quillItem(t, e); !it.Checkable() {
		t.Fatalf("a new record did not make the answered line due: %+v", it.Question.Detail.Check)
	}
	runCheck(t, e)
	if len(fc.sent) != 2 {
		t.Fatalf("%d AI calls after the new record, want one more", len(fc.sent))
	}
	e.advance(15 * time.Minute)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if it := quillItem(t, e); it.Checkable() {
		t.Fatal("the line read on the new record is due again")
	}
	runCheck(t, e)
	if len(fc.sent) != 2 {
		t.Errorf("%d AI calls, want none after the new record was read", len(fc.sent))
	}
}

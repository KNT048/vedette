package findings

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// A person's "no" to a reading never leaves the box: sharing sends neither a reading the person rejected nor one their rejection covers
// (one rejection is enough: the same rule the match reads, for every version a device has on the line), also after a record re-read
// moved both to the new record, and a reading held back still moves the share position on.

// storeQuillReading stores st and the research behind it, as the research would.
func storeQuillReading(t *testing.T, e *env, st LineStatement) {
	t.Helper()
	ctx := t.Context()
	if err := e.db.Write(ctx, func(tx *sql.Tx) error {
		if err := storeStatement(ctx, tx, st); err != nil {
			return err
		}
		if st.Research != nil {
			return storeResearch(ctx, tx, st.Key, *st.Research)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// quillReadings is every reading of the Quillfeather CVE, newest first.
func quillReadings(t *testing.T, e *env) []LineStatement {
	t.Helper()
	sts, err := statementsOf(t.Context(), e.db.Reader(), []string{cveQuill})
	if err != nil {
		t.Fatal(err)
	}
	return sts
}

// quillRejected is quillShared (the box's research read "115 is fixed in 115.12" and shares it) plus a newer reading of the same line,
// record and page that says the same for the box's version (affected: 115.0 through 115.11), which a person rejects. The rejection covers
// the older reading for 115.9.0, so the box no longer trusts it: the finding it opened closes.
func quillRejected(t *testing.T) (e *env, fc *fakeChecker, shared, rejected LineStatement) {
	t.Helper()
	e, fc = quillShared(t)
	sts := quillReadings(t, e)
	if len(sts) != 1 || quillFindings(t, e) != 1 {
		t.Fatalf("%d readings, %d findings: want the shared reading and the finding it opened", len(sts), quillFindings(t, e))
	}
	shared = sts[0]
	rejected = shared
	rejected.Key = hashHex("quill-through-115.11")
	rejected.AskedAt = shared.AskedAt.Add(time.Second)
	rejected.Status, rejected.Introduced, rejected.FixedIn, rejected.Last = StatementAffected, "115.0", "", "115.11"
	rejected.Quote = "Quillfeather Mail 115.0 through 115.11 is affected."
	storeQuillReading(t, e, rejected)
	if err := e.svc.RejectProposal(t.Context(), rejected.Key, "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := quillFindings(t, e); n != 0 {
		t.Fatalf("%d findings: the rejection does not cover the older reading, the scenario proves nothing", n)
	}
	return e, fc, shared, rejected
}

// sharedKeys is the statement key of each reading SharedReadings gives claims of, from since (each once).
func sharedKeys(t *testing.T, e *env, since communityfeed.Mark, limit int) ([]string, communityfeed.Mark) {
	t.Helper()
	claims, marks, last, err := e.svc.SharedReadings(t.Context(), since, limit)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != len(marks) {
		t.Fatalf("%d claims, %d marks", len(claims), len(marks))
	}
	var keys []string
	for _, m := range marks {
		if len(keys) == 0 || keys[len(keys)-1] != m.Key {
			keys = append(keys, m.Key)
		}
	}
	return keys, last
}

// The reading a person rejected is never shared, and neither is an older reading of the same line that says the same for the box's
// version: the person's one "no" covers it (the match closed the finding it opened), so it never reaches other boxes either.
func TestCommunity_ARejectionKeepsEveryReadingItCoversOffTheFeed(t *testing.T) {
	t.Parallel()
	e, _, shared, rejected := quillRejected(t)
	keys, last := sharedKeys(t, e, communityfeed.Mark{}, 500)
	if len(keys) != 0 {
		t.Errorf("shared the readings %v: the person rejected %s and it covers %s", short(keys), short1(rejected.Key), short1(shared.Key))
	}
	// both were looked at: the next share starts after them, never at them again
	if want := (communityfeed.Mark{At: rejected.AskedAt, Key: rejected.Key}); last.Compare(want) != 0 {
		t.Errorf("share position %v, want the last reading looked at %v", last, want)
	}
}

// A record re-read keeps the rejected reading (its quote still on the page) and moves the reading its rejection covers with it to the new
// record, so the cover holds; the moved reading is on the record as it is now, yet still never shared.
func TestCommunity_ARecordReReadNeverSharesAReadingARejectionCovers(t *testing.T) {
	t.Parallel()
	e, fc, shared, rejected := quillRejected(t)
	fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSharedText + " " + rejected.Quote}} // both quotes still stand
	e.feeds.vulns[0].Stamp = "stamp-2"
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-2", quillModified.Add(time.Hour)
	fc.records[cveQuill] = rec
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runCheck(t, e)
	if len(fc.research) != 1 {
		t.Fatalf("%d researches: the re-read should keep the readings with no new research", len(fc.research))
	}
	for _, st := range quillReadings(t, e) {
		if st.RecordHash != recordHash("stamp-2") {
			t.Fatalf("reading %s stayed on the old record: the re-read did not move it", short1(st.Key))
		}
	}
	if n := quillFindings(t, e); n != 0 {
		t.Fatalf("%d findings after the re-read: the cover no longer holds for the match", n)
	}
	if keys, _ := sharedKeys(t, e, communityfeed.Mark{}, 500); len(keys) != 0 {
		t.Errorf("shared %v after the record re-read: %s is covered by the rejection of %s", short(keys), short1(shared.Key), short1(rejected.Key))
	}
}

// A reading held back is looked at once: the position moves past it, one reading at a time, and a newer reading of the line that says
// the opposite for the version (no rejection covers it) is shared after it.
func TestCommunity_AReadingHeldBackStillMovesTheSharePosition(t *testing.T) {
	t.Parallel()
	e, _, shared, rejected := quillRejected(t)
	other := shared
	other.Key = hashHex("quill-fixed-in-115.5")
	other.AskedAt = rejected.AskedAt.Add(time.Second)
	other.FixedIn, other.Quote = "115.5", "Quillfeather Mail 115 is fixed in Quillfeather Mail 115.5."
	storeQuillReading(t, e, other)
	var got []string
	var at communityfeed.Mark
	for range 5 {
		keys, last := sharedKeys(t, e, at, 1)
		if last.Compare(at) == 0 {
			break
		}
		if last.Compare(at) < 0 {
			t.Fatalf("the position moved back from %v to %v", at, last)
		}
		got, at = append(got, keys...), last
	}
	if len(got) != 1 || got[0] != other.Key {
		t.Errorf("shared %v one reading at a time, want only %s (the reading no rejection covers)", short(got), short1(other.Key))
	}
	if want := (communityfeed.Mark{At: other.AskedAt, Key: other.Key}); at.Compare(want) != 0 {
		t.Errorf("the position ended at %v, want %v", at, want)
	}
}

// A reading held back stays behind the position even if the person's "no" no longer stood (no screen takes a rejection back today):
// sharing moves on and never goes back over what it looked at; a new research of the line is a new reading, shared on its own.
func TestCommunity_AHeldBackReadingIsNotSentLater(t *testing.T) {
	t.Parallel()
	e, _, shared, rejected := quillRejected(t)
	_, last := sharedKeys(t, e, communityfeed.Mark{}, 500)
	e.exec(`UPDATE fnd_line_statement SET rejected_by = NULL, rejected_at = NULL WHERE statement_key = '` + rejected.Key + `'`)
	if keys, _ := sharedKeys(t, e, last, 500); len(keys) != 0 {
		t.Errorf("shared %v from the position past them", short(keys))
	}
	// the rule reads the readings as they are, nothing is stored per reading: from the start both would go now
	if keys, _ := sharedKeys(t, e, communityfeed.Mark{}, 500); len(keys) != 2 {
		t.Errorf("shared %v from the start with no rejection, want %s and %s", short(keys), short1(shared.Key), short1(rejected.Key))
	}
}

func short1(k string) string { return k[:min(8, len(k))] }

func short(keys []string) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = short1(k)
	}
	return out
}

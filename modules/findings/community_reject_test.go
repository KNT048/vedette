package findings

import (
	"database/sql"
	"slices"
	"strings"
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

// sharedKeys is the statement key of each reading SharedReadings gives claims of, from since (each once), once the hold has passed
// (shareRun).
func sharedKeys(t *testing.T, e *env, since communityfeed.Mark, limit int) ([]string, communityfeed.Mark) {
	t.Helper()
	claims, marks, last, err := shareRun(t, e, since, limit)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != len(marks) {
		t.Fatalf("%d claims, %d marks", len(claims), len(marks))
	}
	return readingKeys(marks), last
}

// readingKeys is the statement key of each reading of marks, each once, in their order.
func readingKeys(marks []communityfeed.Mark) []string {
	var keys []string
	for _, m := range marks {
		if len(keys) == 0 || keys[len(keys)-1] != m.Key {
			keys = append(keys, m.Key)
		}
	}
	return keys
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

// line128Reading is a reading of the 128 line of the product (no device on it) whose research kept the product's claims cs: what its
// sources state for every release train, the 115 train among them.
func line128Reading(t *testing.T, e *env, shared LineStatement, after time.Time, cs []ResearchClaim) LineStatement {
	t.Helper()
	r := *shared.Research
	r.Detail.Claims = cs
	other := shared
	other.Key = hashHex("quill-128")
	other.Line, other.StatedLine = "128", ""
	other.AskedAt = after.Add(time.Second)
	other.Status, other.Introduced, other.FixedIn, other.Last = StatementFixed, "", "128.4", ""
	other.Quote = "Quillfeather Mail 128 is fixed in Quillfeather Mail 128.4."
	other.Research = &r
	storeQuillReading(t, e, other)
	return other
}

// The fact the person said no to ("115.0 through 115.11 is affected") does not leave in the product claims of another research of the
// product (a device on the 128 line), which keeps what its sources state for every train: the same fact is never sent, whoever read it.
func TestCommunity_ARejectedFactNeverLeavesInAnotherResearchsProductClaims(t *testing.T) {
	t.Parallel()
	e, _, shared, rejected := quillRejected(t)
	scheme, _ := wireBounds(shared.Product)
	other := line128Reading(t, e, shared, rejected.AskedAt, []ResearchClaim{{Status: communityfeed.StatusAffected, Scope: communityfeed.ScopeRange,
		Scheme: scheme, Introduced: "115.0", LastAffected: "115.11", URL: quillSA, Quote: rejected.Quote, QuoteCheck: QuoteTool}})
	claims, marks, _, err := shareRun(t, e, communityfeed.Mark{}, 500)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range claims {
		t.Logf("shared %s %s %s/%s/%s from %s: %q", c.Status, c.Scope, c.Introduced, c.Fixed, c.LastAffected, short1(marks[i].Key), c.Quote)
		if c.Introduced == "115.0" && c.LastAffected == "115.11" || c.Fixed == "115.12" {
			t.Errorf("the fact the person rejected (%s) left the box in the claims of %s", short1(rejected.Key), short1(marks[i].Key))
		}
	}
	if len(claims) != 1 || claims[0].Fixed != "128.4" || marks[0].Key != other.Key {
		t.Errorf("shared %d claims, want the 128 reading's own claim alone", len(claims))
	}
}

// A product claim that says what the person said no to for a version a device has is not sent, also when written with other bounds
// ("115.0 before 115.12" for "115.0 through 115.11", affected at 115.9.0), and the default of its page goes with it; a claim of
// another train of the same page is sent.
func TestCommunity_AProductClaimSayingWhatAPersonRejectedForTheirVersionIsNotSent(t *testing.T) {
	t.Parallel()
	e, _, shared, rejected := quillRejected(t)
	scheme, _ := wireBounds(shared.Product)
	rc := func(status, scope, intro, fixed, quote string) ResearchClaim {
		return ResearchClaim{Status: status, Scope: scope, Scheme: scheme, Introduced: intro, Fixed: fixed, URL: quillSA, Quote: quote, QuoteCheck: QuoteTool}
	}
	line128Reading(t, e, shared, rejected.AskedAt, []ResearchClaim{
		rc(communityfeed.StatusAffected, communityfeed.ScopeRange, "115.0", "115.12", "Quillfeather Mail 115.0 up to 115.12 is affected."),
		rc(communityfeed.StatusAffected, communityfeed.ScopeRange, "140", "140.17", "Quillfeather Mail 140 is fixed in Quillfeather Mail 140.17."),
		rc(communityfeed.StatusUnaffected, communityfeed.ScopeDefault, "", "", "Versions not listed are not affected."),
	})
	claims, _, _, err := shareRun(t, e, communityfeed.Mark{}, 500)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range claims {
		got = append(got, c.Scope+" "+c.Introduced+"/"+c.Fixed+"/"+c.LastAffected)
	}
	want := []string{"range 128/128.4/", "range 140/140.17/"}
	if !slices.Equal(got, want) {
		t.Errorf("shared %v, want %v (the 115 range says 115.9.0 is affected, the page's default goes with it)", got, want)
	}
}

// The devices leave before the next share run (their questions and findings go with them): no version is on the line to decide the
// cover, and the older reading the person's rejection covered is still held back (a rejection that could cover it stands).
func TestCommunity_ALineNoDeviceIsLeftOnStillHoldsBackTheCoveredReading(t *testing.T) {
	t.Parallel()
	e, _, shared, _ := quillRejected(t)
	e.exec(`DELETE FROM fnd_question`)
	e.exec(`DELETE FROM fnd_finding`)
	if keys, _ := sharedKeys(t, e, communityfeed.Mark{}, 500); len(keys) != 0 {
		t.Errorf("shared %v with no device on the line: %s is the reading the rejection covered", short(keys), short1(shared.Key))
	}
}

// A range claim is read for a version as a box reads it: affected inside an affected range, not affected inside an unaffected range or
// past an affected range's fix on the version's own train, else nothing (another train, a default).
func TestCommunity_AClaimIsReadForAVersionAsABoxReadsIt(t *testing.T) {
	t.Parallel()
	c := func(status, scope, intro, fixed, last, quote string) communityfeed.Claim {
		return communityfeed.Claim{Fact: communityfeed.Fact{Scheme: communityfeed.SchemeDotted, Status: status, Scope: scope, Introduced: intro, Fixed: fixed,
			LastAffected: last}, Quote: quote}
	}
	fix := c(communityfeed.StatusAffected, communityfeed.ScopeRange, "115", "115.12", "", "Quillfeather Mail 115 is fixed in Quillfeather Mail 115.12.")
	for _, tc := range []struct {
		name, version string
		claim         communityfeed.Claim
		want          string
	}{
		{"inside an affected range", "115.9.0", fix, VerdictAffected},
		{"past its fix on the train", "115.13.0", fix, VerdictNotAffected},
		{"another train", "128.2", fix, ""},
		{"inside an unaffected range", "115.13.0", c(communityfeed.StatusUnaffected, communityfeed.ScopeRange, "115.12", "", "115.20", "Quillfeather Mail 115.12 through 115.20 is not affected."), VerdictNotAffected},
		{"inside a last affected bound", "115.11", c(communityfeed.StatusAffected, communityfeed.ScopeRange, "0", "", "115.11", "Quillfeather Mail through 115.11 is affected."), VerdictAffected},
		{"a default", "115.9.0", c(communityfeed.StatusAffected, communityfeed.ScopeDefault, "", "", "", "Every other version is affected."), ""},
	} {
		line, _, _ := strings.Cut(tc.version, ".")
		id := CheckID{Product: "quillfeather|mail", Line: line, Version: tc.version}
		if got := claimSays(tc.claim, id); got != tc.want {
			t.Errorf("%s: %q at %s, want %q", tc.name, got, tc.version, tc.want)
		}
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

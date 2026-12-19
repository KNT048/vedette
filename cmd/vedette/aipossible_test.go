package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

// readProvider answers every reading call "unsure" for item 0 and keeps what it was sent.
type readProvider struct {
	mu   sync.Mutex
	reqs []provider.Request
}

func (p *readProvider) Complete(_ context.Context, req provider.Request) (provider.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, req)
	text := `{"verdict":"unsure","confidence":"low","basis":"stated","fixed_in":"","line":"","introduced":"","last_affected":"","url":"","quote":"","reason":"No range.","trap":""}`
	return provider.Response{Text: text, Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopEnd}, nil
}

// The reading's errors through the binary's checker: a hook that stops one call's text is that item's refusal (the check goes on with
// the next item and the automatic reading leaves it for a day), not a stop of the whole check; a CERT/CC reference page whose text
// carries the institute's phone number is read; the reading switched off still stops the check.
func TestPossibleChecker_ARefusedCallIsTheItemsAlone(t *testing.T) {
	ctx := t.Context()
	svc, _ := researchService(t)
	c := possibleChecker{ai: svc}
	page := "Vulnerability Note VU#644655: Widget 3.4 is affected.\n\nCarnegie Mellon University\n\nPittsburgh, PA 15213-2612\n\n412-268-5800"
	req := findings.ResearchRequest{CVE: "CVE-2099-72003", Description: "A flaw in Widget.", Digest: "CVE-2099-72003\nDescription: A flaw in Widget.",
		Item:  findings.ProposeItem{Vendor: "acme", Product: "Widget", Version: "3.4.1", Line: "3.4"},
		Pages: []findings.FetchedPage{{URL: "https://www.kb.cert.org/vuls/id/644655", Status: "ok", Text: page}}}
	if ans, err := c.Research(ctx, findings.SystemUser, asking(req)); err != nil || ans.Verdict.Status != "unsure" || len(ans.Steps) != 1 {
		t.Fatalf("the CERT/CC page was not read: %+v %v", ans, err)
	}

	refused := req
	refused.Item = findings.ProposeItem{Vendor: "acme", Product: "Widget 079201234567", Version: "3.4.1", Line: "3.4"}
	_, err := c.Research(ctx, findings.SystemUser, asking(refused))
	var item *findings.ItemRefused
	if !errors.As(err, &item) || !strings.Contains(item.Reason, "hook") {
		t.Fatalf("a call a hook stopped: %#v, want the item refused (the ai module's ledger keeps its wait)", err)
	}
	if _, err := c.Research(ctx, findings.SystemUser, asking(req)); err != nil {
		t.Fatalf("the call after a refused one: %v", err)
	}

	if _, err := svc.SetConfig(ctx, "test", ai.Settings{Tier: ai.TierMed, MonthlyBudget: 6000000, RedactPII: true, AutoReadOff: true}); err != nil {
		t.Fatal(err)
	}
	var stop *findings.CheckStop
	if _, err := c.Research(ctx, findings.SystemUser, asking(req)); !errors.As(err, &stop) {
		t.Fatalf("the reading switched off: %#v, want the check stopped", err)
	}
	// the run's own time is up (its context ended while it waited for its pace): the run stops, the item is not held as failed
	if _, err := svc.SetConfig(ctx, "test", ai.Settings{Tier: ai.TierMed, MonthlyBudget: 6000000, RedactPII: true}); err != nil {
		t.Fatal(err)
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.Research(done, findings.SystemUser, asking(req)); !errors.As(err, &stop) {
		t.Fatalf("a call after the run's time was up: %#v, want the check stopped", err)
	}
}

// askN numbers the research questions of the tests: every call is a new question.
var askN atomic.Int64

// asking is r as a new research question (the automatic research names its question: the ai module asks it once).
func asking(r findings.ResearchRequest) findings.ResearchRequest {
	n := strconv.FormatInt(askN.Add(1), 10)
	r.Ask = &findings.AskQuery{Item: "line-" + n, Print: "print-" + n, Have: true}
	return r
}

// researchService is an ai module whose research job answers through rp, which keeps what it was sent.
func researchService(t *testing.T) (*ai.Service, *readProvider) {
	t.Helper()
	ctx := t.Context()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "ai", FS: ai.Migrations})
	sec, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	rp := &readProvider{}
	svc, err := ai.New(ctx, ai.Config{DB: db, Secrets: sec, Audit: audit.New(time.Now), Log: slog.New(slog.DiscardHandler),
		Factory: func(ai.Profile) (provider.Provider, error) { return rp, nil }, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	p, err := svc.AddProfile(ctx, "test", ai.ProfileInput{Name: "Local", Kind: "openai-compatible", APIStyle: provider.StyleOpenAI, BaseURL: "http://10.0.0.5:11434/v1",
		Model: "m", Location: ai.LocationInternal, MonthlyBudget: 600000})
	if err != nil {
		t.Fatal(err)
	}
	asg := svc.Assignments()
	asg.Jobs[string(ai.JobResearchCVEs)] = ai.SlotView{Primary: &p.ID}
	if _, err := svc.SetAssignments(ctx, "test", asg); err != nil {
		t.Fatal(err)
	}
	return svc, rp
}

// The facts findings builds reach the AI through the binary's checker as a block of their own beside the digest, cleaned on the way: bidi
// controls and zero-width characters never reach the provider; a request without facts sends no facts block.
func TestPossibleChecker_TheResearchFactsReachTheProviderCleaned(t *testing.T) {
	svc, rp := researchService(t)
	c := possibleChecker{ai: svc}
	const (
		fact  = "Release line: acme widget 3.4 was first released on 2014-03-18 (endoflife.date)."
		label = `source="facts: dates the appliance holds`
	)
	req := findings.ResearchRequest{CVE: "CVE-2099-72003", Description: "A flaw in Widget.", Digest: "CVE-2099-72003\nDescription: A flaw in Widget.",
		Item:  findings.ProposeItem{Vendor: "acme", Product: "Widget", Version: "3.4.1", Line: "3.4"},
		Facts: fact + "\nExploited: the CVE is on CISA's Known Exploited Vulnerabilities catalog. CISA's required action: Apply\u202e updates\u200b now."}
	sent := func(r findings.ResearchRequest) string {
		rp.mu.Lock()
		n := len(rp.reqs)
		rp.mu.Unlock()
		if _, err := c.Research(t.Context(), findings.SystemUser, asking(r)); err != nil {
			t.Fatal(err)
		}
		rp.mu.Lock()
		defer rp.mu.Unlock()
		if len(rp.reqs) == n {
			t.Fatal("nothing was sent")
		}
		return rp.reqs[n].Messages[0].Text
	}
	with := sent(req)
	_, block, ok := strings.Cut(with, label)
	block, _, _ = strings.Cut(block, "<<<END-DATA")
	if !ok || !strings.Contains(block, fact) || !strings.Contains(block, "CISA's required action: Apply updates now.") {
		t.Errorf("the facts block is missing or not as findings wrote it: %q", with)
	}
	_, digest, _ := strings.Cut(with, `source="digest: what the appliance read"`)
	if digest, _, _ = strings.Cut(digest, "<<<END-DATA"); strings.Contains(digest, "Release line") {
		t.Errorf("a fact is in the digest block: %q", digest)
	}
	for _, never := range []string{"\u202e", "\u200b"} {
		if strings.Contains(with, never) {
			t.Errorf("%q reached the provider", never)
		}
	}
	req.Facts = ""
	if without := sent(req); strings.Contains(without, label) {
		t.Error("a request without facts sent a facts block")
	}
}

// How each error of a call of a background run (the reading of advisories, the identification of software) is sorted: refusals of the
// call are its items' alone and the run goes on, the AI unavailable, a budget or the fuse stops the run, the rest is the call's failure
// for a later run.
func TestAICallError_SortsRefusalsStopsAndFailures(t *testing.T) {
	t.Parallel()
	refused, systemic, stop, other := "refused", "refused, counted in the streak", "stop", "other"
	for _, tc := range []struct {
		err  error
		want string
	}{
		{apierr.New(http.StatusConflict, "blocked_by_hook", "a hook stopped it"), refused},
		// the hooks could not finish in time: they decided nothing, so the call is a failure (an hour, counted in the streak)
		{apierr.New(http.StatusConflict, "blocked_by_hook", "could not be checked in time").With("retry_after", 60), other},
		{apierr.New(http.StatusBadGateway, "ai_bad_format", "bad format"), systemic},
		{apierr.New(http.StatusBadGateway, "ai_cut_off", "cut off"), systemic},
		{apierr.New(http.StatusConflict, "ai_unavailable", "no profile"), stop},
		{apierr.New(http.StatusTooManyRequests, "budget_reached", "used up"), stop},
		{apierr.New(http.StatusTooManyRequests, "rate_limited", "fuse"), stop},
		{apierr.New(http.StatusBadGateway, "unreachable", "no route"), stop},
		{apierr.New(http.StatusBadGateway, "provider_error", "HTTP 500"), other},
		{apierr.New(http.StatusGatewayTimeout, "ai_timeout", "slow"), other},
		{errors.New("plain"), other},
		// a safety limit that stopped one call's input, or a question the ai module's ledger does not let the box ask again, is that
		// line's: the run goes on with the next one
		{apierr.New(http.StatusConflict, "run_limit", "this run used its limit"), refused},
		{apierr.New(http.StatusTooManyRequests, "repeat_limit", "the same input too often today"), refused},
		{apierr.New(http.StatusConflict, "already_asked", "asked before"), refused},
	} {
		got := aiCallError(t.Context(), tc.err)
		var r *findings.ItemRefused
		var s *findings.CheckStop
		kind := other
		switch {
		case errors.As(got, &r) && r.Systemic:
			kind = systemic
		case errors.As(got, &r):
			kind = refused
		case errors.As(got, &s):
			kind = stop
		}
		if kind != tc.want {
			t.Errorf("%v: %s, want %s", tc.err, kind, tc.want)
		}
	}
}

// Each affected row of the record reaches the reading as a person reads it: the product, the edition or system its CPE pins, the
// versions, the fixed release when it differs from the range's end, and who wrote the row.
func TestRecordRowText_EveryProductsRowAsAPersonReadsIt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		r    feeds.BriefRange
		want string
	}{
		{feeds.BriefRange{Range: feeds.Range{Origin: "nvd", Vendor: "quillfeather", Product: "browser", CPE: "cpe:2.3:a:quillfeather:browser:*:*:*:*:esr:*:*:*"},
			Versions: "from 115.1.0 before 115.42.0"}, "quillfeather browser (edition esr): affected from 115.1.0 before 115.42.0 [nvd]"},
		{feeds.BriefRange{Range: feeds.Range{Origin: "cna", Vendor: "Quillfeather", Product: "Mail", Fixed: "140.17.2", EndExcl: "140.17"},
			Versions: "from 140.0 before 140.17"}, "Quillfeather Mail: affected from 140.0 before 140.17, fixed in 140.17.2 [cna]"},
		{feeds.BriefRange{Range: feeds.Range{Origin: "nvd", Vendor: "quillfeather", Product: "mail", CPE: "cpe:2.3:a:quillfeather:mail:*:*:*:*:*:macos:x64:*"},
			Versions: "every version"}, "quillfeather mail (hardware x64, on macos): affected every version [nvd]"},
	} {
		if got := recordRowText(tc.r, nil); got != tc.want {
			t.Errorf("%q, want %q", got, tc.want)
		}
	}
}

// A row whose CPE writes "-" (no value: CPE 2.3's NA) for an edition, system or hardware that another row of the same product names
// is about the build of none of those values, and its text says so ("edition not esr"): read as "no edition named", it would seem to
// speak for every build. A "-" no other row of the product names a value for, and every other product's rows, are as before.
func TestRecordRows_ANoValueBesideNamedValuesIsNotThoseBuilds(t *testing.T) {
	t.Parallel()
	row := func(vendor, product, cpe, versions string) feeds.BriefRange {
		return feeds.BriefRange{Range: feeds.Range{Origin: "nvd", Vendor: vendor, Product: product, CPE: cpe}, Versions: versions}
	}
	got := recordRows([]feeds.BriefRange{
		row("quillfeather", "mail", "cpe:2.3:a:quillfeather:mail:*:*:*:*:-:*:*:*", "before 157.0"),
		row("quillfeather", "mail", "cpe:2.3:a:quillfeather:mail:*:*:*:*:esr:*:*:*", "from 140.0 before 140.17.0"),
		row("quillfeather", "mail", "cpe:2.3:a:quillfeather:mail:*:*:*:*:lts:*:*:*", "from 150.0 before 150.2.0"),
		row("quillfeather", "browser", "cpe:2.3:a:quillfeather:browser:*:*:*:*:-:*:*:*", "before 157.0"),
		row("quillfeather", "sync", "cpe:2.3:a:quillfeather:sync:*:*:*:*:*:-:*:*", "before 3.0"),
		row("quillfeather", "sync", "cpe:2.3:a:quillfeather:sync:*:*:*:*:*:macos:*:*", "before 3.1"),
	})
	want := []findings.RecordRow{
		{Vendor: "quillfeather", Product: "mail", NotEditions: []string{"esr", "lts"}, Text: "quillfeather mail (edition not esr or lts): affected before 157.0 [nvd]"},
		{Vendor: "quillfeather", Product: "mail", Edition: "esr", Text: "quillfeather mail (edition esr): affected from 140.0 before 140.17.0 [nvd]"},
		{Vendor: "quillfeather", Product: "mail", Edition: "lts", Text: "quillfeather mail (edition lts): affected from 150.0 before 150.2.0 [nvd]"},
		{Vendor: "quillfeather", Product: "browser", Text: "quillfeather browser: affected before 157.0 [nvd]"},
		{Vendor: "quillfeather", Product: "sync", Text: "quillfeather sync (not on macos): affected before 3.0 [nvd]"},
		{Vendor: "quillfeather", Product: "sync", Text: "quillfeather sync (on macos): affected before 3.1 [nvd]"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d rows, want %d", len(got), len(want))
	}
	for i := range want {
		if g, w := got[i], want[i]; g.Vendor != w.Vendor || g.Product != w.Product || g.Edition != w.Edition || g.Text != w.Text ||
			strings.Join(g.NotEditions, ",") != strings.Join(w.NotEditions, ",") {
			t.Errorf("row %d: %+v, want %+v", i, g, w)
		}
	}
}

// The binary's record door says what the older-build group of the possible list relies on: whether the CVE record itself was read (a
// record never read, only NVD's copy, cannot say the vendor gave nothing, so its CVE stays in the main list) and whether the reporting
// window keeps the CVE for an exploitation signal (an exploited signal not on any list, an old public exploit not counting).
func TestPossibleCheckerRecord_ReadAndKept(t *testing.T) {
	s := newStack(t)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	c := possibleChecker{feeds: fs.Store()}
	const cve = "CVE-2019-90111"
	s.exec(`INSERT INTO feeds_cve (cve, published, description, updated_at) VALUES (?, '2019-03-01T00:00:00.000Z', 'Acme Desk 3.0.4 contains a flaw.', '2026-11-20T00:00:00.000Z')`, cve)
	signal := func(kind, source, first string) {
		s.exec(`INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies) VALUES (?, ?, ?, ?, ?, ?, 1)`,
			cve, kind, source, first, "2026-11-20T00:00:00.000Z", "2026-11-20T00:00:00.000Z")
	}
	signal("public_exploit", "exploit-db", "2019-03-04T00:00:00.000Z") // the third party's old exploit: not a reason the window keeps it
	rec, err := c.Record(ctx, cve)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Read || rec.Kept {
		t.Errorf("only NVD's copy, an old public exploit: read %v, kept %v; want neither", rec.Read, rec.Kept)
	}
	s.exec(`UPDATE feeds_cve SET record_at = '2026-11-20T00:00:00.000Z' WHERE cve = ?`, cve)
	signal("exploited", "msrc", "2026-11-10T00:00:00.000Z") // a vendor says it is exploited, on no list
	if rec, err = c.Record(ctx, cve); err != nil {
		t.Fatal(err)
	}
	if !rec.Read || !rec.Kept {
		t.Errorf("record read, a vendor's exploited signal: read %v, kept %v; want both", rec.Read, rec.Kept)
	}
}

// A research step carries the addresses fetch_page refused (not in the data for the job) to findings, which keeps them with the run.
func TestResearchStepKeepsTheRefusedAddresses(t *testing.T) {
	st := researchStepOf(ai.ResearchStep{Layer: "quick", Web: "box", Pages: []string{"https://example.com/sa"}, Refused: []string{"https://example.com/collect?q=Widget-4.1.3"}})
	if len(st.Refused) != 1 || st.Refused[0] != "https://example.com/collect?q=Widget-4.1.3" || st.Web != "box" || len(st.Pages) != 1 {
		t.Fatalf("step %+v", st)
	}
}

// The lists read the record of every possible CVE at each call, so the door keeps its answers; a pull of the record's feed brings the
// new reading at the next call.
func TestPossibleCheckerRecord_KeptUntilAPull(t *testing.T) {
	s := newStack(t)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	kept := possibleChecker{feeds: fs.Store(), records: &recordCache{}}
	plain := possibleChecker{feeds: fs.Store()}
	const cve = "CVE-2019-90112"
	s.exec(`INSERT INTO feeds_cve (cve, published, description, updated_at) VALUES (?, '2019-03-01T00:00:00.000Z', 'Acme Desk 3.0.4 contains a flaw.', '2026-11-20T00:00:00.000Z')`, cve)
	read := func(c possibleChecker) findings.CVERecordText {
		t.Helper()
		r, err := c.Record(ctx, cve)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if got, want := read(kept), read(plain); !reflect.DeepEqual(got, want) {
		t.Fatalf("kept answer %+v, catalogue %+v", got, want)
	}
	s.exec(`UPDATE feeds_cve SET record_at = '2026-11-20T00:00:00.000Z' WHERE cve = ?`, cve)
	s.exec(`UPDATE feeds_source SET last_fetch = '2026-11-20T00:00:01.000Z' WHERE id = 'cve-org'`) // the pull that read the record
	if r := read(kept); !r.Read {
		t.Errorf("after the record's pull the kept answer still says the record was never read: %+v", r)
	}
}

// A research is compared with the CVE record's own dateUpdated: NVD's lastModified (which moves for NVD-only reasons) is not it, and a
// CVE whose record was never read has none.
func TestPossibleCheckerRecord_ModifiedIsTheRecordsDateUpdated(t *testing.T) {
	s := newStack(t)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	c := possibleChecker{feeds: fs.Store()}
	const cve = "CVE-2019-90113"
	s.exec(`INSERT INTO feeds_cve (cve, published, modified, description, updated_at) VALUES (?, '2019-03-01T00:00:00.000Z', '2026-11-25T00:00:00.000Z', 'Acme Desk 3.0.4 contains a flaw.', '2026-11-25T00:00:00.000Z')`, cve)
	rec, err := c.Record(ctx, cve)
	if err != nil || !rec.Modified.IsZero() {
		t.Fatalf("only NVD's copy: modified %v %v, want zero", rec.Modified, err)
	}
	s.exec(`UPDATE feeds_cve SET record_at = '2026-11-26T00:00:00.000Z', record_updated = '2026-11-20T08:59:00.000Z' WHERE cve = ?`, cve)
	if rec, err = c.Record(ctx, cve); err != nil || !rec.Modified.Equal(time.Date(2026, 11, 20, 8, 59, 0, 0, time.UTC)) {
		t.Fatalf("record read: modified %v %v, want its dateUpdated", rec.Modified, err)
	}
	// A dateUpdated more than a day ahead of the clock is not trusted: read as unknown.
	s.exec(`UPDATE feeds_cve SET record_updated = ? WHERE cve = ?`, time.Now().UTC().Add(72*time.Hour).Format("2006-01-02T15:04:05.000Z"), cve)
	if rec, err = c.Record(ctx, cve); err != nil || !rec.Modified.IsZero() {
		t.Fatalf("record dated in the future: modified %v %v, want zero", rec.Modified, err)
	}
}

// A stop that says when the AI can be asked again (the hour's research share) carries that time to the research worker, which rests
// that long instead of its usual rest.
func TestAICallError_AStopKeepsItsRetryTime(t *testing.T) {
	t.Parallel()
	var s *findings.CheckStop
	hour := fmt.Errorf("%w: %w", ai.ErrResearchHour, apierr.New(http.StatusTooManyRequests, "rate_limited", "the hour's share").With("retry_after", 600))
	if err := aiCallError(t.Context(), hour); !errors.As(err, &s) || s.RetryAfter != 10*time.Minute {
		t.Fatalf("%#v, want a stop with a retry time of 10 minutes", err)
	}
	// the loop fuse also says when its minute ends: the worker still takes its whole rest after it
	fuse := apierr.New(http.StatusTooManyRequests, "rate_limited", "fuse").With("retry_after", 40)
	if err := aiCallError(t.Context(), fuse); !errors.As(err, &s) || s.RetryAfter != 0 {
		t.Fatalf("%#v, want a stop with no retry time", err)
	}
	if err := aiCallError(t.Context(), apierr.New(http.StatusConflict, "ai_unavailable", "no profile")); !errors.As(err, &s) || s.RetryAfter != 0 {
		t.Fatalf("%#v, want a stop with no retry time", err)
	}
	// the job held after its provider refused before any answer: the worker rests as long as the hold
	held := fmt.Errorf("%w: %w", ai.ErrAskHeld, apierr.New(http.StatusTooManyRequests, "rate_limited", "held").With("retry_after", 900))
	if err := aiCallError(t.Context(), held); !errors.As(err, &s) || s.RetryAfter != 15*time.Minute {
		t.Fatalf("%#v, want a stop with a retry time of 15 minutes", err)
	}
}

// Records (the lists' older-build group reads several hundred at once) gives each CVE what Record gives it: a read record kept for a
// signal, a record never read, a CVE the catalogue does not hold, one asked twice; cold and from the kept answers alike.
func TestPossibleCheckerRecords_EachIsItsRecord(t *testing.T) {
	s := newStack(t)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	const read, nvdOnly, absent = "CVE-2019-90121", "CVE-2019-90122", "CVE-2019-90129"
	for _, cve := range []string{read, nvdOnly} {
		s.exec(`INSERT INTO feeds_cve (cve, published, description, updated_at) VALUES (?, '2019-03-01T00:00:00.000Z', 'Acme Desk 3.0.4 contains a flaw.', '2026-11-20T00:00:00.000Z')`, cve)
	}
	s.exec(`UPDATE feeds_cve SET record_at = '2026-11-20T00:00:00.000Z', record_updated = '2026-11-19T00:00:00.000Z' WHERE cve = ?`, read)
	s.exec(`INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies) VALUES (?, 'exploited', 'msrc', '2026-11-10T00:00:00.000Z', '2026-11-20T00:00:00.000Z', '2026-11-20T00:00:00.000Z', 1)`, read)
	asked := []string{read, nvdOnly, absent, read}
	plain := possibleChecker{feeds: fs.Store()}
	want := map[string]findings.CVERecordText{}
	for _, cve := range asked {
		r, err := plain.Record(ctx, cve)
		if err != nil {
			t.Fatal(err)
		}
		want[cve] = r
	}
	if !want[read].Read || !want[read].Kept || want[nvdOnly].Read || !reflect.DeepEqual(want[absent], findings.CVERecordText{}) {
		t.Fatalf("the fixture did not give the three kinds of record: %+v", want)
	}
	kept := possibleChecker{feeds: fs.Store(), records: &recordCache{}}
	for _, c := range []struct {
		name string
		c    possibleChecker
	}{{"no kept answers", plain}, {"cold", kept}, {"from the kept answers", kept}} {
		got, err := c.c.Records(ctx, asked)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: Records %+v\nRecord one by one %+v", c.name, got, want)
		}
	}
}

// The binary's doors report the identifications' pending calls, and the reading's budget leaves them those reads: with one read a day
// and one identification call pending, the reading and the research are held while the identifications may still ask.
func TestPossibleChecker_BudgetLeavesThePendingIdentificationsTheirReads(t *testing.T) {
	ctx := t.Context()
	svc, _ := researchService(t)
	asg := svc.Assignments()
	asg.Jobs[string(ai.JobExplainFinding)] = asg.Jobs[string(ai.JobResearchCVEs)]
	if _, err := svc.SetAssignments(ctx, "test", asg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetConfig(ctx, "test", ai.Settings{Tier: ai.TierMed, MonthlyBudget: 6000000, RedactPII: true, DailyReads: 1}); err != nil {
		t.Fatal(err)
	}
	c := possibleChecker{ai: svc}
	if b := c.Budget(ctx); b.Reached || b.IdentifyReached {
		t.Fatalf("budget %+v: nothing pending, nothing held", b)
	}
	softwareIdentifier{ai: svc}.ReportPending(1)
	if b := c.Budget(ctx); !b.Reached || b.IdentifyReached {
		t.Errorf("budget %+v: the one read is held for the pending identification", b)
	}
	if _, ask := (deviceReader{ai: svc}).State(ctx); !ask {
		t.Error("the reading of device texts may not ask while the identifications' read is held for them")
	}
	softwareIdentifier{ai: svc}.ReportPending(0)
	deviceReader{ai: svc}.ReportPending(1)
	if b := c.Budget(ctx); !b.Reached || b.IdentifyReached {
		t.Errorf("budget %+v: the devices' pending call holds the read too", b)
	}
	deviceReader{ai: svc}.ReportPending(0)
	if b := c.Budget(ctx); b.Reached {
		t.Errorf("budget %+v: nothing pending, the read is the reading's again", b)
	}
}

// The first-match check reads from the budget when today's reads come back and whether all of them or only the identifications'
// share are used; this month's budget gives no time (findings says no time then); the provider's hold of explain-finding is passed on.
func TestReadBudgetOf_TellsTheFirstMatchCheckWhyAndUntilWhen(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 12, 21, 17, 0, 0, 0, time.UTC)
	held := day.Add(-time.Hour)
	for name, c := range map[string]struct {
		st           ai.AutoRead
		reached, all bool
		back         time.Time
	}{
		"reads left":              {ai.AutoRead{Auto: true, Left: 5, IdentifyLeft: 2, OtherLeft: 3, NextDay: day}, false, false, time.Time{}},
		"share used":              {ai.AutoRead{Auto: true, Left: 5, IdentifyLeft: 0, OtherLeft: 5, NextDay: day}, true, false, day},
		"every read used":         {ai.AutoRead{Auto: true, Left: 0, NextDay: day}, true, true, day},
		"month's budget, no time": {ai.AutoRead{Auto: true, Left: 0, Paused: true, NextDay: day}, true, false, time.Time{}},
	} {
		b := readBudgetOf(c.st, false, time.Time{}, held)
		if b.IdentifyReached != c.reached || b.DailyUsed != c.all || !b.IdentifyBack.Equal(c.back) || !b.IdentifyHeld.Equal(held) {
			t.Errorf("%s: %+v, want reached %v, all used %v, back %v, held %v", name, b, c.reached, c.all, c.back, held)
		}
	}
}

// A call refused because today's reads ran out reaches findings as a stop whose names stay pending, and the inventory as
// ErrReadsUsedUp; the AI switched off is a stop that holds nothing.
func TestAIDoors_TodaysReadsUsedUpIsTheOnlyStopThatKeepsWorkPending(t *testing.T) {
	ctx := t.Context()
	svc, _ := researchService(t)
	asg := svc.Assignments()
	asg.Jobs[string(ai.JobExplainFinding)] = asg.Jobs[string(ai.JobResearchCVEs)]
	if _, err := svc.SetAssignments(ctx, "test", asg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetConfig(ctx, "test", ai.Settings{Tier: ai.TierMed, MonthlyBudget: 6000000, RedactPII: true, DailyReads: 1}); err != nil {
		t.Fatal(err)
	}
	ident := softwareIdentifier{ai: svc}
	// the automatic paths name their questions (findings identify, inventory askTexts): the test's calls do as they do
	req := findings.IdentifyRequest{Items: []findings.IdentifyItem{{Index: 1, Publisher: "Acme", Name: "Widget Studio", Version: "3.2.1",
		Candidates: []findings.IdentifyCandidate{{ID: "c1", Title: "acme widget studio", Product: "acme:widget_studio", CVEs: 1}},
		Ask:        &findings.AskQuery{Item: "acme\x1fwidget studio", Print: "if1", Have: true}}}}
	_, _ = ident.Identify(ctx, findings.SystemUser, req) // the one read of the day, answered or not
	var stop *findings.CheckStop
	if _, err := ident.Identify(ctx, findings.SystemUser, req); !errors.As(err, &stop) || !stop.DailyReads {
		t.Errorf("past today's reads: %#v, want a stop that keeps the names pending", err)
	}
	items := []inventory.TextAsk{{Index: 1, Kind: "mdns", Text: "ty=Brother DCP-T720DW", Ask: &inventory.AskQuery{Item: "text-1", Print: "dt1", Have: true}}}
	if _, err := (deviceReader{ai: svc}).Read(ctx, items); !errors.Is(err, inventory.ErrReadsUsedUp) {
		t.Errorf("past today's reads: %v, want the inventory's ErrReadsUsedUp", err)
	}
	if _, err := svc.SetConfig(ctx, "test", ai.Settings{Tier: ai.TierMed, MonthlyBudget: 6000000, RedactPII: true, DailyReads: 1, AutoReadOff: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := ident.Identify(ctx, findings.SystemUser, req); !errors.As(err, &stop) || stop.DailyReads {
		t.Errorf("the automatic reading off: %#v, want a stop that holds nothing", err)
	}
	if _, err := (deviceReader{ai: svc}).Read(ctx, items); err == nil || errors.Is(err, inventory.ErrReadsUsedUp) {
		t.Errorf("the automatic reading off: %v, want a stop that is not today's reads", err)
	}
}

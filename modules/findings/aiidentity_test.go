package findings

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// fakeIdentifier is the binary's adapter over feeds and the ai module, for the identification: a fixed catalogue, and the AI's
// answer per item given by choose (by the line's display name and its candidates).
type fakeIdentifier struct {
	products []CatalogueName
	choose   func(it IdentifyItem) (choice, reason string)
	family   bool  // the AI answers that the program is only a part of the chosen product's family
	failing  int   // the next calls that fail (a bad answer, a provider error), after reaching the provider
	err      error // every call stops with it (a budget, no profile)
	private  []string
	examples map[string]string // ExampleCVE's answer by "kind:vendor:product"
	sent     []IdentifyRequest
	reports  []int       // every ReportPending, in order
	asks     *fakeLedger // the ai module's ledger the calls go through (nil: none)
}

func (f *fakeIdentifier) ReportPending(calls int) { f.reports = append(f.reports, calls) }

func (f *fakeIdentifier) Products(context.Context) ([]CatalogueName, error) { return f.products, nil }

func (f *fakeIdentifier) PrivateNames(context.Context) ([]string, error) { return f.private, nil }

func (f *fakeIdentifier) ExampleCVE(_ context.Context, kind, vendor, product string) (string, error) {
	return f.examples[kind+":"+vendor+":"+product], nil
}

func (f *fakeIdentifier) Identify(_ context.Context, actor string, req IdentifyRequest) (ans IdentifyAnswer, err error) {
	if f.asks != nil {
		for _, it := range req.Items {
			if err := f.asks.ask(AskKindSoftware, it.Ask, actor != SystemUser); err != nil {
				return IdentifyAnswer{}, err
			}
		}
		defer func() {
			for _, it := range req.Items {
				f.asks.settleIn(AskKindSoftware, it.Ask, err, len(req.Items))
			}
		}()
	}
	f.sent = append(f.sent, req)
	if f.err != nil {
		return IdentifyAnswer{}, f.err
	}
	if f.failing > 0 {
		f.failing--
		return IdentifyAnswer{}, &ItemRefused{Reason: "The AI answered, but not in the format Vedette needs.", Systemic: true}
	}
	ans = IdentifyAnswer{Model: "test-model", ActivityID: "act-1"}
	for _, it := range req.Items {
		c, r := f.choose(it)
		m := MatchExact
		if f.family {
			m = MatchFamily
		}
		ans.Choices = append(ans.Choices, IdentifyChoice{Index: it.Index, Choice: c, Match: m, Reason: r})
	}
	return ans, nil
}

// asked is every item the AI was asked about, by display name.
func (f *fakeIdentifier) asked() []string {
	var out []string
	for _, r := range f.sent {
		for _, it := range r.Items {
			out = append(out, it.Name)
		}
	}
	return out
}

// pick chooses the candidate whose catalogue names are product ("acme:widget_studio"), else none.
func choose(product string) func(IdentifyItem) (string, string) {
	return func(it IdentifyItem) (string, string) {
		for _, c := range it.Candidates {
			if c.Product == product {
				return c.ID, "The publisher and name are this product's."
			}
		}
		return ChoiceNone, "No candidate is this software."
	}
}

const (
	cveWidgetIn  = "CVE-2026-90001" // Widget Studio before 3.3.0: 3.2.1 is inside
	cveWidgetOut = "CVE-2026-90002" // Widget Studio before 3.0.0: 3.2.1 is outside
)

// identityWorld is two Windows PCs that run the same program no standard data names (no CPE, no catalogue alias, no CVE record that
// writes its names): "Widget Studio Player 3.2.1 (x64)" of "Acme Software, Inc.", whose catalogue product is acme:widget_studio, plus a
// program no catalogue names at all. The catalogue holds two CVEs of acme:widget_studio, one the version is inside and one it is past.
func identityWorld(t *testing.T) (*env, *fakeChecker, *fakeIdentifier) {
	t.Helper()
	e := newEnv(t)
	e.feeds.vulns = []Vuln{
		{CVE: cveWidgetIn, NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(0, -2, 0), Affected: []Affected{uncAff("cpe:2.3:a:acme:widget_studio:*:*:*:*:*:*:*:*", "3.3.0")}},
		{CVE: cveWidgetOut, NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(0, -2, 0), Affected: []Affected{uncAff("cpe:2.3:a:acme:widget_studio:*:*:*:*:*:*:*:*", "3.0.0")}},
	}
	pc := func(id string) Asset {
		return Asset{ID: id, Name: id, OS: "Microsoft Windows 11 Pro 10.0.26100.4061", Software: []Software{
			{ID: "sw-" + id + "-widget", Display: "Widget Studio Player 3.2.1 (x64)", Vendor: "Acme Software, Inc.", Product: "Widget Studio Player 3.2.1 (x64)", Version: "3.2.1", Source: "agent"},
			{ID: "sw-" + id + "-orbital", Display: "Zyxo Orbital Notes", Vendor: "Zyxo Labs", Product: "Zyxo Orbital Notes", Version: "2.0.1", Source: "agent"},
		}}
	}
	e.inv.assets, e.inv.match = map[string]AssetView{}, map[string]Asset{}
	for _, id := range []string{"pc-01", "pc-02"} {
		e.inv.assets[id] = AssetView{ID: id, Name: id, Hostname: ptr(id), IP: "192.0.2.10", Kind: "workstation", Approved: true}
		e.inv.match[id] = pc(id)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	fc := &fakeChecker{budget: ReadBudget{Auto: true}, asks: newFakeLedger(e.svc.now)}
	e.svc.SetChecker(fc)
	fi := &fakeIdentifier{asks: fc.asks,
		products: []CatalogueName{
			{Vendor: "acme", Product: "widget_studio", CVEs: 2},
			{Vendor: "acme", Product: "widget_cloud", CVEs: 4},
			{Vendor: "otherco", Product: "studio", CVEs: 9},
			{Vendor: "acme", Product: "widget_studio", Record: true, CVEs: 1}, // the record key of the same product: one candidate
		},
		choose:  choose("acme:widget_studio"),
		private: []string{"pc-01", "pc-02"},
	}
	e.svc.SetIdentifier(fi)
	return e, fc, fi
}

// runIdentify runs one identification of what the last pass left unidentified to its end, in the test's goroutine.
func runIdentify(t *testing.T, e *env) int {
	t.Helper()
	asks, devices := e.svc.covers.unlinked()
	n, err := e.svc.identify(t.Context(), asks, devices)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func widgetFindings(t *testing.T, e *env, cve string) int {
	t.Helper()
	return e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cve + `' AND state = 'open' AND detected = 1`)
}

func identityLines(t *testing.T, e *env) map[string]int {
	t.Helper()
	c, ok, err := e.svc.Coverage(t.Context())
	if err != nil || !ok {
		t.Fatalf("coverage: %v %v", ok, err)
	}
	out := map[string]int{}
	for _, m := range c.Identity {
		out[m.Method] = m.Lines
	}
	return out
}

// One AI answer per name serves every device: the product it chose opens a finding on both PCs for the CVE whose range holds the
// version, labelled with the identification; the CVE the version is past gives nothing (no finding, no question); the coverage counts
// the lines as identified by AI. A name no catalogue product shares a word with is never sent. Nothing but the line's publisher, name
// and version and the candidates goes out.
func TestAIIdentity_AChoiceOpensALabelledFindingOnEveryDevice(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Fatalf("%d findings before any identification", n)
	}
	if got := identityLines(t, e); got[IdentityNone] != 4 || got[IdentityAI] != 0 {
		t.Fatalf("identity before: %v, want 4 lines none", got)
	}
	if n := runIdentify(t, e); n != 1 {
		t.Fatalf("%d names identified, want 1", n)
	}
	if asked := fi.asked(); len(asked) != 1 || asked[0] != "Widget Studio Player 3.2.1 (x64)" || len(fi.sent) != 1 {
		t.Fatalf("asked %v in %d calls: want the widget once for both devices, never the program no catalogue names", asked, len(fi.sent))
	}
	it := fi.sent[0].Items[0]
	if it.Publisher != "Acme Software, Inc." || it.Version != "3.2.1" || len(it.Candidates) != 3 || it.Candidates[0].Product != "acme:widget_studio" {
		t.Errorf("item sent %+v: want publisher, name, version and 3 candidates, the same name first", it)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 2 {
		t.Fatalf("%d open findings of %s, want one per PC", n, cveWidgetIn)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND verified = 'no' AND json_extract(evidence, '$.summary') LIKE
		'%the AI identified it as acme widget studio%'`); n != 2 {
		t.Errorf("%d of the findings not confirmed: the agent states the version, not that the CVE is about this software (suspected)", n)
	}
	if n := widgetFindings(t, e, cveWidgetOut) + e.count(`SELECT count(*) FROM fnd_question WHERE cve = '`+cveWidgetOut+`'`); n != 0 {
		t.Errorf("%d findings or questions of the CVE the version is past: the AI's identity decides nothing but a finding", n)
	}
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = ?`, cveWidgetIn).Scan(&id); err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.View(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	got := v.JSON().Identity
	if got == nil || got.Method != IdentityAI || got.Title != "acme widget studio" || got.Reason == "" || got.Model != "test-model" {
		t.Errorf("view identity %+v: want the AI's identification with its title, reason and model", got)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil { // the next pass keeps it and counts it
		t.Fatal(err)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 2 {
		t.Errorf("%d open findings after the next pass, want 2", n)
	}
	if got := identityLines(t, e); got[IdentityAI] != 2 || got[IdentityNone] != 2 {
		t.Errorf("identity after: %v, want 2 lines ai and the other program's 2 none", got)
	}
}

// A choice the AI was not offered is ignored: no product is stored, nothing opens, and the same candidates are not asked again.
func TestAIIdentity_AChoiceNotOfferedIsIgnored(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	fi.choose = func(IdentifyItem) (string, string) { return "c99", "It is the widget." }
	if n := runIdentify(t, e); n != 0 {
		t.Fatalf("%d names identified from a choice not offered", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity WHERE choice = 'product'`); n != 0 {
		t.Errorf("%d products stored from a choice not offered", n)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Errorf("%d findings from a choice not offered", n)
	}
	runIdentify(t, e)
	if len(fi.sent) != 1 {
		t.Errorf("asked %d times: the same candidates were asked again", len(fi.sent))
	}
}

// None and unsure decide nothing: no finding, the line stays none in the coverage, and the answer stands: a new candidate in the
// catalogue and the answer's age ask nothing (a person's rejection of a product, or a new name, is a new input).
func TestAIIdentity_NoneOrUnsureDecidesNothing(t *testing.T) {
	t.Parallel()
	for _, choice := range []string{ChoiceNone, ChoiceUnsure} {
		t.Run(choice, func(t *testing.T) {
			t.Parallel()
			e, _, fi := identityWorld(t)
			fi.choose = func(IdentifyItem) (string, string) { return choice, "Cannot tell from the name." }
			runIdentify(t, e)
			if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
				t.Errorf("%d findings after %s", n, choice)
			}
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := identityLines(t, e); got[IdentityNone] != 4 {
				t.Errorf("identity %v: want every line none", got)
			}
			runIdentify(t, e)
			if len(fi.sent) != 1 {
				t.Errorf("asked %d times with the same candidates", len(fi.sent))
			}
			// the catalogue moving (a new candidate in the top 5) and the answer's age ask nothing: the answer stands for the name
			fi.products = append(fi.products, CatalogueName{Vendor: "acme", Product: "widget_studio_pro", CVEs: 1})
			for _, wait := range []time.Duration{0, 8 * 24 * time.Hour, 31 * 24 * time.Hour} {
				e.advance(wait)
				runIdentify(t, e)
				if len(fi.sent) != 1 {
					t.Fatalf("asked %d times after %v: an answer of %s is asked once", len(fi.sent), wait, choice)
				}
			}
		})
	}
}

// A person's "Not this product" wins over the AI: the finding closes on every device at once, the rejection is stored for the name and
// audited, and the product is never offered for that name again (the AI may be asked again about the rest).
func TestAIIdentity_APersonsCorrectionWins(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	runIdentify(t, e)
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = ?`, cveWidgetIn).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RejectIdentity(t.Context(), id, "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Errorf("%d findings still open after Not this product, want 0 on every device", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity WHERE kind = 'rejected' AND vendor = 'acme' AND product = 'widget_studio' AND by = 'ana@example.com'`); n != 1 {
		t.Error("the rejection is not stored for the name")
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.ai_identity_rejected' AND target = '` + id + `'`); n != 1 {
		t.Error("the rejection is not audited")
	}
	runIdentify(t, e) // the AI is asked again, without the rejected product
	if len(fi.sent) != 2 {
		t.Fatalf("asked %d times, want once more without the rejected product", len(fi.sent))
	}
	for _, c := range fi.sent[1].Items[0].Candidates {
		if c.Product == "acme:widget_studio" {
			t.Error("the product a person rejected was offered again")
		}
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Errorf("%d findings reopened after the rejection", n)
	}
	if err := e.svc.RejectIdentity(t.Context(), id, "ana@example.com"); err != nil { // a second click changes nothing
		t.Errorf("a second rejection: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.ai_identity_rejected'`); n != 1 {
		t.Errorf("%d audit rows after a second rejection, want 1", n)
	}
}

// A pass reads every device first and comes to some of them minutes later. A device matched by itself meanwhile, for a product that was
// chosen, taken away or said to be wrong, is not matched from that older reading: nothing the newer match did is undone.
func TestReconcile_APassNeverPutsAnOlderReadingOverANewerMatch(t *testing.T) {
	t.Parallel()
	stored := func(t *testing.T, e *env) (out string) { // every finding, without its times
		t.Helper()
		var cols string
		q := `SELECT group_concat('quote(' || name || ')', '||'' ''||') FROM pragma_table_info('fnd_finding') WHERE name NOT GLOB '*_at'`
		if err := e.db.Reader().QueryRowContext(t.Context(), q).Scan(&cols); err != nil {
			t.Fatal(err)
		}
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT ifnull(group_concat(x, char(10)), '') FROM (SELECT `+cols+` AS x FROM fnd_finding ORDER BY id)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	forget := func(t *testing.T, e *env) { // the answer goes
		e.exec(`DELETE FROM fnd_identity`)
		e.svc.idCache.drop()
		for _, id := range []string{"pc-01", "pc-02"} {
			if _, err := e.svc.OnMatchChanged(t.Context(), id); err != nil {
				t.Error(err)
			}
		}
	}
	for _, c := range []struct {
		name          string
		before        bool // the program is identified, and its findings open, before the pass
		meanwhile     func(t *testing.T, e *env, finding string)
		open          int
		byPerson, ids int // findings a person handled, lines identified by the AI
	}{
		{"a person says it is not the product", true, func(t *testing.T, e *env, finding string) {
			if err := e.svc.RejectIdentity(t.Context(), finding, "ana@example.com"); err != nil {
				t.Error(err)
			}
		}, 0, 2, 0},
		{"the product is taken away", true, func(t *testing.T, e *env, _ string) { forget(t, e) }, 2, 0, 0}, // open until something proves them wrong
		{"the program is identified", false, func(t *testing.T, e *env, _ string) { runIdentify(t, e) }, 2, 0, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, _, _ := identityWorld(t)
			finding := ""
			if c.before {
				runIdentify(t, e)
				if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = ?`, cveWidgetIn).Scan(&finding); err != nil {
					t.Fatal(err)
				}
			}
			events, had, was := `SELECT count(*) FROM fnd_finding_event`, -1, ""
			e.feeds.onMatchSet = func() { // the pass has read every device
				e.feeds.onMatchSet = nil
				c.meanwhile(t, e, finding)
				had, was = e.count(events), stored(t, e)
			}
			res, err := e.svc.Reconcile(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if now := stored(t, e); res.Created+res.Closed+res.Reopened != 0 || e.count(events) != had || now != was {
				t.Errorf("the pass changed findings the newer match had settled: %+v, %d events more\nwas\n%s\nnow\n%s", res, e.count(events)-had, was, now)
			}
			if n := widgetFindings(t, e, cveWidgetIn); n != c.open {
				t.Errorf("%d findings open, want %d", n, c.open)
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'handled' AND resolved_by = 'ana@example.com'`); n != c.byPerson {
				t.Errorf("%d findings handled by the person, want %d", n, c.byPerson)
			}
			if n := identityLines(t, e)[IdentityAI]; n != c.ids {
				t.Errorf("%d lines identified by the AI, want %d", n, c.ids)
			}
		})
	}
}

// A person's "Not this product" counts at once, also for the match of a device under way, which read the product: it opens no finding
// on a product a person just said the software is not.
func TestMatch_APersonsNotThisProductIsAChangeOfTheDeviceBeingMatched(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	pub, name, _ := IdentityKey(e.inv.match["pc-01"].Software[0])
	if err := e.svc.storeIdentities(t.Context(), []identityRow{{Publisher: pub, Name: name, Kind: "ai", Choice: ChoiceProduct, Fit: MatchExact, Vendor: "acme",
		Product: "widget_studio", Title: "acme widget studio", Model: "test-model", By: SystemUser, At: e.svc.now()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.OnMatchChanged(t.Context(), "pc-01"); err != nil { // the other PC waits for the pass
		t.Fatal(err)
	}
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = ?`, cveWidgetIn).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	ended := make(chan error, 1)
	e.svc.cfg.HaveSince = func(ctx context.Context) (map[string]Have, error) { // read before a match is computed
		if e.svc.matches.busy([]string{"pc-02"}) { // the pass is at pc-02
			once.Do(func() {
				stored, was := make(chan struct{}), e.svc.idCache.dropped
				e.svc.idCache.dropped = func(names map[string]bool) { was(names); close(stored) }
				go func() { ended <- e.svc.RejectIdentity(ctx, id, "ana@example.com") }() // its match of pc-02 waits for the pass's
				<-stored
			})
		}
		return map[string]Have{}, nil
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'pc-02'`); n != 0 {
		t.Errorf("%d findings opened on the product a person had said it is not", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'pc-01' AND state = 'handled' AND resolved_by = 'ana@example.com'`); n != 1 {
		t.Errorf("%d findings handled by the person, want 1", n)
	}
}

// The findings a person's "Not this product" closes are closed by that person, on every device: the finding's history and the Handled
// list name them, not Vedette, and the close is not left out of the Handled list as Vedette's own correction of its match.
func TestAIIdentity_NotThisProductIsThePersonsClose(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	runIdentify(t, e)
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = ?`, cveWidgetIn).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RejectIdentity(t.Context(), id, "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND state = 'handled' AND resolved_by = 'ana@example.com'`); n != 2 {
		t.Errorf("%d findings closed by the person, want 2 (every device)", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding_event ev JOIN fnd_finding f ON f.id = ev.finding_id WHERE f.cve = '` + cveWidgetIn +
		`' AND ev.kind = 'handled' AND ev.actor = 'ana@example.com'`); n != 2 {
		t.Errorf("%d history events of the close name the person, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding_event ev JOIN fnd_finding f ON f.id = ev.finding_id WHERE f.cve = '` + cveWidgetIn +
		`' AND ev.kind = 'handled' AND ev.actor = '` + SystemUser + `'`); n != 0 {
		t.Errorf("%d history events say Vedette closed what the person rejected", n)
	}
	// a later pass, and the AI asked again, change nothing about it: the product is never offered again and nothing reopens
	e.advance(2 * time.Hour)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runIdentify(t, e)
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND state = 'handled' AND resolved_by = 'ana@example.com'`); n != 2 {
		t.Errorf("after a later pass, %d findings closed by the person, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND state <> 'handled'`); n != 0 {
		t.Errorf("after a later pass, %d findings reopened on the rejected product", n)
	}
}

// The identification runs only while the automatic run is on and today's reads are not used up, and a budget reached in the middle
// stops it: what was stored stays, nothing else is stored.
func TestAIIdentity_Budget(t *testing.T) {
	t.Parallel()
	e, fc, fi := identityWorld(t)
	fc.budget = ReadBudget{Auto: true, IdentifyReached: true}
	if e.svc.AutoIdentify(t.Context()) {
		t.Error("the identification started with today's reads used up")
	}
	fc.budget = ReadBudget{Auto: false}
	if e.svc.AutoIdentify(t.Context()) {
		t.Error("the identification started with the automatic run switched off")
	}
	fc.budget = ReadBudget{Auto: true}
	fi.err = &CheckStop{Reason: "Today's automatic AI reads are used up."}
	if n := runIdentify(t, e); n != 0 || len(fi.sent) != 1 {
		t.Errorf("identified %d in %d calls: want the run stopped at the first call", n, len(fi.sent))
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity`); n != 0 {
		t.Errorf("%d rows stored from a call the budget stopped", n)
	}
}

// Each run reports the calls its names due need, before it asks and again after; a call refused because today's reads ran out leaves
// them pending, an AI that cannot run (unavailable, unreachable, the fuse, the run's time up) leaves none, so a lasting failure never
// holds the other jobs' reads; a run held by the budget before it starts leaves the last report as it was, and nothing to identify
// reports none.
func TestAIIdentity_ReportsPendingCalls(t *testing.T) {
	t.Parallel()
	e, fc, fi := identityWorld(t)
	fi.err = &CheckStop{Reason: "No AI model can explain findings now."}
	runIdentify(t, e)
	if len(fi.sent) != 1 || !slices.Equal(fi.reports, []int{1, 0}) {
		t.Errorf("calls %d, reports %v: an AI that cannot run holds no read", len(fi.sent), fi.reports)
	}
	fi.err, fi.reports = &CheckStop{Reason: "Today's automatic AI reads are used up.", DailyReads: true}, nil
	runIdentify(t, e)
	if len(fi.sent) != 2 || !slices.Equal(fi.reports, []int{1, 1}) {
		t.Errorf("calls %d, reports %v: the call refused for today's reads leaves its names pending", len(fi.sent), fi.reports)
	}
	fc.budget = ReadBudget{Auto: true, IdentifyReached: true}
	if e.svc.AutoIdentify(t.Context()) || !slices.Equal(fi.reports, []int{1, 1}) {
		t.Errorf("reports %v: a run the budget holds before it starts changes no report", fi.reports)
	}
	fi.err, fi.reports = nil, nil
	runIdentify(t, e)
	if !slices.Equal(fi.reports, []int{1, 0}) {
		t.Errorf("reports %v: once answered, nothing is pending", fi.reports)
	}
	fi.reports = nil
	runIdentify(t, e)
	if !slices.Equal(fi.reports, []int{0}) {
		t.Errorf("reports %v: nothing due reports none", fi.reports)
	}
}

// A backlog larger than a run asks reports at most one run's calls: the reserve slides along with the runs, never more than the
// identification can use before its next report.
func TestAIIdentity_ABigBacklogReportsOneRunsCalls(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	syl := []string{"ka", "lo", "mi", "nu", "pe", "ra", "si", "to", "vu", "we", "zo"}
	pc := e.inv.match["pc-01"]
	for i := range 110 {
		name := "Widget Helper " + syl[i/11] + syl[i%11] + "x"
		pc.Software = append(pc.Software, Software{ID: fmt.Sprintf("sw-pc-01-h%d", i), Display: name, Vendor: "Acme Software, Inc.", Product: name,
			Version: "1.0", Source: "agent"})
	}
	e.inv.match["pc-01"] = pc
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runIdentify(t, e)
	perRun := identityAutoMax / identityBatch
	if len(fi.sent) != perRun || len(fi.reports) != 2 || fi.reports[0] != perRun || fi.reports[1] < 1 || fi.reports[1] > perRun {
		t.Errorf("calls %d, reports %v: want %d calls and no report above them, the names past the run still pending", len(fi.sent), fi.reports, perRun)
	}
}

// The identification is held by its own share of the day only: the reads of the other jobs used up (they leave the identifications'
// pending calls) do not stop it.
func TestAIIdentity_RunsWhileOnlyTheOtherJobsReadsAreUsedUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e, fc, fi := identityWorld(t)
		fc.budget = ReadBudget{Auto: true, Reached: true}
		if !e.svc.AutoIdentify(t.Context()) {
			t.Fatal("the identification did not start while its own share was left")
		}
		synctest.Wait()
		if len(fi.sent) != 1 || !slices.Equal(fi.reports, []int{1, 0}) {
			t.Errorf("calls %d, reports %v: want the one call made and nothing left", len(fi.sent), fi.reports)
		}
	})
}

// Without an AI the line stays unlinked and is counted as identity none: nothing runs, nothing is sent.
func TestAIIdentity_NoAIIsCountedNone(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	e.svc.SetChecker(nil)
	if e.svc.AutoIdentify(t.Context()) {
		t.Error("the identification started with no AI")
	}
	if len(fi.sent) != 0 {
		t.Error("something was sent with no AI")
	}
	if got := identityLines(t, e); got[IdentityNone] != 4 || got[IdentityAI] != 0 {
		t.Errorf("identity %v: want every line none", got)
	}
}

// A line with a product the AI chose is compared only with the entries that name it, by the chosen product or by its own names: not with
// every entry of the catalogue.
func TestAIIdentity_AnUnrelatedEntryDoesNotReadTheLine(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro", Software: []Software{{ID: "s-1", Display: "Widget Studio Player", Vendor: "Acme", Product: "Widget Studio Player",
		Version: "3.2.1", Source: "agent", CPE: "cpe:2.3:a:acme:suite:3.2.1:*:*:*:*:*:*:*",
		AIProduct: &AIProduct{Vendor: "acme", Product: "widget_studio", Title: "Acme Widget Studio", Publisher: "acme", Name: "widget studio"}}}}
	entry := func(cve, product string) Vuln {
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Published: t0, Affected: []Affected{uncAff("cpe:2.3:a:"+product+":*:*:*:*:*:*:*:*", "3.3.0")}}
	}
	vulns := []Vuln{entry(cveWidgetIn, "acme:widget_studio"), entry(cveWidgetOut, "acme:suite"), entry("CVE-2026-90003", "other:thing")}
	d := newDevMatch(a, vulns, t0)
	row := slices.IndexFunc(d.sws, func(s Software) bool { return s.ID == "s-1" })
	for i, want := range []bool{true, true, false} {
		all := d.speakRows(vulns[i])
		if got := all || d.speakAt[row] == d.speakGen; got != want {
			t.Errorf("%s reads the line: %v, want %v", vulns[i].CVE, got, want)
		}
	}
}

// The AI's identity only opens (the matcher's guard): a version outside the chosen product's ranges proves nothing, so an existing
// finding of that CVE on the line is not closed by a proof from it, and no question comes of it.
func TestAIIdentity_ANoOnTheAIsIdentityProvesNothing(t *testing.T) {
	t.Parallel()
	sw := Software{ID: "s-1", Display: "Widget Studio Player 3.2.1 (x64)", Vendor: "Acme Software, Inc.", Product: "Widget Studio Player 3.2.1 (x64)", Version: "3.2.1", Source: "agent",
		AIProduct: &AIProduct{Vendor: "acme", Product: "widget_studio", Title: "Acme Widget Studio", Publisher: "acme", Name: "widget studio"}}
	a := Asset{ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro", Software: []Software{sw}}
	vulns := []Vuln{
		{CVE: cveWidgetIn, NVDAnswered: true, Origin: RangeNVD, Published: t0, Affected: []Affected{uncAff("cpe:2.3:a:acme:widget_studio:*:*:*:*:*:*:*:*", "3.3.0")}},
		{CVE: cveWidgetOut, NVDAnswered: true, Origin: RangeNVD, Published: t0, Affected: []Affected{uncAff("cpe:2.3:a:acme:widget_studio:*:*:*:*:*:*:*:*", "3.0.0")}},
		uncVuln("CVE-2026-90003", "Acme", "Widget Studio", t0, uncAff("cpe:2.3:a:acme:widget_studio:*:*:*:*:*:*:*:*", "3.0.0")),
	}
	res := MatchAsset(a, vulns, map[string]bool{cveWidgetOut: true, "CVE-2026-90003": true}, t0)
	if len(res.New) != 1 || res.New[0].CVE != cveWidgetIn || res.New[0].Evidence.Identity == nil || res.New[0].Evidence.Identity.Title != "Acme Widget Studio" {
		t.Fatalf("new %+v: want the CVE inside the range, labelled with the AI's identity", res.New)
	}
	if len(res.NotAffected) != 0 || len(res.Asked) != 0 || len(res.NeedVersion) != 0 {
		t.Errorf("not affected %d, asked %d, need version %d: the AI's identity proves nothing and asks nothing", len(res.NotAffected), len(res.Asked), len(res.NeedVersion))
	}
	sw.AIProduct = nil // the line's own names reach none of them
	a.Software = []Software{sw}
	if res := MatchAsset(a, vulns, nil, t0); len(res.New) != 0 {
		t.Errorf("new %+v without the AI's identity", res.New)
	}
}

// Candidates come from the catalogue only, by the words of the cleaned names: the line's own version, version numbers, architecture,
// language and text in parentheses never count, the same cleaned name is first (and only a candidate), and a program no catalogue
// product shares a word with has none.
func TestIdentityCandidates(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vendor, product, version, wantPub, wantName string
	}{
		{"Acme Software, Inc.", "Widget Studio 3.2.1 (x64)", "3.2.1", "acme software", "widget studio"},
		{"Zen OSS Team", "Zen Browser (x64 en-US)", "1.24.3b", "zen oss", "zen browser"},
		{"Antibody Software", "WizTree v4.31", "4.31", "antibody software", "wiztree"},
		{"Microsoft Corporation", "Microsoft 365 - en-us", "16.0.1", "microsoft", "microsoft 365"},
		{"Notepad++ Team", "Notepad++ (64-bit x64)", "8.6", "notepad notepad++", "notepad notepad++"},
		{"Python Software Foundation", "Python 3.12.1 (64-bit)", "3.12.1", "python software foundation", "python"},
	} {
		pub, name, ok := IdentityKey(Software{Vendor: c.vendor, Product: c.product, Version: c.version})
		if !ok || pub != c.wantPub || name != c.wantName {
			t.Errorf("IdentityKey(%q, %q) = %q, %q; want %q, %q", c.vendor, c.product, pub, name, c.wantPub, c.wantName)
		}
	}
	ix := newProductIndex(mergeCatalogue([]CatalogueName{
		{Vendor: "cisco", Product: "packet_tracer", CVEs: 1}, {Vendor: "cisco", Product: "ultra_packet_core", CVEs: 1, Exploited: 1},
		{Vendor: "jgraph", Product: "drawio", CVEs: 3}, {Vendor: "Cisco", Product: "IOS XE", Kev: true, CVEs: 9, Exploited: 9},
		{Vendor: "cisco", Product: "ios_xe", CVEs: 400, Exploited: 9},
	}))
	top := func(pub, name string) []string {
		var out []string
		for _, c := range ix.identityCandidates(strings.Fields(pub), strings.Fields(name), nil) {
			out = append(out, c.Product.Vendor+":"+c.Product.Product)
		}
		return out
	}
	if got := top("cisco systems", "cisco packet tracer"); len(got) != 2 || got[0] != "cisco:packet_tracer" {
		t.Errorf("Cisco Packet Tracer: %v, want packet_tracer first", got)
	}
	if got := top("jgraph", "draw io"); !slices.Equal(got, []string{"jgraph:drawio"}) {
		t.Errorf("draw.io: %v, want jgraph:drawio by the joined words", got)
	}
	if got := top("zyxo labs", "zyxo orbital notes"); len(got) != 0 {
		t.Errorf("a program no catalogue product names: %v, want none", got)
	}
	cs := ix.identityCandidates([]string{"cisco"}, []string{"ios", "xe"}, map[string]bool{"cisco|packettracer": true})
	if len(cs) != 1 || cs[0].Product.Kev != "cisco|ios xe" || cs[0].Title != "Cisco IOS XE" {
		t.Errorf("IOS XE: %+v, want the range product with the exploited list's key and title, once", cs)
	}
	if !sharesNameWord("widget_studio", []string{"widget", "studio"}) || sharesNameWord("windows", []string{"widget", "studio", "for", "windows"}) {
		t.Error("sharesNameWord: a stopword alone must not pass, a product word must")
	}
}

// What goes to the AI never names the customer: the box's own device and account names, email addresses and user folders are replaced.
func TestIdentityScrubber(t *testing.T) {
	t.Parallel()
	sc := newScrubber([]string{"ACCT-PC-7", "nguyen.an", "x", "ws-acct-9.corp.example"}, nil)
	for in, want := range map[string]string{
		"Sync nguyen.an nguyen.an":                       "Sync [name] [name]", // every occurrence, also one right after another
		"acct-pc-7,ACCT-PC-7":                            "[name],[name]",
		"Agent for WS-ACCT-9":                            "Agent for [name]",       // a hostname's own name, without its domain
		"Agent for acct-pc-7.branch.example.org (x64)":   "Agent for [name] (x64)", // a short name written with the network's domain: the domain too
		"Agent for WS-ACCT-9.Other.Example":              "Agent for [name]",
		`Tool (C:\Users\Nguyen Van An\AppData\Local)`:    `Tool (C:\Users\[user]\AppData\Local)`, // a user folder with spaces
		`Tool C:\Documents and Settings\nguyen2\Desktop`: `Tool C:\Documents and Settings\[user]\Desktop`,
		"OneDrive - nguyen.an":                           "OneDrive - [name]",
		"Backup agent for acct-pc-7 (x64)":               "Backup agent for [name] (x64)",
		"Mail sync an@example.com":                       "Mail sync [email]",
		`Tool (C:\Users\nguyen\AppData\Local)`:           `Tool (C:\Users\[user]\AppData\Local)`,
		"Xbox":                                           "Xbox",
	} {
		if got := sc.clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// moreWidgets gives pc-01 six more programs whose candidates are the widget's: seven names to ask, two calls (5 and 2).
func moreWidgets(t *testing.T, e *env) {
	t.Helper()
	a := e.inv.match["pc-01"]
	for _, n := range []string{"Alpha", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot"} {
		a.Software = append(a.Software, Software{ID: "sw-pc-01-widget-" + n, Display: "Widget Studio " + n, Vendor: "Acme Software, Inc.", Product: "Widget Studio " + n,
			Version: "1.0.1", Source: "agent"})
	}
	e.inv.match["pc-01"] = a
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A call whose answer is outside the schema does not stop the identification: its names wait a day and the next names are asked; the
// same batch is not sent again every hour, and the next day each of its names is asked once more alone (the ai module's ledger).
func TestAIIdentity_AFailedBatchWaitsADayAndThePassGoesOn(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	moreWidgets(t, e)
	fi.failing = 1
	runIdentify(t, e)
	if len(fi.sent) != 2 {
		t.Fatalf("%d calls, want the failed one and the next batch", len(fi.sent))
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity WHERE kind = 'ai'`); n != 2 {
		t.Errorf("%d names stored, want the 2 of the batch after the failed one", n)
	}
	e.advance(time.Hour)
	runIdentify(t, e)
	if len(fi.sent) != 2 {
		t.Errorf("%d calls: the failed batch was sent again within the day", len(fi.sent))
	}
	// the next day each name of the failed batch is asked once more in a call of its own: one name may have caused it
	e.advance(24 * time.Hour)
	runIdentify(t, e)
	if len(fi.sent) != 7 || slices.ContainsFunc(fi.sent[2:], func(r IdentifyRequest) bool { return len(r.Items) != 1 }) {
		t.Errorf("%d calls: the failed names are asked again the next day, each alone", len(fi.sent))
	}
	e.advance(48 * time.Hour)
	runIdentify(t, e)
	if len(fi.sent) != 7 {
		t.Errorf("%d calls: a name asked alone is not asked a third time", len(fi.sent))
	}
}

// Calls that fail in a row with no answer between mean the AI answers nothing at all: the identification stops after aiFailStreak of
// them, as the reading of advisories does, instead of spending a read on every batch that is left.
func TestAIIdentity_FailingInARowStopsThePass(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	a := e.inv.match["pc-01"]
	for i := range 4 * identityBatch {
		n := fmt.Sprintf("Widget Studio Part%02d", i)
		a.Software = append(a.Software, Software{ID: fmt.Sprintf("sw-pc-01-widget-p%02d", i), Display: n, Vendor: "Acme Software, Inc.", Product: n,
			Version: "1.0.1", Source: "agent"})
	}
	e.inv.match["pc-01"] = a
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	fi.failing = 100
	runIdentify(t, e)
	if len(fi.sent) != aiFailStreak {
		t.Fatalf("%d calls, want the pass stopped after %d failures in a row", len(fi.sent), aiFailStreak)
	}
}

// A chosen product is asked again only when it leaves the candidates: other candidates coming and going cost no AI call.
func TestAIIdentity_CandidateChurnDoesNotAskAgain(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	runIdentify(t, e)
	fi.products = append(fi.products, CatalogueName{Vendor: "acme", Product: "widget_studio_cloud", CVEs: 30}, CatalogueName{Vendor: "otherco", Product: "widget", CVEs: 2})
	e.advance(40 * 24 * time.Hour)
	runIdentify(t, e)
	if len(fi.sent) != 1 {
		t.Errorf("asked %d times: new candidates beside a chosen product ask nothing", len(fi.sent))
	}
	fi.products = slices.DeleteFunc(fi.products, func(n CatalogueName) bool { return n.Product == "widget_studio" })
	runIdentify(t, e)
	if len(fi.sent) != 2 {
		t.Errorf("asked %d times: a chosen product that left the candidates asks again", len(fi.sent))
	}
}

// "family": the program is only a part of the chosen product's family (an agent, a client): stored, counted as such in the coverage,
// and it opens no finding.
func TestAIIdentity_AFamilyMatchOpensNothing(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	fi.family = true
	if n := runIdentify(t, e); n != 0 {
		t.Errorf("%d names linked from a family match", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity WHERE choice = 'product' AND fit = 'family' AND product = 'widget_studio'`); n != 1 {
		t.Error("the family match is not stored")
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Errorf("%d findings from a family match", n)
	}
	if got := identityLines(t, e); got[IdentityAIFamily] != 2 || got[IdentityAI] != 0 || got[IdentityNone] != 2 {
		t.Errorf("identity %v: want the widget's 2 lines as ai_family", got)
	}
	runIdentify(t, e)
	if len(fi.sent) != 1 {
		t.Errorf("asked %d times: a stored family match is not asked again with the same candidates", len(fi.sent))
	}
}

// An AI identity proves the product, not that the line's version is numbered as the product's releases are: a vendor's installer can
// report its own number ("1.0.40.0") for a product whose releases the data names 25.x and 32.x. A version on a release line below every
// line the product's rows name (any CVE on the list, bounds and listed releases) opens nothing; the CVE stays possible, undecided for
// the version's numbering (version_scheme_mismatch). A version of the product's numbering still opens.
func TestAIIdentity_AVersionOfAnotherNumberingOpensNothing(t *testing.T) {
	t.Parallel()
	const suite = "cpe:2.3:a:acme:graphics_suite:*:*:*:*:*:*:*:*"
	const driver = "cpe:2.3:a:acme:graphics_driver:*:*:*:*:*:windows:*:*"
	row := func(ver string) Asset {
		return Asset{ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro", Software: []Software{{ID: "s-1", Display: "Acme Graphics Suite & Drivers",
			Vendor: "Acme Corporation", Product: "Acme Graphics Suite & Drivers", Version: ver, Source: "agent",
			AIProduct: &AIProduct{Vendor: "acme", Product: "graphics_suite", Title: "Acme Graphics Suite", Publisher: "acme corporation", Name: "acme graphics suite drivers"}}}}
	}
	vulns := []Vuln{
		{CVE: "CVE-2026-90011", NVDAnswered: true, Origin: RangeNVD, Published: t0, Affected: []Affected{uncAff(suite, "25.30.1400.0"), uncAff(driver, "32.0.101.5000")}},
		{CVE: "CVE-2026-90012", NVDAnswered: true, Origin: RangeNVD, Published: t0, Affected: []Affected{uncAff(suite, "25.40.0"), {CPE: "cpe:2.3:a:acme:graphics_suite:24.10.0:*:*:*:*:*:*:*"}}},
	}
	res := MatchAsset(row("1.0.40.0"), vulns, nil, t0)
	if len(res.New) != 0 {
		t.Fatalf("new %+v: a version below every release line the product's rows name opened a finding", res.New)
	}
	got := uncByCVE(res.Unchecked)
	for _, cve := range []string{"CVE-2026-90011", "CVE-2026-90012"} {
		u, ok := got["s-1 "+cve]
		if !ok || u.Reason != UncheckedNotComparable || u.undecided == nil || u.undecided.Reason != UndecidedSchemeMismatch || len(u.undecided.Ranges) == 0 {
			t.Errorf("%s: unchecked %+v, want it possible as a version of another numbering, with the product's rows", cve, u)
		}
	}
	if len(res.NotAffected) != 0 || len(res.Asked) != 0 || len(res.NeedVersion) != 0 {
		t.Errorf("not affected %d, asked %d, need version %d: the AI's identity proves nothing and asks nothing", len(res.NotAffected), len(res.Asked), len(res.NeedVersion))
	}
	// a release of the product's own numbering: inside the first range, past the second
	res = MatchAsset(row("24.10.0"), vulns, nil, t0)
	if len(res.New) != 2 || res.New[0].Evidence.Identity == nil {
		t.Errorf("new %+v: a version of the product's numbering opens, labelled with the AI's identity", res.New)
	}
}

// A run of the identification stores a few names every few seconds, and a device with hundreds of programs takes longer than that to
// match. A match that read the device before such an answer stands: it is not made again, and never inside the write; the run's own
// match of the device brings the answer. An answer that gives a product to a line whose finding rests on a chosen one does change what
// the match says: the device is matched again before anything is written.
func TestMatch_ANameIdentifiedMeanwhileIsNoChangeOfTheDevice(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	row := func(publisher, name string) identityRow {
		return identityRow{Publisher: publisher, Name: name, Kind: "ai", Choice: ChoiceProduct, Fit: MatchExact, Vendor: "acme", Product: "widget_studio",
			Title: "acme widget studio", Model: "test-model", By: SystemUser, At: e.svc.now()}
	}
	pub, name, ok := IdentityKey(e.inv.match["pc-01"].Software[0])
	if !ok {
		t.Fatal("the widget has no name to identify")
	}
	put := func(rows ...identityRow) {
		if err := e.svc.storeIdentities(t.Context(), rows); err != nil {
			t.Error(err)
		}
	}
	forget := func() {
		e.exec(`DELETE FROM fnd_identity`)
		e.svc.idCache.drop()
	}
	tries := func(meanwhile func()) int { // of a match during which meanwhile happened, once
		t.Helper()
		n := 0
		e.feeds.onMatchSet = func() { // the device was read
			if n++; n == 1 {
				meanwhile()
			}
		}
		defer func() { e.feeds.onMatchSet = nil }()
		if _, err := e.svc.OnMatchChanged(t.Context(), "pc-01"); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := tries(func() { put(row("another maker", "a program of another device")) }); n != 1 {
		t.Errorf("%d tries: a name the device does not run is nothing to it", n)
	}
	if n := tries(func() { put(row(pub, name)) }); n != 1 || widgetFindings(t, e, cveWidgetIn) != 0 {
		t.Errorf("%d tries, %d findings: the match stands for what it read", n, widgetFindings(t, e, cveWidgetIn))
	}
	if n := tries(func() {}); n != 1 || widgetFindings(t, e, cveWidgetIn) != 1 {
		t.Errorf("%d tries, %d findings: the match after the answer reads it", n, widgetFindings(t, e, cveWidgetIn))
	}
	events := `SELECT count(*) FROM fnd_finding_event`
	was := e.count(events)
	forget()
	if n := tries(func() { put(row(pub, name)) }); n != 2 || widgetFindings(t, e, cveWidgetIn) != 1 || e.count(events) != was {
		t.Errorf("%d tries, %d findings, %d events more: the finding rests on the product that came back", n, widgetFindings(t, e, cveWidgetIn), e.count(events)-was)
	}
	if n := tries(forget); n != 1 || widgetFindings(t, e, cveWidgetIn) != 1 {
		t.Errorf("%d tries, %d findings: the match stands for the product it read, taken away meanwhile", n, widgetFindings(t, e, cveWidgetIn))
	}
	if n := e.svc.rematched.Load(); n != 0 {
		t.Errorf("%d matches inside the write", n)
	}
}

// A run matches the devices it knew when it began, and a device may come while it runs: a match that went on without the run's answer
// has the device matched again, at once when no run is under way, else when the last one ends. Nothing is left for the hourly pass.
func TestMatch_ADevicePassedOverIsMatchedAgain(t *testing.T) {
	t.Parallel()
	// world is the identity world with pc-02 gone while the last pass counted the devices, and back for the match that follows
	world := func(t *testing.T) (e *env, run func()) {
		e, _, _ = identityWorld(t)
		pc := e.inv.match["pc-02"]
		delete(e.inv.match, "pc-02")
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		asks, devices := e.svc.covers.unlinked()
		for _, ds := range devices {
			if slices.Contains(ds, "pc-02") {
				t.Fatal("the run knows pc-02")
			}
		}
		e.inv.match["pc-02"] = pc
		return e, func() {
			if n, err := e.svc.identify(t.Context(), asks, devices); n != 1 || err != nil {
				t.Errorf("%d identified, %v", n, err)
			}
		}
	}
	during := func(e *env, run func()) { // run happens once the match has read the device
		n := 0
		e.feeds.onMatchSet = func() {
			if n++; n == 1 {
				run()
			}
		}
		if _, err := e.svc.OnMatchChanged(t.Context(), "pc-02"); err != nil {
			t.Error(err)
		}
		e.feeds.onMatchSet = nil
		if got := widgetFindings(t, e, cveWidgetIn); got != 1 {
			t.Errorf("%d findings after the match, want pc-01's: the match stands without the answer", got)
		}
	}
	t.Run("no run under way", func(t *testing.T) {
		t.Parallel()
		e, run := world(t)
		during(e, run)
		if !e.svc.news.Load() {
			t.Fatal("the pass was not asked for")
		}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := widgetFindings(t, e, cveWidgetIn); got != 2 {
			t.Errorf("%d findings after the pass, want one per PC", got)
		}
		if len(e.svc.passed.ids) != 0 {
			t.Errorf("%v still wait for a match", e.svc.passed.ids)
		}
	})
	t.Run("a run under way", func(t *testing.T) {
		t.Parallel()
		e, run := world(t)
		e.svc.first.running = true // the other run that chooses products
		during(e, run)
		if e.svc.news.Load() {
			t.Error("the pass was asked for while a run is under way")
		}
		e.svc.matchPassedOver(t.Context()) // the identification's end
		if got := widgetFindings(t, e, cveWidgetIn); got != 1 {
			t.Errorf("%d findings while the other run is under way", got)
		}
		e.svc.first.running = false
		e.svc.matchPassedOver(t.Context())
		if got := widgetFindings(t, e, cveWidgetIn); got != 2 {
			t.Errorf("%d findings once the last run ended, want one per PC", got)
		}
	})
	t.Run("the end of the box's own run", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e, _ := world(t)
			e.svc.passed.ids = map[string]bool{"pc-02": true}
			if !e.svc.AutoIdentify(t.Context()) {
				t.Fatal("the identification did not start")
			}
			synctest.Wait()
			if got := widgetFindings(t, e, cveWidgetIn); got != 2 {
				t.Errorf("%d findings, want one per PC", got)
			}
		})
	})
	t.Run("the end of the first-match check", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e, _, _ := phoneWorld(t)
			late := e.inv.match["phone-01"] // came after the last pass counted the lines
			late.ID, late.Name, late.Software = "phone-03", "phone-03", slices.Clone(late.Software)
			late.Software[0].ID = "s-phone-03"
			e.inv.match["phone-03"], e.inv.assets["phone-03"] = late, AssetView{ID: "phone-03", Hostname: ptr("phone-03")}
			e.svc.passed.ids = map[string]bool{"phone-03": true}
			if !e.svc.AutoFirstMatch(t.Context()) {
				t.Fatal("the check did not start")
			}
			synctest.Wait()
			if n := phoneFindings(e); n != 3 {
				t.Errorf("%d findings, want one per phone", n)
			}
		})
	})
}

// sameReading takes the products chosen for the lines, or taken away, for no change, and leaves both readings as they are: the write goes
// on with one of them. Whatever else differs is a change.
func TestSameReading(t *testing.T) {
	t.Parallel()
	chosen := &AIProduct{Vendor: "acme", Product: "widget_studio", Publisher: "acme software", Name: "widget studio player"}
	other := &AIProduct{Vendor: "acme", Product: "widget_cloud", Publisher: "acme software", Name: "widget studio player"}
	fromPackage := &AIProduct{Vendor: "acme", Product: "widget_studio", Method: IdentityMetadata, meta: "a hash"}
	pc := func(version string, p *AIProduct) Asset {
		return Asset{ID: "pc-01", OS: "Microsoft Windows 11 Pro 10.0.26100.4061", Software: []Software{
			{ID: "s-1", Vendor: "Acme Software, Inc.", Product: "Widget Studio Player", Version: version, Source: "agent", AIProduct: p}, {ID: "s-2", Product: "Notes", Version: "2"}}}
	}
	restsOn := func(method, line string) []Finding {
		return []Finding{{AssetID: "pc-01", SoftwareID: line, CVE: cveWidgetIn, Evidence: &Evidence{Identity: &IdentityNote{Method: method}}}}
	}
	isNot := func(a Asset, p *AIProduct) Asset { // a person said the program is not p
		a.rejectedBy = map[nameKey]map[string]string{{p.Publisher, p.Name}: {productid.NormKey(p.Vendor, p.Product): "ana@example.com"}}
		return a
	}
	for _, c := range []struct {
		name        string
		a           Asset
		now         Asset
		fs          []Finding
		same, named bool
	}{
		{"nothing differs", pc("3.2.1", chosen), pc("3.2.1", chosen), nil, true, false},
		{"a line named meanwhile", pc("3.2.1", nil), pc("3.2.1", chosen), nil, true, true},
		{"beside a finding of another line", pc("3.2.1", nil), pc("3.2.1", chosen), restsOn(IdentityAI, "s-2"), true, true},
		{"beside a finding by the line's own names", pc("3.2.1", nil), pc("3.2.1", chosen), restsOn(IdentityRecord, "s-1"), true, true},
		{"beside a finding that rests on a chosen product", pc("3.2.1", nil), pc("3.2.1", chosen), restsOn(IdentityAI, "s-1"), false, false},
		{"named by its package", pc("3.2.1", nil), pc("3.2.1", fromPackage), nil, false, false},
		{"another product chosen", pc("3.2.1", other), pc("3.2.1", chosen), nil, true, true},
		{"another one, beside a finding that rests on a chosen product", pc("3.2.1", other), pc("3.2.1", chosen), restsOn(IdentityAI, "s-1"), false, false},
		{"the product taken away", pc("3.2.1", chosen), pc("3.2.1", nil), nil, true, true},
		{"taken away from under a finding", pc("3.2.1", chosen), pc("3.2.1", nil), restsOn(IdentityAI, "s-1"), true, true},
		{"a person says it is not the product", isNot(pc("3.2.1", chosen), chosen), isNot(pc("3.2.1", nil), chosen), nil, false, false},
		{"and another one is chosen", isNot(pc("3.2.1", chosen), chosen), isNot(pc("3.2.1", other), chosen), nil, false, false},
		{"a person says it is not another product", isNot(pc("3.2.1", chosen), other), isNot(pc("3.2.1", nil), other), nil, true, true},
		{"what its package named taken away", pc("3.2.1", fromPackage), pc("3.2.1", nil), nil, false, false},
		{"named and updated", pc("3.2.1", nil), pc("3.3.0", chosen), nil, false, false},
		{"a line gone", pc("3.2.1", nil), Asset{ID: "pc-01", OS: "Microsoft Windows 11 Pro 10.0.26100.4061", Software: pc("3.2.1", chosen).Software[:1]}, nil, false, false},
	} {
		a, now := c.a, c.now
		a.Software, now.Software = slices.Clone(a.Software), slices.Clone(now.Software)
		if same, named := sameReading(a, now, c.fs); same != c.same || named != c.named {
			t.Errorf("%s: same %v named %v, want %v %v", c.name, same, named, c.same, c.named)
		}
		if !reflect.DeepEqual(a, c.a) || !reflect.DeepEqual(now, c.now) {
			t.Errorf("%s: a reading was changed", c.name)
		}
	}
}

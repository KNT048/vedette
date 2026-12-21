package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// fakeFirst is the binary's adapter for the first-match check: the AI's reading per line given by read, every request kept.
type fakeFirst struct {
	*fakeIdentifier
	read  func(it FirstMatchItem) FirstMatchReading
	sentF []FirstMatchRequest
}

func (f *fakeFirst) CheckFirstMatch(_ context.Context, actor string, req FirstMatchRequest) (ans FirstMatchAnswer, err error) {
	if f.asks != nil {
		for _, it := range req.Items {
			if err := f.asks.ask(AskKindFirstMatch, it.Ask, actor != SystemUser); err != nil {
				return FirstMatchAnswer{}, err
			}
		}
		defer func() {
			for _, it := range req.Items {
				f.asks.settleIn(AskKindFirstMatch, it.Ask, err, len(req.Items))
			}
		}()
	}
	f.sentF = append(f.sentF, req)
	if f.err != nil {
		return FirstMatchAnswer{}, f.err
	}
	ans = FirstMatchAnswer{Model: "test-model", ActivityID: "act-fm"}
	for _, it := range req.Items {
		r := f.read(it)
		r.Index = it.Index
		ans.Readings = append(ans.Readings, r)
	}
	return ans, nil
}

func (f *fakeFirst) items() []FirstMatchItem {
	var out []FirstMatchItem
	for _, r := range f.sentF {
		out = append(out, r.Items...)
	}
	return out
}

const (
	cvePhone      = "CVE-2026-2329"  // gxp1610_firmware before 1.0.7.81: 1.0.4.152 is inside
	cvePhoneOther = "CVE-2026-90010" // a widget's CVE: its record names no phone
	cvePhoneLater = "CVE-2026-90011" // the catalogue does not hold it
)

// phoneWorld is two desk phones whose SNMP answer states the same firmware line under a name no vulnerability data uses ("Grandstream
// Desk Phone Firmware 1.0.4.152"), and a catalogue that holds a CVE of NVD's name of that phone (grandstream:gxp1610_firmware, before
// 1.0.7.81) and one of another product. The first match finds no CVE on either phone.
func phoneWorld(t *testing.T) (*env, *fakeChecker, *fakeFirst) {
	t.Helper()
	e := newEnv(t)
	e.feeds.vulns = []Vuln{
		{CVE: cvePhone, NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(0, -2, 0), Affected: []Affected{uncAff("cpe:2.3:o:grandstream:gxp1610_firmware:*:*:*:*:*:*:*:*", "1.0.7.81")}},
		{CVE: cvePhoneOther, NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(0, -2, 0), Affected: []Affected{uncAff("cpe:2.3:a:acme:widget_studio:*:*:*:*:*:*:*:*", "3.3.0")}},
	}
	e.inv.assets, e.inv.match = map[string]AssetView{}, map[string]Asset{}
	for _, id := range []string{"phone-01", "phone-02"} {
		e.inv.assets[id] = AssetView{ID: id, Name: id, Hostname: ptr(id), IP: "192.0.2.20", Kind: "voip", Approved: true}
		e.inv.match[id] = Asset{ID: id, Name: id, Software: []Software{{ID: "sw-" + id, Display: "Grandstream Desk Phone Firmware", Vendor: "Grandstream",
			Product: "Desk Phone Firmware", Version: "1.0.4.152", Source: "snmp"}}}
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	fc := &fakeChecker{budget: ReadBudget{Auto: true}, asks: newFakeLedger(e.svc.now), records: map[string]CVERecordText{
		cvePhone:      {Description: "A phone flaw.", Stamp: "s1", Rows: []RecordRow{{Vendor: "grandstream", Product: "gxp1610_firmware"}}},
		cvePhoneOther: {Description: "A widget flaw.", Stamp: "s2", Rows: []RecordRow{{Vendor: "acme", Product: "widget_studio"}}},
		cvePhoneLater: {},
	}}
	e.svc.SetChecker(fc)
	ff := &fakeFirst{fakeIdentifier: &fakeIdentifier{asks: fc.asks, private: []string{"phone-01", "phone-02"}, choose: choose("")},
		read: func(FirstMatchItem) FirstMatchReading {
			return FirstMatchReading{Vendor: "grandstream", Name: "gxp1610_firmware", CVEs: []string{cvePhone, cvePhoneOther, cvePhoneLater}, Reason: "NVD names the GXP1610 so."}
		}}
	e.svc.SetIdentifier(ff)
	return e, fc, ff
}

// runFirst runs one first-match check of what the last pass left with no CVE to its end, in the test's goroutine.
func runFirst(t *testing.T, e *env) int {
	t.Helper()
	asks, devices := e.svc.covers.firsts()
	n, err := e.svc.firstMatch(t.Context(), asks, devices)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func phoneFindings(e *env) int {
	return e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cvePhone + `' AND state = 'open'`)
}

// Two phones with the same line are one question: the AI is asked once, with the maker, product, version and kind only; its NVD name is
// in NVD's CPE dictionary, so it is kept for the product and the normal match opens the CVE whose range holds the version on both
// phones, labelled with the AI. The CVE whose record names another product is dropped, the one the catalogue does not hold is said so.
func TestFirstMatch_OneQuestionPerLineLinksEveryDevice(t *testing.T) {
	t.Parallel()
	e, _, ff := phoneWorld(t)
	if n := phoneFindings(e); n != 0 {
		t.Fatalf("%d findings before the check: the line's own name reaches no CVE", n)
	}
	asks, devices := e.svc.covers.firsts()
	if len(asks) != 1 || len(devices[asks[0].key]) != 2 {
		t.Fatalf("silent lines %+v, devices %v: want one line shared by both phones", asks, devices)
	}
	if n := runFirst(t, e); n != 1 {
		t.Fatalf("%d lines linked, want 1", n)
	}
	items := ff.items()
	if len(items) != 1 || items[0].Maker != "Grandstream" || items[0].Version != "1.0.4.152" || items[0].Kind != "firmware" || items[0].Ask == nil {
		t.Fatalf("items sent %+v: want the one line with its maker, version and kind, under its question", items)
	}
	if b, _ := json.Marshal(items); strings.Contains(string(b), "phone-0") || strings.Contains(string(b), "192.0.2") {
		t.Errorf("a device name or address was sent: %s", b)
	}
	if n := phoneFindings(e); n != 2 {
		t.Fatalf("%d open findings of %s after the link, want one per phone", n, cvePhone)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cvePhone + `' AND json_extract(evidence, '$.summary') LIKE
		'%the AI linked it to grandstream:gxp1610_firmware%'`); n != 2 {
		t.Errorf("%d findings say what they rest on, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve IN ('` + cvePhoneOther + `', '` + cvePhoneLater + `')`); n != 0 {
		t.Errorf("%d findings of a CVE the AI named whose record does not name the phone: the AI never opens one itself", n)
	}
	var outcome, cves string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT outcome, cves FROM fnd_first_check`).Scan(&outcome, &cves); err != nil {
		t.Fatal(err)
	}
	var got []FirstMatchCVE
	_ = json.Unmarshal([]byte(cves), &got)
	want := map[string]string{cvePhone: FirstCVEListed, cvePhoneOther: FirstCVEOtherProduct, cvePhoneLater: FirstCVENotHeld}
	if outcome != FirstLinked || len(got) != 3 {
		t.Fatalf("stored %s %v, want linked with three CVEs", outcome, got)
	}
	for _, c := range got {
		if want[c.CVE] != c.State {
			t.Errorf("%s stored as %s, want %s", c.CVE, c.State, want[c.CVE])
		}
	}
}

// Never a loop: a line asked once is not asked again by a later pass, a restart of the check or a feed update; a new version of the
// product on one device is a new line, asked once more.
func TestFirstMatch_AskedOncePerLineNeverAgain(t *testing.T) {
	t.Parallel()
	e, _, ff := phoneWorld(t)
	ff.read = func(FirstMatchItem) FirstMatchReading {
		return FirstMatchReading{Reason: "I do not know this product."}
	}
	runFirst(t, e)
	if len(ff.sentF) != 1 {
		t.Fatalf("%d calls, want 1", len(ff.sentF))
	}
	e.feeds.vulns = append(e.feeds.vulns, Vuln{CVE: "CVE-2026-90012", NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(0, -1, 0),
		Affected: []Affected{uncAff("cpe:2.3:o:grandstream:gxp1625_firmware:*:*:*:*:*:*:*:*", "1.0.9")}}) // a feed update
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runFirst(t, e)
	if len(ff.sentF) != 1 {
		t.Fatalf("%d calls after a feed update and a new pass, want still 1", len(ff.sentF))
	}
	a := e.inv.match["phone-02"]
	a.Software[0].Version = "1.0.5.10"
	e.inv.match["phone-02"] = a
	e.svc.stamps.clear()
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runFirst(t, e)
	if items := ff.items(); len(items) != 2 || items[1].Version != "1.0.5.10" {
		t.Fatalf("items %+v: want one more question, for the new version only", items)
	}
	runFirst(t, e)
	if len(ff.sentF) != 2 {
		t.Errorf("%d calls, want 2: the new line is asked once too", len(ff.sentF))
	}
}

// A name NVD's CPE dictionary does not have is not kept: nothing is linked and no finding opens, whatever CVEs the AI named.
func TestFirstMatch_ANameNotInTheDictionaryLinksNothing(t *testing.T) {
	t.Parallel()
	e, _, ff := phoneWorld(t)
	ff.read = func(FirstMatchItem) FirstMatchReading {
		return FirstMatchReading{Vendor: "grandstream", Name: "gxp_no_such_phone_firmware", CVEs: []string{cvePhone}, Reason: "A guess."}
	}
	if n := runFirst(t, e); n != 0 {
		t.Fatalf("%d lines linked to a name the dictionary does not have", n)
	}
	if n := phoneFindings(e); n != 0 {
		t.Errorf("%d findings: the AI's word alone opened one", n)
	}
	var outcome, said string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT outcome, said FROM fnd_first_check`).Scan(&outcome, &said); err != nil {
		t.Fatal(err)
	}
	if outcome != FirstNotInDictionary || said != "grandstream:gxp_no_such_phone_firmware" {
		t.Errorf("stored %s %q, want not_in_dictionary with the name the AI gave", outcome, said)
	}
}

// The device page says where the check of each silent line stands: waiting before the AI was asked (only while an AI can run), then
// what the AI linked and what became of the CVEs it named. Without an AI the check is skipped and nothing is said.
func TestFirstMatch_TheDevicePageSaysWhereItStands(t *testing.T) {
	t.Parallel()
	e, fc, _ := phoneWorld(t)
	got, err := e.svc.FirstMatchChecks(t.Context(), "phone-01")
	if err != nil || len(got) != 1 || got[0].State != "waiting" || got[0].Version != "1.0.4.152" {
		t.Fatalf("before the check: %+v %v, want one line waiting", got, err)
	}
	fc.budget = ReadBudget{}
	if got, _ := e.svc.FirstMatchChecks(t.Context(), "phone-01"); len(got) != 0 {
		t.Errorf("with the automatic reading off: %+v, want nothing said", got)
	}
	if e.svc.AutoFirstMatch(t.Context()) {
		t.Error("the check started with the automatic reading off")
	}
	fc.budget = ReadBudget{Auto: true}
	runFirst(t, e)
	e.svc.stamps.clear()
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.FirstMatchChecks(t.Context(), "phone-01"); len(got) != 0 {
		t.Errorf("a device the link gave a finding: %+v, want nothing (it is no longer silent)", got)
	}
	e2, _, ff2 := phoneWorld(t)
	ff2.read = func(FirstMatchItem) FirstMatchReading {
		return FirstMatchReading{Vendor: "grandstream", Name: "gxp1610_firmware", CVEs: []string{cvePhoneLater}, Reason: "NVD names it so."}
	}
	e2.feeds.vulns = e2.feeds.vulns[1:] // the catalogue holds no CVE of the phone: the link stays silent
	runFirst(t, e2)
	e2.svc.stamps.clear()
	if _, err := e2.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err = e2.svc.FirstMatchChecks(t.Context(), "phone-02")
	if err != nil || len(got) != 1 || got[0].State != FirstLinked || got[0].Name == nil || *got[0].Name != "grandstream:gxp1610_firmware" ||
		len(got[0].CVEs) != 1 || got[0].CVEs[0].State != FirstCVENotHeld || got[0].At == nil {
		t.Errorf("after the check: %+v %v, want linked with the CVE the catalogue does not hold", got, err)
	}
}

// A line whose last call failed says what went wrong (the provider refused the request: no answer was given) and when the box asks
// again: the ledger's wait, later when today's reads or the provider's hold say so, never by itself when the question is final. A
// line not asked yet says what holds it (the provider's hold, today's reads, this month's budget). The state is the question's,
// shared by every device with the line: the second phone, never asked about itself, reads the same. With no AI nothing is said.
func TestFirstMatch_AFailedLineSaysWhyAndWhenItIsAskedAgain(t *testing.T) {
	t.Parallel()
	e, fc, _ := phoneWorld(t)
	now := e.svc.now()
	asks := e.svc.covers.firstsOf("phone-01")
	if len(asks) != 1 {
		t.Fatalf("silent lines %+v, want the phone's line", asks)
	}
	item := asks[0].key.item()
	l := fc.asks
	setRow := func(r *fakeAsk) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.rows[AskKindFirstMatch+"|"+item+"|"+firstPrint], l.last[AskKindFirstMatch+"|"+item] = r, firstPrint
	}
	check := func(device string) FirstMatchCheck {
		t.Helper()
		got, err := e.svc.FirstMatchChecks(t.Context(), device)
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: %+v %v, want one line", device, got, err)
		}
		return got[0]
	}
	str := func(p *string) string {
		if p == nil {
			return "<nil>"
		}
		return *p
	}
	ts := func(at time.Time) string { return store.FormatTS(at) }

	fc.budget = ReadBudget{Auto: true, IdentifyHeld: now.Add(15 * time.Minute)}
	if c := check("phone-01"); c.State != "waiting" || str(c.Wait) != FirstWaitHeld || str(c.NextAt) != ts(now.Add(15*time.Minute)) || c.Why != nil {
		t.Errorf("not asked, provider held: %+v, want waiting on the provider's hold until its end", c)
	}
	fc.budget = ReadBudget{Auto: true, IdentifyReached: true}
	if c := check("phone-01"); c.State != "waiting" || str(c.Wait) != FirstWaitBudget || c.NextAt != nil {
		t.Errorf("not asked, month's budget used: %+v, want waiting on the budget with no time", c)
	}

	setRow(&fakeAsk{state: "failed", fail: "request_refused", tries: 1, until: now.Add(time.Hour)})
	fc.budget = ReadBudget{Auto: true}
	for _, d := range []string{"phone-01", "phone-02"} {
		if c := check(d); c.State != "failed" || str(c.Why) != FirstWhyRefused || str(c.NextAt) != ts(now.Add(time.Hour)) || c.Wait != nil || c.Final {
			t.Errorf("%s refused: %+v, want failed request_refused, asked again at the ledger's time", d, c)
		}
	}
	fc.budget = ReadBudget{Auto: true, IdentifyReached: true, IdentifyBack: now.Add(5 * time.Hour), DailyUsed: true}
	if c := check("phone-01"); c.State != "failed" || str(c.Why) != FirstWhyRefused || str(c.Wait) != FirstWaitReads || str(c.NextAt) != ts(now.Add(5*time.Hour)) {
		t.Errorf("refused, reads used: %+v, want asked again when today's reads come back", c)
	}
	fc.budget = ReadBudget{Auto: true, IdentifyReached: true, IdentifyBack: now.Add(5 * time.Hour)}
	if c := check("phone-01"); str(c.Wait) != FirstWaitShare || str(c.NextAt) != ts(now.Add(5*time.Hour)) {
		t.Errorf("refused, only the identifications' share used: %+v, want share_used until the next day", c)
	}
	// the latest hold decides: today's reads come back at midnight, but the provider's hold lasts past it
	fc.budget = ReadBudget{Auto: true, IdentifyReached: true, IdentifyBack: now.Add(5 * time.Hour), DailyUsed: true, IdentifyHeld: now.Add(20 * time.Hour)}
	if c := check("phone-01"); str(c.Wait) != FirstWaitHeld || str(c.NextAt) != ts(now.Add(20*time.Hour)) {
		t.Errorf("refused, reads used and a longer provider hold: %+v, want the hold's end", c)
	}
	// this month's budget has no end to promise: it wins over the ledger's own wait
	setRow(&fakeAsk{state: "failed", fail: "request_refused", tries: 1, until: now.Add(6 * time.Hour)})
	fc.budget = ReadBudget{Auto: true, IdentifyReached: true, IdentifyHeld: now.Add(time.Hour)}
	if c := check("phone-01"); c.State != "failed" || str(c.Wait) != FirstWaitBudget || c.NextAt != nil {
		t.Errorf("refused, month's budget used: %+v, want budget_paused with no time", c)
	}
	setRow(&fakeAsk{state: "asking", fail: "request_refused", tries: 1}) // its retry runs now
	fc.budget = ReadBudget{Auto: true}
	if c := check("phone-01"); c.State != FirstAsking || c.Why != nil || c.NextAt != nil {
		t.Errorf("a retry in flight: %+v, want asking, never failed with a time", c)
	}
	setRow(&fakeAsk{state: "failed", fail: "bad_format", tries: 1, until: now.Add(-time.Minute)}) // due again
	fc.budget = ReadBudget{Auto: true}
	if c := check("phone-01"); c.State != "failed" || str(c.Why) != FirstWhyBadFormat || c.NextAt != nil || c.Wait != nil || c.Final {
		t.Errorf("bad format, due: %+v, want failed, asked at the next pass", c)
	}
	setRow(&fakeAsk{state: "failed", fail: "request_refused", tries: 3, final: true})
	fc.budget = ReadBudget{Auto: true, IdentifyHeld: now.Add(time.Hour)}
	if c := check("phone-01"); c.State != "failed" || !c.Final || c.NextAt != nil || c.Wait != nil {
		t.Errorf("refused, final: %+v, want final with no time", c)
	}
	fc.ready = errors.New("no AI profile")
	if got, _ := e.svc.FirstMatchChecks(t.Context(), "phone-01"); len(got) != 0 {
		t.Errorf("no AI: %+v, want nothing said", got)
	}
}

// Every failure kind of the ledger has its own honest reason: a box-side stop (the repeat limit, hooks that did not finish) never
// blames the provider.
func TestFirstWhyOf_EveryLedgerFailure(t *testing.T) {
	t.Parallel()
	for fail, want := range map[string]string{"request_refused": FirstWhyRefused, "bad_format": FirstWhyBadFormat, "cut_off": FirstWhyUnusable,
		"hook_answer": FirstWhyUnusable, "run_limit": FirstWhyUnusable, "model_refused": FirstWhyUnusable, "not_kept": FirstWhyUnusable,
		"lost": FirstWhyUnusable, "hook_question": FirstWhyHook, "hooks_late": FirstWhyHooksLate, "repeat_limit": FirstWhyRepeat,
		"timeout": FirstWhyAIFailed, "provider": FirstWhyAIFailed} {
		if got := firstWhyOf(fail); got != want {
			t.Errorf("%s: %s, want %s", fail, got, want)
		}
	}
}

// The first name a check links a product to stays the product's: a later check of another version that names another product never
// replaces it, so it never closes a finding the first name opened on a device it was not asked about; the device page says which name
// is kept. A stored link is never overwritten either.
func TestFirstMatch_TheFirstLinkStaysTheProducts(t *testing.T) {
	t.Parallel()
	e, _, ff := phoneWorld(t)
	runFirst(t, e)
	if n := phoneFindings(e); n != 2 {
		t.Fatalf("%d open findings after the first link, want one per phone", n)
	}
	// a third phone of the product, past the fix: no CVE of the linked name holds its version, so its line is asked once
	e.inv.assets["phone-03"] = AssetView{ID: "phone-03", Name: "phone-03", Hostname: ptr("phone-03"), IP: "192.0.2.21", Kind: "voip", Approved: true}
	e.inv.match["phone-03"] = Asset{ID: "phone-03", Name: "phone-03", Software: []Software{{ID: "sw-phone-03", Display: "Grandstream Desk Phone Firmware",
		Vendor: "Grandstream", Product: "Desk Phone Firmware", Version: "1.0.8.1", Source: "snmp"}}}
	e.svc.stamps.clear()
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	ff.read = func(FirstMatchItem) FirstMatchReading {
		return FirstMatchReading{Vendor: "grandstream", Name: "gxp1625_firmware", Reason: "Another model, as the AI reads it."}
	}
	runFirst(t, e)
	if items := ff.items(); len(items) != 2 || items[1].Version != "1.0.8.1" {
		t.Fatalf("items %+v: want the new version asked once", items)
	}
	e.svc.stamps.clear()
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := phoneFindings(e); n != 2 {
		t.Fatalf("%d open findings of the first link: the later answer about another version closed what the first link opened", n)
	}
	got, err := e.svc.FirstMatchChecks(t.Context(), "phone-03")
	if err != nil || len(got) != 1 || got[0].State != FirstAlreadyLinked || got[0].Name == nil || *got[0].Name != "grandstream:gxp1610_firmware" ||
		got[0].Said == nil || *got[0].Said != "grandstream:gxp1625_firmware" {
		t.Errorf("phone-03's page: %+v %v, want the later name said and the first one kept", got, err)
	}
	key := firstKey{product: productKey(e.inv.match["phone-01"].Software[0]), line: "1.0.4.152"}
	if err := e.svc.storeFirst(t.Context(), []firstRow{{key: key, outcome: FirstLinked, vendor: "grandstream", name: "gxp1625_firmware", at: e.svc.now()}}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_first_check WHERE line = '1.0.4.152' AND name = 'gxp1610_firmware'`); n != 1 {
		t.Error("a stored link was overwritten")
	}
}

// A line the data relates to a CVE (a stored pair state) has its count on the device page, so the page shows no first-match note that
// only says no CVE matched it (a note naming the AI's link stays: TestFirstMatch_TheFirstLinkStaysTheProducts). What is asked of the AI
// does not change: only the note is left out.
func TestFirstMatch_ALineWithAStoredPairShowsNoNote(t *testing.T) {
	t.Parallel()
	e, _, _ := phoneWorld(t)
	write := func(ctx context.Context, q string) {
		t.Helper()
		if err := e.db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q); return err }); err != nil {
			t.Error(err)
		}
	}
	write(t.Context(), `INSERT INTO fnd_verdict (asset_id, software_id, cve, cause, updated_at)
VALUES ('phone-01', 'sw-phone-01', 'CVE-2019-70001', 'outside_window', '2026-11-01T08:00:00.000Z')`)
	t.Cleanup(func() { write(context.Background(), `DELETE FROM fnd_verdict WHERE cve = 'CVE-2019-70001'`) }) // the pass's rows stay its counts
	if got, err := e.svc.FirstMatchChecks(t.Context(), "phone-01"); err != nil || len(got) != 0 {
		t.Errorf("the line with a stored pair: %+v %v, want no note", got, err)
	}
	if got, err := e.svc.FirstMatchChecks(t.Context(), "phone-02"); err != nil || len(got) != 1 {
		t.Errorf("the other phone: %+v %v, want its note", got, err)
	}
	if asks, devices := e.svc.covers.firsts(); len(asks) != 1 || len(devices[asks[0].key]) != 2 {
		t.Errorf("what is asked: %+v %v, want the one line of both phones", asks, devices)
	}
}

package inventory

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

// fakeReader is a DeviceReader: an answer per text, the candidates per text, and the readings it keeps.
type fakeReader struct {
	hold, ask bool
	answers   map[string]TextReading // by text; Index is set per call
	cands     map[string][]TextCandidate
	err       error
	refuse    string // a call that holds this text is refused by a hook
	limit     string // a call that holds this text is stopped by the run limit of the ai module
	calls     [][]TextAsk
	candAsks  int
	kept      map[string]KeptReading
	reports   []int     // every ReportPending, in order
	asks      *fakeAsks // the ai module's ledger the calls go through (nil: none)
}

func (f *fakeReader) AskStates(ctx context.Context, qs []AskQuery) (map[string]AskState, error) {
	if f.asks == nil {
		out := map[string]AskState{}
		for _, q := range qs {
			out[q.Item] = AskState{Due: !q.Have}
		}
		return out, nil
	}
	return f.asks.AskStates(ctx, qs)
}

func (f *fakeReader) AskAdopt(ctx context.Context, qs []AskQuery) error {
	if f.asks == nil {
		return nil
	}
	return f.asks.AskAdopt(ctx, qs)
}

func (f *fakeReader) AskDone(ctx context.Context, qs []AskQuery) error {
	if f.asks == nil {
		return nil
	}
	return f.asks.AskDone(ctx, qs)
}

func (f *fakeReader) ReportPending(calls int) { f.reports = append(f.reports, calls) }

func newFakeReader() *fakeReader {
	return &fakeReader{hold: true, ask: true, answers: map[string]TextReading{}, cands: map[string][]TextCandidate{}, kept: map[string]KeptReading{}}
}

func (f *fakeReader) State(context.Context) (bool, bool) { return f.hold, f.ask }

func (f *fakeReader) Candidates(_ context.Context, texts []string) ([][]TextCandidate, error) {
	f.candAsks++
	out := make([][]TextCandidate, len(texts))
	for i, t := range texts {
		out[i] = f.cands[t]
	}
	return out, nil
}

func (f *fakeReader) Read(ctx context.Context, items []TextAsk) (out []TextReading, err error) {
	if f.asks == nil {
		return f.read(ctx, items)
	}
	err = f.asks.call(items, func() error {
		var rerr error
		out, rerr = f.read(ctx, items)
		return rerr
	})
	return out, err
}

func (f *fakeReader) read(_ context.Context, items []TextAsk) ([]TextReading, error) {
	f.calls = append(f.calls, items)
	if f.err != nil {
		return nil, f.err
	}
	if f.limit != "" && slices.ContainsFunc(items, func(it TextAsk) bool { return it.Text == f.limit }) {
		return nil, apierr.New(http.StatusConflict, "run_limit", "The AI did not finish: this run used its limit.")
	}
	if f.refuse != "" && slices.ContainsFunc(items, func(it TextAsk) bool { return it.Text == f.refuse }) {
		return nil, apierr.New(http.StatusConflict, "blocked_by_hook", "A hook blocked the data from device.")
	}
	var out []TextReading
	for _, it := range items {
		r, ok := f.answers[it.Text]
		if !ok {
			r = TextReading{CannotTell: true, Confidence: "low"}
		}
		r.Index = it.Index
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeReader) Kept(_ context.Context, hashes []string) (map[string]KeptReading, error) {
	out := map[string]KeptReading{}
	for _, h := range hashes {
		if k, ok := f.kept[h]; ok {
			out[h] = k
		}
	}
	return out, nil
}

func (f *fakeReader) Keep(_ context.Context, rs []KeptReading) error {
	for _, r := range rs {
		f.kept[r.Hash] = r
	}
	return nil
}

func (f *fakeReader) Forget(_ context.Context, keep []string) error {
	for h := range f.kept {
		if !slices.Contains(keep, h) {
			delete(f.kept, h)
		}
	}
	return nil
}

// texts are every text the reader was asked about, in order.
func (f *fakeReader) texts() []string {
	var out []string
	for _, c := range f.calls {
		for _, it := range c {
			out = append(out, it.Text)
		}
	}
	return out
}

// say keeps a text of a kind the device said at heard and returns its hash.
func (e *applierEnv) say(id, kind, text string, heard time.Time) string {
	e.t.Helper()
	h := saysHash(text)
	role := "passive"
	if kind == "sysdescr" {
		role = "snmp"
	}
	ts := store.FormatTS(heard)
	e.exec(`INSERT INTO inv_says (asset_id, kind, text_hash, role, mac, text, first_seen, last_seen) VALUES (?, ?, ?, ?, '', ?, ?6, ?6)`, id, kind, h, role, text, ts)
	return h
}

func (e *applierEnv) pass() {
	e.t.Helper()
	if err := e.svc.AIIdentityPass(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

func readerEnv(t *testing.T) (*applierEnv, *fakeReader) {
	e := newApplierEnv(t)
	f := newFakeReader()
	f.asks = newFakeAsks(func() time.Time { return e.now })
	e.svc.SetDeviceReader(f)
	return e, f
}

const (
	printerText = "ty=Brother DCP-T720DW"
	switchText  = "Juniper Networks, Inc. ex2200-24t-4g Ethernet Switch, kernel JUNOS 15.1R7.9"
)

func brotherReading() TextReading {
	return TextReading{Maker: "Brother", Model: "DCP-T720DW", Confidence: "high"}
}

// A text two devices keep is asked about once, and its one reading gives both devices their maker and model; the next pass asks
// nothing.
func TestAIReadOnceServesEveryDevice(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	e.device("a2", "", "", "")
	e.say("a1", "mdns", printerText, e.now)
	e.say("a2", "mdns", printerText, e.now)
	f.answers[printerText] = brotherReading()
	e.pass()
	if len(f.calls) != 1 || len(f.calls[0]) != 1 {
		t.Fatalf("calls %+v: one call about the one text", f.calls)
	}
	for _, id := range []string{"a1", "a2"} {
		if got := e.applied(id, SourceAI); !slices.Equal(got, []string{"vendor=Brother", "model=DCP-T720DW"}) {
			t.Errorf("%s applied %v", id, got)
		}
	}
	e.pass()
	if len(f.calls) != 1 {
		t.Errorf("a kept reading was asked again: %d calls", len(f.calls))
	}
}

// A value the text does not hold never reaches the applier, whatever the reader kept: a model and a maker the text does not write.
func TestAIValueTheTextDoesNotHoldNeverApplies(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	e.say("a1", "ssdpserver", "Linux/4.9 UPnP/1.0 MiniUPnPd/2.1", e.now)
	f.answers["Linux/4.9 UPnP/1.0 MiniUPnPd/2.1"] = TextReading{Maker: "Xiaomi", Model: "AX3600", Confidence: "high"}
	e.pass()
	if got := e.applied("a1", SourceAI); len(got) != 0 || len(f.calls) != 1 {
		t.Errorf("applied %v after %d calls: the text was read, and names neither", got, len(f.calls))
	}
}

// An OS is given only from an SNMP description whose reading chose a catalogue product and states its version, as that line; the same
// reading of another kind of text, or with no product, gives none.
func TestAIOSOnlyFromSysdescrWithACandidate(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	e.device("a2", "", "", "")
	e.device("a3", "", "", "")
	junos := []TextCandidate{{ID: "c1", Title: "Juniper Junos OS", Product: "Juniper:Junos OS"}}
	other := "Juniper Networks ex2200-24t-4g JUNOS 15.1R7.9 (lldp)"
	noProduct := "Juniper Networks ex2200-24t-4g Ethernet Switch, JUNOS 15.1R7.9 no line"
	e.say("a1", "sysdescr", switchText, e.now)
	e.say("a2", "lldp", other, e.now)
	e.say("a3", "sysdescr", noProduct, e.now)
	f.cands[switchText], f.cands[other], f.cands[noProduct] = junos, junos, junos
	reading := TextReading{Maker: "Juniper Networks", Model: "ex2200-24t-4g", Version: "15.1R7.9", Product: "c1", Confidence: "high"}
	f.answers[switchText], f.answers[other] = reading, reading
	reading.Product = ""
	f.answers[noProduct] = reading
	e.pass()
	rows, err := appliedRowsOf(t.Context(), e.db.Reader(), "a1", SourceAI)
	if err != nil {
		t.Fatal(err)
	}
	if r := rows["os"]; r.product != "juniper|junos os" || r.version != "15.1R7.9" || !strings.HasSuffix(r.value, " 15.1R7.9") {
		t.Errorf("a1 os %+v: the catalogue line and the version the description states", r)
	}
	for _, id := range []string{"a2", "a3"} {
		if got := e.applied(id, SourceAI); slices.ContainsFunc(got, func(v string) bool { return strings.HasPrefix(v, "os=") }) || len(got) != 2 {
			t.Errorf("%s applied %v: a maker and a model, no system", id, got)
		}
	}
	if p, ok := catalogueLine("juniper:junos"); !ok || p.Key != "juniper|junos os" {
		t.Errorf("a CVE range's names find the catalogue line: %+v %v", p, ok)
	}
}

// A value a person rejected is never passed again, the text is asked once more without it, and an undo asks once more with it; the
// catalogue's candidates changing asks nothing; a text whose every value every device that keeps it rejected is not asked again.
func TestAIRejectedValueNeverPassedNorAskedAgain(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	e.say("a1", "sysdescr", switchText, e.now)
	f.cands[switchText] = []TextCandidate{{ID: "c1", Title: "Juniper Junos OS", Product: "Juniper:Junos OS"}}
	f.answers[switchText] = TextReading{Maker: "Juniper Networks", Model: "ex2200-24t-4g", Version: "15.1R7.9", Product: "c1", Confidence: "high"}
	e.pass()
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "model", "ex2200-24t-4g", SourceAI); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "os", "juniper|junos os", SourceAI); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if got := e.applied("a1", SourceAI); !slices.Equal(got, []string{"vendor=Juniper Networks"}) {
		t.Errorf("applied %v: the rejected model and system stay out", got)
	}
	// the rejected system leaves the candidates: the text is asked once more without it, as the identification of software does
	if n := len(f.calls); n != 2 || len(f.calls[1][0].Candidates) != 0 {
		t.Fatalf("calls %+v: asked once more, the rejected system not offered", f.calls)
	}
	// the catalogue's candidates moving with the feeds is no new input: asked nothing
	f.cands[switchText] = append(f.cands[switchText], TextCandidate{ID: "c2", Title: "Juniper Junos Space", Product: "juniper:junos_space"})
	e.pass()
	if n := len(f.calls); n != 2 {
		t.Fatalf("calls %d: changed candidates ask nothing", n)
	}
	// a person's undo of a rejection is a new input: asked once more, the product offered again
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "a1", "os", "juniper|junos os", SourceAI); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if n := len(f.calls); n != 3 || !slices.ContainsFunc(f.calls[2][0].Candidates, func(c TextCandidate) bool { return c.Product == "Juniper:Junos OS" }) {
		t.Fatalf("calls %d: an undone rejection asks once more with the product offered", n)
	}
	// every value rejected: a change of the candidates asks nothing
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "os", "juniper|junos os", SourceAI); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "vendor", "Juniper Networks", SourceAI); err != nil {
		t.Fatal(err)
	}
	f.cands[switchText] = append(f.cands[switchText], TextCandidate{ID: "c3", Title: "Juniper EX", Product: "juniper:ex2200"})
	e.pass()
	if n := len(f.calls); n != 3 {
		t.Errorf("calls %d: a text whose every value was rejected was asked again", n)
	}
	if got := e.applied("a1", SourceAI); len(got) != 0 {
		t.Errorf("applied %v", got)
	}
}

// A device's AI values are the union of the readings of its texts: one text lapsing withdraws its own value only, and a kept reading of
// nothing is not asked again by its age.
func TestAIUnionPerDeviceAndExpiry(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	makerText, modelText := "mfg=Brother", "mdl=DCP-T720DW"
	e.say("a1", "mdns", makerText, e.now)
	h2 := e.say("a1", "mdns", modelText, e.now)
	f.answers[makerText] = TextReading{Maker: "Brother", Confidence: "high"}
	f.answers[modelText] = TextReading{Model: "DCP-T720DW", Confidence: "medium"}
	e.pass()
	if got := e.applied("a1", SourceAI); !slices.Equal(got, []string{"vendor=Brother", "model=DCP-T720DW"}) {
		t.Fatalf("applied %v: both texts' values", got)
	}
	// the model's text is not heard for SaysTTL: only its value goes
	e.exec(`UPDATE inv_says SET last_seen = ? WHERE text_hash = ?`, store.FormatTS(e.now.Add(-SaysTTL-time.Hour)), h2)
	e.pass()
	if got := e.applied("a1", SourceAI); !slices.Equal(got, []string{"vendor=Brother"}) {
		t.Errorf("applied %v: the lapsed text's model goes, the maker stays", got)
	}
	// a reading of nothing stands: its age asks nothing (only a person's rejection or a changed text is a new input)
	e.device("a2", "", "", "")
	e.say("a2", "mdns", "ty=unknown thing", e.now)
	e.pass()
	n := len(f.calls)
	for range 2 {
		e.now = e.now.Add(31 * 24 * time.Hour)
		e.exec(`UPDATE inv_says SET last_seen = ?`, e.ts())
		e.pass()
	}
	if len(f.calls) != n {
		t.Errorf("calls %+v: a reading of nothing was asked again by its age", f.calls[n:])
	}
}

// The AI's reading switched off (its module or its automatic reading) withdraws every value of the source without a call; switched on
// again, the kept readings apply at the next pass without asking. The source switched off by a person withdraws them too, and
// switched on applies them again at the next pass.
func TestAISwitchOffWithdrawsAndOnRederives(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	e.say("a1", "mdns", printerText, e.now)
	f.answers[printerText] = brotherReading()
	e.pass()
	f.hold = false
	e.pass()
	if got := e.applied("a1", SourceAI); len(got) != 0 || len(f.calls) != 1 {
		t.Errorf("applied %v, calls %d: the reading off withdraws all and asks nothing", got, len(f.calls))
	}
	f.hold = true
	e.pass()
	if got := e.applied("a1", SourceAI); len(got) != 2 || len(f.calls) != 1 {
		t.Errorf("applied %v, calls %d: on again, the kept reading applies", got, len(f.calls))
	}
	if _, err := e.svc.WithdrawSource(t.Context(), "admin@example.test", SourceAI, "test"); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if got := e.applied("a1", SourceAI); len(got) != 0 {
		t.Errorf("applied %v while the source is off", got)
	}
	if err := e.svc.SetSourceOn(t.Context(), "admin@example.test", SourceAI, true); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if got := e.applied("a1", SourceAI); len(got) != 2 || len(f.calls) != 1 {
		t.Errorf("applied %v, calls %d: switched on, the next pass applies again without asking", got, len(f.calls))
	}
	e.svc.SetDeviceReader(nil)
	e.pass()
	if got := e.applied("a1", SourceAI); len(got) != 0 {
		t.Errorf("applied %v with no AI layer", got)
	}
}

// A person's undone "Not this" and an admin's reset of a demoted field apply the value again at the next pass, without asking the AI.
func TestAIUndoAndResetRederiveAtTheNextPass(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		e.device(id, "", "", "")
		e.say(id, "mdns", printerText, e.now)
	}
	f.answers[printerText] = brotherReading()
	e.pass()
	ctx := t.Context()
	if err := e.svc.RejectApplied(ctx, "op@example.test", "a1", "model", "DCP-T720DW", SourceAI); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if got := e.applied("a1", SourceAI); slices.Contains(got, "model=DCP-T720DW") {
		t.Fatalf("applied %v after Not this", got)
	}
	if err := e.svc.UndoRejectApplied(ctx, "op@example.test", "a1", "model", "dcpt720dw", SourceAI); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if got := e.applied("a1", SourceAI); !slices.Contains(got, "model=DCP-T720DW") {
		t.Errorf("applied %v: the undone rejection applies at the next pass", got)
	}
	// three rejections of the model (3 of 4) demote the field everywhere; the reset applies it again where nobody rejected it
	for _, id := range []string{"a1", "a2", "a3"} {
		if err := e.svc.RejectApplied(ctx, "op@example.test", id, "model", "DCP-T720DW", SourceAI); err != nil {
			t.Fatal(err)
		}
	}
	e.pass()
	if got := e.applied("a4", SourceAI); slices.Contains(got, "model=DCP-T720DW") {
		t.Fatalf("applied %v while the field is demoted", got)
	}
	if _, err := e.svc.ResetIdentityGate(ctx, "admin@example.test", SourceAI, "model"); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if got := e.applied("a4", SourceAI); !slices.Contains(got, "model=DCP-T720DW") {
		t.Errorf("applied %v: the reset applies the model again at the next pass", got)
	}
	if got := e.applied("a1", SourceAI); slices.Contains(got, "model=DCP-T720DW") {
		t.Errorf("applied %v: a reset does not lift a person's own Not this", got)
	}
	if len(f.calls) != 1 {
		t.Errorf("calls %d: none of it asks the AI again", len(f.calls))
	}
}

// With no share of today's reads left (or no profile), nothing is called, and the kept readings still apply.
func TestAIBudgetOffCallsNothing(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	h := e.say("a1", "mdns", printerText, e.now)
	f.ask = false
	f.answers[printerText] = brotherReading()
	e.pass()
	if len(f.calls) != 0 {
		t.Errorf("calls %d: nothing is asked without the budget", len(f.calls))
	}
	if !slices.Equal(f.reports, []int{1}) {
		t.Errorf("reports %v: the text due is still reported as one pending call, so the other jobs leave it a read", f.reports)
	}
	f.kept[h] = KeptReading{Hash: h, At: e.now, Maker: "Brother", Model: "DCP-T720DW", Confidence: "high"}
	e.pass()
	if got := e.applied("a1", SourceAI); len(got) != 2 || len(f.calls) != 0 {
		t.Errorf("applied %v, calls %d: a kept reading applies without a call", got, len(f.calls))
	}
}

// A device whose maker and model a source states is not asked about; one with only its card's maker is.
func TestAINothingCalledForAStatedDevice(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "snmp", "Brother")
	e.observe("a1", "model", "snmp", "DCP-T720DW")
	e.exec(`UPDATE inv_asset SET kind = 'printer'`) // its type too, or its profile is read for that
	e.say("a1", "mdns", printerText, e.now)
	f.answers[printerText] = brotherReading()
	e.pass()
	if len(f.calls) != 0 {
		t.Fatalf("calls %+v for a device a source names", f.calls)
	}
	e.device("a2", "", "passive", "Brother Industries, Ltd.")
	e.exec(`UPDATE inv_asset SET kind = 'printer'`)
	e.say("a2", "mdns", printerText, e.now)
	e.pass()
	if !slices.Equal(f.texts(), []string{printerText}) {
		t.Errorf("asked %v: a card's maker states nothing", f.texts())
	}
	if got := e.applied("a1", SourceAI); len(got) != 0 {
		t.Errorf("a1 applied %v", got)
	}
	// a switch whose LLDP announcement its Juniper card vouches for states its maker (the card's) and its model: its texts are not sent
	const juniperCard = "3c:8a:b0:9c:85:ff"
	e.device("a3", juniperCard, "nmap", "Juniper Networks")
	e.observe("a3", "mac", "passive", juniperCard)
	e.observe("a3", "os", "passive", "JUNOS 15.1R7.9")
	e.observe("a3", "model", "passive", "EX4200-48T")
	e.say("a3", "lldp", switchText, e.now)
	f.answers[switchText] = TextReading{Maker: "Juniper Networks", Model: "ex4200-48t", Confidence: "high"}
	e.pass()
	if slices.Contains(f.texts(), switchText) {
		t.Errorf("asked %v: the maker and model of a vouched LLDP announcement are stated", f.texts())
	}
}

// With the box's own gate table, the AI's maker and model apply (as values Vedette has not confirmed) and its OS stays a suggestion,
// even from an SNMP description with a catalogue line.
func TestAIGatesApplyMakerAndModelNotTheOS(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.svc.gates = appliedGates
	e.device("a1", "", "", "")
	e.say("a1", "sysdescr", switchText, e.now)
	f.cands[switchText] = []TextCandidate{{ID: "c1", Title: "Juniper Junos OS", Product: "Juniper:Junos OS"}}
	f.answers[switchText] = TextReading{Maker: "Juniper Networks", Model: "ex2200-24t-4g", Version: "15.1R7.9", Product: "c1", Confidence: "high"}
	e.pass()
	if len(f.calls) != 1 || len(f.kept) != 1 {
		t.Fatalf("calls %d, kept %d", len(f.calls), len(f.kept))
	}
	if n := e.count(`SELECT count(*) FROM inv_identity_applied WHERE source = 'ai' AND field IN ('vendor', 'model')`); n != 2 {
		t.Errorf("%d of maker and model applied, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM inv_identity_applied WHERE field = 'os'`); n != 0 {
		t.Errorf("%d OS values applied: the AI's OS stays a suggestion", n)
	}
}

// A call that fails waits a day for its texts; an AI that cannot run or a budget reached stops the pass's asking at once.
func TestAIFailedCallWaitsADay(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	e.say("a1", "mdns", printerText, e.now)
	f.err = errors.New("provider broke")
	e.pass()
	e.pass()
	if len(f.calls) != 1 || len(f.kept) != 0 {
		t.Fatalf("calls %d, kept %d: a failed text waits", len(f.calls), len(f.kept))
	}
	e.now = e.now.Add(25 * time.Hour)
	e.exec(`UPDATE inv_says SET last_seen = ?`, e.ts())
	f.err = apierr.New(http.StatusTooManyRequests, "budget_reached", "used up")
	e.device("a2", "", "", "")
	for i := range 7 { // two calls' worth of texts: the budget stops after the first
		e.say("a2", "mdns", "ty=Brother DCP-T"+string(rune('A'+i)), e.now)
	}
	e.pass()
	if len(f.calls) != 2 {
		t.Errorf("calls %d: a budget reached stops at once", len(f.calls))
	}
}

// Each pass reports the calls its texts due need, before it asks and again after, the calls of the texts no call took: past the pass's
// calls, or stopped by a budget. Nothing due, or the AI's values off, reports none.
func TestAIReportsPendingCalls(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "", "")
	for i := range 22 { // five calls' worth: one more than a pass makes
		e.say("a1", "mdns", fmt.Sprintf("ty=Brother DCP-T%02d", i), e.now)
	}
	f.err = apierr.New(http.StatusConflict, "ai_unavailable", "No AI model can explain findings now.")
	e.pass()
	if len(f.calls) != 1 || !slices.Equal(f.reports, []int{4, 0}) {
		t.Errorf("calls %d, reports %v: an AI that cannot run holds no read (at most one pass's calls before)", len(f.calls), f.reports)
	}
	f.err, f.reports = fmt.Errorf("%w: %w", ErrReadsUsedUp, apierr.New(http.StatusTooManyRequests, "budget_reached", "used up")), nil
	e.pass()
	if len(f.calls) != 2 || !slices.Equal(f.reports, []int{4, 4}) {
		t.Errorf("calls %d, reports %v: a call refused for today's reads leaves every text pending, one pass's calls at most", len(f.calls), f.reports)
	}
	f.err, f.reports = nil, nil
	e.pass()
	if len(f.calls) != 6 || !slices.Equal(f.reports, []int{4, 1}) {
		t.Errorf("calls %d, reports %v: four calls answered, the two texts past them still pending", len(f.calls), f.reports)
	}
	f.reports = nil
	e.pass()
	if len(f.calls) != 7 || !slices.Equal(f.reports, []int{1, 0}) {
		t.Errorf("calls %d, reports %v: the last texts asked, nothing left", len(f.calls), f.reports)
	}
	f.reports = nil
	e.pass()
	if len(f.calls) != 7 || !slices.Equal(f.reports, []int{0, 0}) {
		t.Errorf("calls %d, reports %v: nothing due reports none", len(f.calls), f.reports)
	}
	f.reports, f.hold = nil, false
	e.pass()
	if !slices.Equal(f.reports, []int{0}) {
		t.Errorf("reports %v: with the AI's values off nothing is pending", f.reports)
	}
}

// A person's undone "Not this", an admin's reset of the AI's field and the source switched on each call the AI's re-apply hook once
// their write committed (the hook sees the write: a reader finds it), with the device for an undo and "" for every device otherwise;
// the pass it wakes applies the value again at once, from the kept reading. A rejection and a switch off wake nothing.
func TestReapplyHookWakesTheAIPassAfterCommit(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		e.device(id, "", "", "")
		e.say(id, "mdns", printerText, e.now)
	}
	f.answers[printerText] = brotherReading()
	e.pass()
	type call struct {
		id    string
		state int // what a reader sees of the write when the hook runs
	}
	var calls []call
	state := `SELECT count(*) FROM inv_identity_rejected WHERE asset_id = 'a1'`
	e.svc.OnReapply(SourceAI, func(ctx context.Context, id string) {
		var n int
		if err := e.db.Reader().QueryRowContext(ctx, state).Scan(&n); err != nil {
			t.Error(err)
		}
		calls = append(calls, call{id, n})
	})
	ctx := t.Context()
	hasModel := func(id string) bool { return slices.Contains(e.applied(id, SourceAI), "model=DCP-T720DW") }

	if err := e.svc.RejectApplied(ctx, "op@example.test", "a1", "model", "DCP-T720DW", SourceAI); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if len(calls) != 0 || hasModel("a1") {
		t.Fatalf("calls %+v, model kept %v: a rejection wakes nothing and withdraws", calls, hasModel("a1"))
	}
	if err := e.svc.UndoRejectApplied(ctx, "op@example.test", "a1", "model", "DCP-T720DW", SourceAI); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != (call{"a1", 0}) {
		t.Fatalf("calls %+v: the undo wakes the pass for a1, after its write committed", calls)
	}
	e.pass()
	if !hasModel("a1") {
		t.Error("the undone value is not back after the pass it woke")
	}

	for _, id := range []string{"a1", "a2", "a3"} { // three rejections (3 of 4) demote the field everywhere
		if err := e.svc.RejectApplied(ctx, "op@example.test", id, "model", "DCP-T720DW", SourceAI); err != nil {
			t.Fatal(err)
		}
	}
	e.pass()
	if hasModel("a4") {
		t.Fatal("the demoted field still applies")
	}
	state = `SELECT count(*) FROM inv_identity_tally WHERE source = 'ai' AND field = 'model'`
	if _, err := e.svc.ResetIdentityGate(ctx, "admin@example.test", SourceAI, "model"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[1] != (call{"", 0}) {
		t.Fatalf("calls %+v: the reset wakes the pass for every device, after its write committed", calls)
	}
	e.pass()
	if !hasModel("a4") {
		t.Error("the reset field is not back after the pass it woke")
	}

	if _, err := e.svc.WithdrawSource(ctx, "admin@example.test", SourceAI, "test"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetSourceOn(ctx, "admin@example.test", SourceAI, false); err != nil {
		t.Fatal(err)
	}
	e.pass()
	if len(calls) != 2 || hasModel("a4") {
		t.Fatalf("calls %+v: switching off wakes nothing and withdraws", calls)
	}
	state = `SELECT count(*) FROM inv_recog_state WHERE key = 'applied:ai'`
	if err := e.svc.SetSourceOn(ctx, "admin@example.test", SourceAI, true); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 || calls[2] != (call{"", 0}) {
		t.Fatalf("calls %+v: switching on wakes the pass for every device, after its write committed", calls)
	}
	e.pass()
	if !hasModel("a4") || len(f.calls) != 1 {
		t.Errorf("model back %v, AI calls %d: the woken pass applies again from the kept reading, with no call", hasModel("a4"), len(f.calls))
	}
}

// A write that fails calls no hook: nothing committed, so nothing is to be derived again.
func TestReapplyHookNotCalledWhenTheWriteFails(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "model", "DCP-T720DW", SourceAI); err != nil {
		t.Fatal(err)
	}
	called := 0
	e.svc.OnReapply(SourceAI, func(context.Context, string) { called++ })
	e.exec(`DROP TABLE core_audit`) // every one of these writes ends with its audit row: each fails and rolls back
	ctx := t.Context()
	if err := e.svc.UndoRejectApplied(ctx, "op@example.test", "a1", "model", "DCP-T720DW", SourceAI); err == nil {
		t.Error("undo wrote without its audit row")
	}
	if _, err := e.svc.ResetIdentityGate(ctx, "admin@example.test", SourceAI, "model"); err == nil {
		t.Error("reset wrote without its audit row")
	}
	if err := e.svc.SetSourceOn(ctx, "admin@example.test", SourceAI, true); err == nil {
		t.Error("switch on wrote without its audit row")
	}
	if called != 0 {
		t.Errorf("the hook ran %d times after writes that failed", called)
	}
	if n := e.count(`SELECT count(*) FROM inv_identity_rejected`); n != 1 {
		t.Errorf("rejections %d: the failed undo rolled back", n)
	}
}

// One text whose maker contradicts the maker a source states (a web server line answering for its network chip) takes only its own
// values out: the model another text gives stays.
func TestAIContradictingTextDropsOnlyItsOwnValues(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	e.device("a1", "", "snmp", "HP")
	desc, banner := "HP ProCurve J9773A Switch 2530-24G-PoEP", "Realtek/8.1 UPnP/1.0"
	e.say("a1", "sysdescr", desc, e.now)
	e.say("a1", "ssdpserver", banner, e.now)
	f.answers[desc] = TextReading{Maker: "HP", Model: "J9773A", Confidence: "high"}
	f.answers[banner] = TextReading{Maker: "Realtek", Confidence: "high"}
	e.pass()
	got := e.applied("a1", SourceAI)
	if len(f.calls) != 1 || !slices.Contains(got, "model=J9773A") || slices.Contains(got, "vendor=Realtek") {
		t.Errorf("applied %v after %d calls: the model stays, Realtek goes", got, len(f.calls))
	}
}

// A value the text holds is one or more whole runs of its letters and digits, side by side.
func TestAITextHoldsWholeRunsOnly(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text, maker, model string
		want               []string
	}{
		{"Apache/2.4 PHP/7.4", "HP", "", nil},
		{"NETGEAR R7000P UPnP/1.0", "NETGEAR", "R7000", []string{"vendor"}},
		{"ty=Brother DCP-T720DW", "Brother", "DCP-T720DW", []string{"vendor", "model"}},
		{"Juniper Networks, Inc. ex2200-24t-4g", "Juniper Networks", "ex2200-24t-4g", []string{"vendor", "model"}},
	} {
		var got []string
		for _, v := range textValues(KeptReading{Maker: c.maker, Model: c.model, Confidence: "high"}, saysText{kind: "mdns", hash: "h", text: c.text}, nil) {
			got = append(got, v.Field)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.text, got, c.want)
		}
	}
}

// A call refused for one text (a hook's block, an answer out of format) is tried again one text a call in the same pass: the others are
// read, and only the refused text waits a day.
func TestAIRefusedBatchRetriesOneByOne(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	texts := []string{"mfg=Brother", "mdl=DCP-T720DW", "ty=bad text"}
	for i, x := range texts {
		id := string(rune('a' + i))
		e.device(id, "", "", "")
		e.say(id, "mdns", x, e.now)
	}
	e.say("c", "mdns", "mfg=Canon", e.now) // four texts: one call
	f.refuse = "ty=bad text"
	e.pass()
	if len(f.calls) != 5 || len(f.kept) != 3 {
		t.Fatalf("calls %d, kept %d: one refused call of four, then one call per text", len(f.calls), len(f.kept))
	}
	e.pass()
	if len(f.calls) != 5 {
		t.Errorf("calls %d: the refused text waits a day", len(f.calls))
	}
	e.now = e.now.Add(25 * time.Hour)
	e.exec(`UPDATE inv_says SET last_seen = ?`, e.ts())
	e.pass()
	if len(f.calls) != 6 || len(f.calls[5]) != 1 || f.calls[5][0].Text != "ty=bad text" {
		t.Errorf("calls %+v: after a day it is asked again, alone", f.calls[5:])
	}
}

// A safety limit of the ai module that stops one call (the run limit, the repeat limit, a question asked before) is that call's: the
// pass goes on with the next texts instead of ending at the same text every hour.
func TestAIIdentityPass_ARefusedTextDoesNotStopThePass(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	for i := range 7 { // two calls' worth of texts
		id := string(rune('a' + i))
		e.device(id, "", "", "")
		e.say(id, "mdns", "mfg=Maker"+id, e.now)
	}
	f.limit = "mfg=Makera"
	e.pass()
	if len(f.calls) != 2 || len(f.kept) < 2 {
		t.Fatalf("calls %d, kept %d: the pass stopped at the call the run limit stopped", len(f.calls), len(f.kept))
	}
}

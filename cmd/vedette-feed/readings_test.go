package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cvereadings"
)

// readingModel answers each record with what its text states ("WidgetN before 2.0."): one product, one fixed release. A record that
// says "decline" is refused, one that says "busy" is turned away once with a 429.
type readingModel struct {
	t     *testing.T
	mu    sync.Mutex
	asked []string
	busy  map[string]bool
}

func (m *readingModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Model    string `json:"model"`
		Thinking struct {
			Type string `json:"type"`
		} `json:"thinking"`
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(body, &req)
	if req.Model != rdModel || req.Thinking.Type != "adaptive" || r.Header.Get("x-api-key") != "test-key" || bytes.Contains(body, []byte(`temperature`)) {
		m.t.Errorf("request %s", body)
	}
	var rec struct {
		CVE  string `json:"cve"`
		Text string `json:"text"`
	}
	text := strings.TrimSuffix(strings.TrimPrefix(req.Messages[0].Content, "<record>\n"), "\n</record>")
	_ = json.Unmarshal([]byte(text), &rec)
	m.mu.Lock()
	m.asked = append(m.asked, rec.CVE)
	turnAway := strings.Contains(rec.Text, "busy") && !m.busy[rec.CVE]
	m.busy[rec.CVE] = true
	m.mu.Unlock()
	if turnAway {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	name, _, _ := strings.Cut(rec.Text, " ")
	stop, content := "end_turn", []map[string]string{{"type": "thinking", "thinking": "…"}, {"type": "text", "text": answerOf(product("Acme", name, before("2.0")))}}
	if strings.Contains(rec.Text, "decline") {
		stop, content = "refusal", nil
	}
	ans, _ := json.Marshal(map[string]any{"content": content, "stop_reason": stop, "usage": map[string]int{"input_tokens": 1000, "output_tokens": 200}})
	_, _ = w.Write(ans)
}

type readingWorld struct {
	t                *testing.T
	dir, base, state string
	unread           string
	model            *readingModel
	out              string
	runs             int
}

func newReadingWorld(t *testing.T) *readingWorld {
	t.Helper()
	d := t.TempDir()
	w := &readingWorld{t: t, dir: d, base: filepath.Join(d, "base"), state: filepath.Join(d, "state"), unread: filepath.Join(d, "unread.jsonl"),
		model: &readingModel{t: t, busy: map[string]bool{}}}
	if err := os.MkdirAll(w.base, 0o750); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(w.model)
	t.Cleanup(srv.Close)
	old := rdAPIBase
	rdAPIBase = srv.URL
	t.Cleanup(func() { rdAPIBase = old })
	return w
}

func unreadRecord(n int, day, text string) cvereadings.Record {
	return cvereadings.Record{CVE: fmt.Sprintf("CVE-2026-%04d", n), Assigner: "mitre", Published: day, Reason: cvereadings.ReasonWords, Text: text}
}

func (w *readingWorld) list(records ...cvereadings.Record) {
	var b bytes.Buffer
	for _, r := range records {
		line, _ := json.Marshal(r)
		b.Write(append(line, '\n'))
	}
	if err := os.WriteFile(w.unread, b.Bytes(), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// run runs the command and returns its summary and the records asked about.
func (w *readingWorld) run(args ...string) (string, []string) {
	w.t.Helper()
	w.runs++
	w.out = filepath.Join(w.dir, fmt.Sprintf("out%d", w.runs))
	w.model.asked = nil
	var stdout, stderr bytes.Buffer
	args = append([]string{"--unread", w.unread, "--base", w.base, "--state", w.state, "--out", w.out}, args...)
	if err := runReadings(context.Background(), args, &stdout, &stderr, func(string) string { return "test-key" }); err != nil {
		w.t.Fatalf("readings: %v %s", err, stderr.String())
	}
	return stdout.String(), w.model.asked
}

// publish makes the run's file and ledger the base release's.
func (w *readingWorld) publish() {
	for _, n := range []string{cvereadings.File, cvereadings.LedgerFile} {
		data, err := os.ReadFile(filepath.Join(w.out, n)) //nolint:gosec // a file of this test
		if err != nil {
			w.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.base, n), data, 0o600); err != nil { //nolint:gosec // G703: a file of this test's own directory
			w.t.Fatal(err)
		}
	}
}

func (w *readingWorld) published() []string {
	f, ok, err := readBaseReadings(w.out)
	if err != nil || !ok {
		return nil
	}
	var out []string
	for _, r := range f.Readings {
		out = append(out, r.CVE)
	}
	return out
}

// A record is read once: an answer of a reading, a refusal and a record skipped by a rule are never paid for again, also when the
// state between runs is lost and only the released ledger is left.
func TestReadings_EachRecordIsReadOnce(t *testing.T) {
	w := newReadingWorld(t)
	nvd := unreadRecord(5, "2026-12-05", "Widgetfive before 2.0.")
	nvd.NVD = []cvereadings.NVDRow{{Vendor: "acme", Product: "widgetfive", EndExcl: "2.0"}}
	distro := unreadRecord(6, "2026-12-06", "Widgetsix before 2.0.")
	distro.Assigner = "redhat"
	exploited := unreadRecord(1, "2025-01-01", "Widgetone before 2.0.")
	exploited.Exploited = true
	records := []cvereadings.Record{exploited, unreadRecord(2, "2026-12-02", "Widgettwo before 2.0, decline."),
		unreadRecord(3, "2026-12-03", "Widgetthree before 2.0."), unreadRecord(4, "2026-12-04", "A login page has XSS."), nvd, distro}
	w.list(records...)
	report, asked := w.run("--calls", "1")
	if want := []string{"CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"}; !slices.Equal(asked, want) {
		t.Fatalf("asked %v, want the exploited first, then the newest: %v", asked, want)
	}
	if got := w.published(); !slices.Equal(got, []string{"CVE-2026-0001", "CVE-2026-0003"}) {
		t.Fatalf("published %v\n%s", got, report)
	}
	w.publish()
	if err := os.RemoveAll(w.state); err != nil {
		t.Fatal(err)
	}
	report, asked = w.run()
	if len(asked) != 0 || !strings.Contains(report, "Nothing changed") {
		t.Fatalf("asked again %v:\n%s", asked, report)
	}
	if _, err := os.Stat(filepath.Join(w.out, cvereadings.File)); err == nil {
		t.Error("a file of no change")
	}
	// the record's text changed: it is read again
	records[2].Text = "Widgetthree before 2.0 and more."
	w.list(records...)
	if _, asked = w.run(); !slices.Equal(asked, []string{"CVE-2026-0003"}) {
		t.Fatalf("asked %v", asked)
	}
	// a newer prompt reads again only what gave nothing
	l := ledger{}
	if _, err := l.readFile(filepath.Join(w.base, cvereadings.LedgerFile)); err != nil {
		t.Fatal(err)
	}
	for cve, e := range l {
		e.Prompt = rdPrompt - 1
		l[cve] = e
	}
	packed, err := l.packed()
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(w.base, cvereadings.LedgerFile), packed, 0o600)
	_ = os.RemoveAll(w.state)
	records[2].Text = "Widgetthree before 2.0."
	w.list(records...)
	if _, asked = w.run(); !slices.Equal(asked, []string{"CVE-2026-0002"}) {
		t.Fatalf("asked %v", asked)
	}
	// the maintainer takes a reading out
	list := filepath.Join(w.dir, "withdrawn.txt")
	_ = os.WriteFile(list, []byte("# wrong product\nCVE-2026-0001\n"), 0o600)
	w.run("--withdrawn", list)
	if got := w.published(); !slices.Equal(got, []string{"CVE-2026-0003"}) {
		t.Errorf("published %v", got)
	}
}

// Calls in flight never pass the cap, a 429 is tried again after the wait it names, and a cut line of the state's ledger is left out.
func TestReadings_TheCapAndTheRetries(t *testing.T) {
	w := newReadingWorld(t)
	var records []cvereadings.Record
	for i := range 200 {
		records = append(records, unreadRecord(1000+i, "2026-12-01", fmt.Sprintf("Widget%d before 2.0.", i)))
	}
	w.list(records...)
	report, asked := w.run("--cap-usd", "0.01", "--calls", "40")
	b, err := loadBudget(filepath.Join(w.state, rdBudgetFile), time.Now().UTC().Format(time.DateOnly))
	if err != nil || b.SpentNano > 1e7 || len(asked) == 0 || len(asked) == len(records) || !strings.Contains(report, "cap") {
		t.Fatalf("spent %d of 1e7 on %d calls (%v):\n%s", b.SpentNano, len(asked), err, report)
	}
	f, err := os.OpenFile(filepath.Join(w.state, rdStateLedger), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"cve":"CVE-2026-1`)
	_ = f.Close()
	paid := len(asked)
	_, asked = w.run("--cap-usd", "1", "--max-new", "0")
	if len(asked) != len(records)-paid {
		t.Errorf("asked %d after %d of %d", len(asked), paid, len(records))
	}

	var waited []time.Duration
	c := newRDCaller("test-key", 1e9, &aiBudget{})
	c.persist = func() error { return nil }
	c.wait = func(_ context.Context, d time.Duration) error { waited = append(waited, d); return nil }
	body, _ := rdRequest(sentTextOf(unreadRecord(1, "2026-12-01", "Widget before 2.0, busy.")))
	a, err := c.ask(context.Background(), "", body, rdMaxTokens)
	if err != nil || a.stop != "end_turn" || !slices.Equal(waited, []time.Duration{7 * time.Second}) || c.runNano != 1000*rdInNano+200*rdOutNano {
		t.Errorf("answer %+v after %v, cost %d, %v", a, waited, c.runNano, err)
	}
}

// The readings join a release like a pack: the new file is signed and verified, its ledger is an asset, a later release carries both,
// a ledger that is not the one named is refused, and a release without them reads as before.
func TestReadingsRelease(t *testing.T) {
	secret, pub := signTestKey(t)
	env := func(string) string { return secret }
	w := newReadingWorld(t)
	w.list(unreadRecord(1, "2026-12-01", "Widgetone before 2.0."))
	w.run()
	f := newReviewFixture(t)
	f.readings = w.out
	plan, summary := f.carryRun(t)
	if !plan.Release || !slices.Equal(plan.Files, []string{"research.json", cvereadings.File}) || !slices.Equal(plan.Assets, []string{cvereadings.LedgerFile}) ||
		!strings.Contains(summary, "1 readings") {
		t.Fatalf("plan %+v\n%s", plan, summary)
	}
	var out bytes.Buffer
	sign := func() {
		if err := runSign([]string{"--dir", f.out, "--pubkey", pub}, &out, &out, env); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(dir string) error { return runVerify([]string{"--dir", dir, "--pubkey", pub}, &out, &out) }
	sign()
	if err := verify(f.out); err != nil {
		t.Fatal(err)
	}
	// the published release is the next one's base
	published := f.out
	f.base, f.out, f.readings = published, filepath.Join(t.TempDir(), "next"), ""
	if plan, _ = f.carryRun(t); plan.Release {
		t.Fatalf("a release with nothing new: %+v", plan)
	}
	_, f.pack, _, _ = newPackWorld(t).build()
	plan, _ = f.carryRun(t)
	if !slices.Contains(plan.Signed, cvereadings.File) || !slices.Equal(plan.Assets, []string{cvereadings.LedgerFile}) {
		t.Fatalf("not carried: %+v", plan)
	}
	sign()
	if err := verify(f.out); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(f.out, cvereadings.LedgerFile), []byte("other"), 0o600)
	if err := verify(f.out); err == nil {
		t.Error("verify took a ledger the file does not name")
	}
	// nor does a release carry it: the check of what is published would fail on it
	h := newReviewFixture(t)
	for _, n := range []string{cvereadings.File, cvereadings.File + ".minisig", cvereadings.LedgerFile} {
		data, err := os.ReadFile(filepath.Join(f.out, n)) //nolint:gosec // a file of this test
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(h.base, n), data, 0o600) //nolint:gosec // G703: a file of this test's own directory
	}
	_, h.pack, _, _ = newPackWorld(t).build()
	if plan, _ = h.carryRun(t); !slices.Contains(plan.Files, cvereadings.File) || len(plan.Assets) != 0 {
		t.Errorf("plan %+v", plan)
	}
	// a job's file whose ledger is not the one it names is not released
	_ = os.WriteFile(filepath.Join(w.out, cvereadings.LedgerFile), []byte("other"), 0o600)
	g := newReviewFixture(t)
	g.readings = w.out
	if plan, summary := g.carryRun(t); plan.Release || !strings.Contains(summary, "not released") {
		t.Errorf("plan %+v\n%s", plan, summary)
	}
}

func TestReadingsBounds(t *testing.T) {
	t.Parallel()
	reading := func(i int, vendor, name string) cvereadings.Reading {
		return cvereadings.Reading{CVE: fmt.Sprintf("CVE-2026-%04d", i), Model: rdModelFamily, Day: "2026-12-01",
			Affected: []cvereadings.Affected{{Vendor: vendor, Product: name, Versions: []cvereadings.Version{{Version: "0", LessThan: "2.0"}}}}}
	}
	var old []cvereadings.Reading
	for i := range 1000 {
		old = append(old, reading(1000+i, "Acme", "Widget"))
	}
	if got, notes := bounded(old, old[:900], nil, nil); len(got) != 1000 || len(notes) != 1 {
		t.Errorf("a loss of 100 of 1000: %d kept, %v", len(got), notes)
	}
	if got, notes := bounded(old, old[:970], nil, nil); len(got) != 970 || len(notes) != 0 {
		t.Errorf("a loss of 30: %d, %v", len(got), notes)
	}
	next := slices.Clone(old)
	for i := range 101 {
		next = append(next, reading(3000+i, "Flood", fmt.Sprintf("Thing%d", i)))
	}
	next = append(next, reading(4000, "Other", "Gadget"))
	if got, notes := bounded(old, next, nil, nil); len(got) != 1001 || len(notes) != 1 {
		t.Errorf("a maker's 101 new products: %d, %v", len(got), notes)
	}
	var answered []cvereadings.Record
	for _, r := range old[:60] {
		answered = append(answered, cvereadings.Record{CVE: r.CVE, Text: "Widget before 1.5.", NVD: []cvereadings.NVDRow{{Vendor: "acme", Product: "widget", EndExcl: "1.5"}}})
	}
	if got, notes := bounded(old[:999], next, nil, answered); len(got) != 999 || len(notes) != 1 {
		t.Errorf("NVD says the readings are wrong: %d, %v", len(got), notes)
	}
}

// The questions of a run are written without a call, and answers from files go the way an API answer goes: an unknown key, a
// second answer and one that is not the schema are left out, and what has no answer stays due.
func TestReadings_AnsweredFromFiles(t *testing.T) {
	w := newReadingWorld(t)
	nvd := unreadRecord(9, "2026-12-01", "Widgetnine before 2.0.")
	nvd.NVD = []cvereadings.NVDRow{{Vendor: "acme", Product: "widgetnine", EndExcl: "2.0"}}
	w.list(unreadRecord(1, "2026-12-01", "Widgetone before 2.0."), unreadRecord(2, "2026-12-02", "Widgettwo before 2.0."),
		unreadRecord(3, "2026-12-03", "Widgetthree before 2.0."), nvd)
	dir := filepath.Join(w.dir, "work")
	var out bytes.Buffer
	run := func(args ...string) string {
		out.Reset()
		args = append([]string{"--unread", w.unread, "--base", w.base, "--state", w.state, "--mix-eval", "5"}, args...)
		if err := runReadings(context.Background(), args, &out, &out, func(string) string { return "" }); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	run("--questions", dir)
	data, err := os.ReadFile(filepath.Join(dir, "questions-001.jsonl")) //nolint:gosec // a file of this test
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 || strings.Contains(string(data), "endExcluding") {
		t.Fatalf("questions: %s", data)
	}
	if ins, _ := os.ReadFile(filepath.Join(dir, "INSTRUCTIONS.md")); !strings.Contains(string(ins), rdSystem) || !strings.Contains(string(ins), pageSchema) { //nolint:gosec // a file of this test
		t.Error("the instructions miss a prompt or a schema")
	}
	var answers []string
	for _, l := range lines {
		var q question
		_ = json.Unmarshal([]byte(l), &q)
		cve, _, _ := strings.Cut(q.Key, "#")
		name := map[string]string{"CVE-2026-0001": "Widgetone", "CVE-2026-0002": "Widgettwo", "CVE-2026-0009": "Widgetnine"}[cve]
		answer := answerOf(product("Acme", name, before("2.0")))
		switch cve {
		case "CVE-2026-0002":
			answer = `{"products":[],"note":"x"}`
		case "CVE-2026-0003":
			continue
		}
		line := fmt.Sprintf(`{"key":%q,"answer":%s}`, q.Key, answer)
		answers = append(answers, line)
		if cve == "CVE-2026-0001" {
			answers = append(answers, line, `{"key":"CVE-2026-7777#0","answer":{"products":[]}}`)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "answers-001.jsonl"), []byte(strings.Join(answers, "\n")), 0o600)
	w.out = filepath.Join(w.dir, "done")
	report := run("--answers", dir, "--model", "claude-haiku-5-5", "--out", w.out)
	if got := w.published(); !slices.Equal(got, []string{"CVE-2026-0001", "CVE-2026-0009"}) {
		t.Fatalf("published %v\n%s", got, report)
	}
	for _, want := range []string{"1 answers left out: not the schema", "a second answer", "not asked (unknown", "agrees with NVD", "2 left"} {
		if !strings.Contains(report, want) {
			t.Errorf("the report lacks %q:\n%s", want, report)
		}
	}
	if len(w.model.asked) != 0 {
		t.Error("a model was called")
	}
}

// A run asks about --max-new records at most, the exploited and the newest first, and says how many wait: a lost ledger is read
// over the days.
func TestReadings_ABacklogIsNotReadInOneRun(t *testing.T) {
	w := newReadingWorld(t)
	var records []cvereadings.Record
	for i := range 200 {
		records = append(records, unreadRecord(1000+i, "2026-12-01", fmt.Sprintf("Widget%d before 2.0.", i)))
	}
	records[7].Exploited = true
	w.list(records...)
	report, asked := w.run("--cap-usd", "5", "--calls", "1")
	if len(asked) != rdMaxNew || asked[0] != "CVE-2026-1007" || asked[1] != "CVE-2026-1199" || !strings.Contains(report, "50 records wait") {
		t.Errorf("asked %d, first %v:\n%s", len(asked), asked[:min(2, len(asked))], report)
	}
}

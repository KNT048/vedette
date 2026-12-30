package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/namemap"
	"github.com/knt048/vedette/modules/ai/provider"
	"github.com/knt048/vedette/modules/findings"
)

// TestNamesRun runs the names step with the arguments of VEDETTE_NAMES_ARGS (one a line), for measuring by hand.
func TestNamesRun(t *testing.T) {
	args := os.Getenv("VEDETTE_NAMES_ARGS")
	if args == "" {
		t.Skip("VEDETTE_NAMES_ARGS")
	}
	if err := newNamesRunner(os.Stdout).run(context.Background(), strings.Split(strings.TrimSpace(args), "\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
}

func testCatalogue(more ...[2]string) *findings.NameCatalogue {
	var names []findings.OutsideName
	for _, p := range append([][2]string{{"rarlab", "winrar"}, {"videolan", "vlc_media_player"}, {"acme", "tunnel"}}, more...) {
		names = append(names, findings.OutsideName{CatalogueName: findings.CatalogueName{Vendor: p[0], Product: p[1], CVEs: 2},
			MatchVendor: p[0], MatchProduct: p[1]})
	}
	return findings.NewNameCatalogue(names)
}

// A model that answers the first candidate for every program but those named "Skipped", "none" for "Nothing".
func fakeNamesModel(t *testing.T, calls *int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || r.Header.Get("x-api-key") != "k" {
			t.Errorf("request: %v", err)
		}
		*calls++
		if strings.HasPrefix(req.Messages[0].Content, "<pairs>") {
			answer(w, []namesVerdict{{Index: 1, Is: "same"}, {Index: 2, Is: "no"}})
			return
		}
		var items []namesChoice
		for _, l := range strings.Split(req.Messages[0].Content, "\n") {
			var p namesProgram
			if json.Unmarshal([]byte(l), &p) != nil {
				continue
			}
			c := namesChoice{Index: p.Index, Choice: "c1", Match: "exact"}
			if strings.Contains(p.Name, "Nothing") {
				c.Choice = "none"
			}
			items = append(items, c)
		}
		answer(w, items)
	}))
}

func answer[T any](w http.ResponseWriter, items []T) {
	text, _ := json.Marshal(map[string]any{"items": items})
	_ = json.NewEncoder(w).Encode(map[string]any{"stop_reason": "end_turn", "content": []map[string]any{{"type": "text", "text": string(text)}},
		"usage": map[string]any{"input_tokens": 100, "output_tokens": 20}})
}

func TestNames_AskedOnceAndPublishedAsHashes(t *testing.T) {
	t.Parallel()
	pkgs := []indexPackage{
		{id: "RARLab.WinRAR", name: "WinRAR"},      // the box's own names reach it
		{id: "Weather.Desk", name: "Weather Desk"}, // nothing like it
		{id: "Someone.VLCHelper", name: "VLC helper Nothing", publishers: []string{"someone"}, names: []string{"vlchelpernothing"}},
		{id: "Acme.Tunnel", name: "Tunnel Studio", publishers: []string{"acmeinc"}, names: []string{"acmetunnel"}},
	}
	var n namesCounts
	asks, spelled, err := indexNames(t.Context(), pkgs, testCatalogue(), &n)
	if err != nil || len(asks) != 2 || n.Reached != 1 || n.NoCandidate != 1 {
		t.Fatalf("asks %d, %+v, %v", len(asks), n, err)
	}
	calls := 0
	srv := fakeNamesModel(t, &calls)
	defer srv.Close()
	caller := &namesCaller{client: srv.Client(), base: srv.URL, key: provider.NewSecret("k"), capNano: 1e9, sleep: sleepCtx}
	ledger := map[string]*nameEntry{}
	var journal bytes.Buffer
	if err := askNames(t.Context(), caller, asks, ledger, &journal, "2026-12-29", &n); err != nil || n.Asked != 2 || calls != 1 {
		t.Fatalf("asked %+v in %d calls, %v", n, calls, err)
	}
	for _, a := range asks {
		if dueName(a, ledger[a.key]) {
			t.Errorf("%s is asked twice", a.ref)
		}
	}
	all := func(communityfeed.IdentityKey) bool { return true }
	if early := publishedNames(ledger, nil, spelled, all, nil); len(early) != 0 {
		t.Fatalf("an unchecked choice is published: %v", early)
	}
	if err := checkNames(t.Context(), caller, uncheckedNames(asks, ledger), ledger, &journal, func(communityfeed.IdentityKey) string { return "A tunnel server." }, &n); err != nil || calls != 2 {
		t.Fatalf("check: %d calls, %v", calls, err)
	}
	if left := uncheckedNames(asks, ledger); len(left) != 0 {
		t.Errorf("checked twice: %d", len(left))
	}
	got := publishedNames(ledger, nil, spelled, all, nil)
	if len(got) == 0 {
		t.Fatal("nothing published")
	}
	for _, e := range got {
		if e.Product != "tunnel" || e.Fit != namemap.FitExact || e.Check() != nil {
			t.Errorf("entry %+v", e)
		}
	}
	want := namemap.Hash("acmeinc", "acmetunnel")
	found := false
	for _, e := range got {
		found = found || e.Hash == want
	}
	if !found {
		t.Error("the registry's spelling is not published")
	}
	file, _ := json.Marshal(got)
	enc, err := encodeLedger(ledger)
	if err != nil || strings.Contains(strings.ToLower(string(file)), "acmetunnel") || len(enc) == 0 {
		t.Fatalf("a name in the file: %s, %v", file, err)
	}
	// withdrawn, or gone from the catalogue: not published
	k := got[0].Key()
	w := map[string]bool{}
	w[got[0].Hash+"\x00"+shortKey(k)] = true // one spelling
	if left := publishedNames(ledger, nil, spelled, func(communityfeed.IdentityKey) bool { return true }, w); len(left) != 0 {
		t.Errorf("withdrawn entries stay: %v", left)
	}
	if left := publishedNames(ledger, nil, spelled, func(communityfeed.IdentityKey) bool { return false }, nil); len(left) != 0 {
		t.Errorf("entries of a product the catalogue lost stay: %v", left)
	}
}

// A name without a product is asked again only when a product really like it appears.
func TestNames_AskedAgainOnlyForALikeProduct(t *testing.T) {
	t.Parallel()
	pkgs := []indexPackage{{id: "Someone.VLCHelper", name: "VLC helper Nothing"}}
	ask := func(cat *findings.NameCatalogue) *nameAsk {
		var n namesCounts
		asks, _, err := indexNames(t.Context(), pkgs, cat, &n)
		if err != nil || len(asks) != 1 {
			t.Fatal(len(asks), err)
		}
		return asks[0]
	}
	e := entryOf(ask(testCatalogue()), namesChoice{Choice: "none"}, true, "2026-12-29")
	if dueName(ask(testCatalogue([2]string{"other", "vlc_remote_control"})), e) {
		t.Error("a product only partly like the program asks again")
	}
	if !dueName(ask(testCatalogue([2]string{"someone", "vlc_helper"})), e) {
		t.Error("a product of the program's own words does not ask again")
	}
}

func TestNamesCaller_StopsAtItsCap(t *testing.T) {
	t.Parallel()
	calls := 0
	srv := fakeNamesModel(t, &calls)
	defer srv.Close()
	caller := &namesCaller{client: srv.Client(), base: srv.URL, key: provider.NewSecret("k"), capNano: 1000, sleep: func(context.Context, time.Duration) error { return nil }}
	if _, err := askModel[namesProgram, namesChoice](t.Context(), caller, chooseQuestion, []namesProgram{{Index: 1, Name: "x"}}); !errors.Is(err, errNamesCap) || calls != 0 {
		t.Fatalf("%v after %d calls", err, calls)
	}
}

// A name a box sent is opened with the run's key, asked once, and stands in the ledger only under the run's secret.
func TestNames_WhatABoxSentStandsNowhere(t *testing.T) {
	t.Parallel()
	public, private, err := communityfeed.NewNamesKey()
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := communityfeed.SealNames(public, []communityfeed.StuckName{{Publisher: "acme", Name: "secret tunnel", Why: communityfeed.StuckNoProduct},
		{Publisher: "acme", Name: "tunnel", Why: communityfeed.StuckVersion, Shape: communityfeed.ShapeBrackets}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, b := range map[string][]byte{"a.json": body, "b.json": body, "junk.json": []byte(`{"schema":"x"}`)} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n := namesCounts{shapes: map[string]int{}}
	asks, err := submissionAsks(dir, private, testCatalogue(), &n)
	if err != nil || len(asks) != 1 || n.Unreadable != 1 || n.shapes[communityfeed.ShapeBrackets] != 2 {
		t.Fatalf("asks %d, %+v, %v", len(asks), n, err)
	}
	e := checkedName(t, asks[0])
	line, _ := json.Marshal(e)
	plainHash := namemap.Hash("acme", "secret tunnel")
	if e.Key == plainHash || strings.Contains(string(line), "secret") || slices.Contains(e.Shown, shortKey(asks[0].cands[0].Key)) {
		t.Errorf("the ledger says what was sent: %s", line)
	}
	got := publishedNames(map[string]*nameEntry{e.Key: e}, nil, nil, func(communityfeed.IdentityKey) bool { return true }, nil)
	if len(got) != 1 || got[0].Hash != plainHash {
		t.Errorf("published %+v", got)
	}
	if dueName(asks[0], e) {
		t.Error("asked again")
	}
	if none, err := submissionAsks(dir, "", testCatalogue(), &n); none != nil || err != nil {
		t.Error("read without a key")
	}
}

// checkedName is the ledger's line of a after both questions, each answered for the program itself.
func checkedName(t *testing.T, a *nameAsk) *nameEntry {
	t.Helper()
	calls := 0
	srv := fakeNamesModel(t, &calls)
	defer srv.Close()
	caller := &namesCaller{client: srv.Client(), base: srv.URL, key: provider.NewSecret("k"), capNano: 1e9, sleep: sleepCtx}
	ledger := map[string]*nameEntry{a.key: entryOf(a, namesChoice{Choice: candidateID(0), Match: namemap.FitExact}, true, "2026-12-29")}
	n := namesCounts{}
	if err := checkNames(t.Context(), caller, []*nameAsk{a}, ledger, io.Discard, func(communityfeed.IdentityKey) string { return "" }, &n); err != nil {
		t.Fatal(err)
	}
	return ledger[a.key]
}

// testIndex writes a winget index of these packages (id, name, publisher).
func testIndex(t *testing.T, path string, pkgs ...[3]string) {
	t.Helper()
	_ = os.Remove(path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	exec := func(q string, args ...any) {
		if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE packages (rowid INTEGER PRIMARY KEY, id TEXT, name TEXT, latest_version TEXT)`)
	exec(`CREATE TABLE norm_publishers2 (norm_publisher TEXT, package INTEGER)`)
	exec(`CREATE TABLE norm_names2 (norm_name TEXT, package INTEGER)`)
	for i, p := range pkgs {
		exec(`INSERT INTO packages VALUES (?, ?, ?, '1.0')`, i+1, p[0], p[1])
		exec(`INSERT INTO norm_publishers2 VALUES (?, ?)`, p[2], i+1)
	}
}

// A release after a release: what was paid for comes from the base release's ledger, a run with nothing new writes no file, the
// version counts on from the base's, and a run that would take many names away keeps them.
func TestNames_RunsOnFromTheReleaseBefore(t *testing.T) {
	t.Parallel()
	calls := 0
	srv := fakeNamesModel(t, &calls)
	defer srv.Close()
	dir := t.TempDir()
	index := filepath.Join(dir, "index.db")
	testIndex(t, index, [3]string{"Acme.Tunnel", "Tunnel Studio", "acme"})
	now := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	cat := namesCatalogue{example: func(communityfeed.IdentityKey) string { return "CVE-2026-1234" }, about: func(communityfeed.IdentityKey) string { return "A tunnel." }}
	for _, p := range [][2]string{{"acme", "tunnel"}, {"acme", "mailer"}} {
		cat.names = append(cat.names, findings.OutsideName{CatalogueName: findings.CatalogueName{Vendor: p[0], Product: p[1], CVEs: 2}, MatchVendor: p[0], MatchProduct: p[1]})
	}
	runs := 0
	run := func(base string, more ...string) (string, *namemap.Map) {
		t.Helper()
		runs++
		out := filepath.Join(dir, fmt.Sprint("out", runs))
		r := &namesRunner{client: srv.Client(), base: srv.URL, now: func() time.Time { return now }, sleep: sleepCtx, key: provider.NewSecret("k"), out: io.Discard, cat: &cat}
		args := append([]string{"--state", filepath.Join(dir, fmt.Sprint("state", runs)), "--winget", index, "--catalogue-db", "unused", "--out", out}, more...)
		if base != "" {
			args = append(args, "--base", base)
		}
		if err := r.run(t.Context(), args, io.Discard); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(out, namemap.File)) //nolint:gosec // a file of this test's own directory
		if err != nil {
			return out, nil
		}
		m, _, err := namemap.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		return out, &m
	}
	first, m := run("")
	if m == nil || m.Version != "2026.12.29.1" || len(m.Names) == 0 || calls != 2 {
		t.Fatalf("first: %+v after %d calls", m, calls)
	}
	if _, again := run(first); again != nil || calls != 2 {
		t.Fatalf("nothing new: %+v after %d calls", again, calls)
	}
	testIndex(t, index, [3]string{"Acme.Tunnel", "Tunnel Studio", "acme"}, [3]string{"Acme.Mailer", "Mailer Studio", "acme"})
	_, next := run(first)
	if next == nil || next.Version != "2026.12.29.2" || len(next.Names) <= len(m.Names) || calls != 4 {
		t.Fatalf("a new name: %+v after %d calls", next, calls)
	}
}

// A run that cannot read what boxes send says so, in the summary and as a warning: with a private key that is not the other half of
// the one they seal for, their lists are skipped like anything else that does not open, and a box sends a name once.
func TestNames_SaysThatItCannotReadWhatBoxesSend(t *testing.T) {
	t.Parallel()
	public, private, err := communityfeed.NewNamesKey()
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := communityfeed.NewNamesKey()
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := communityfeed.SealNames(public, []communityfeed.StuckName{{Publisher: "acme", Name: "secret tunnel", Why: communityfeed.StuckNoProduct}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	srv := fakeNamesModel(t, &calls)
	defer srv.Close()
	dir := t.TempDir()
	index, sent := filepath.Join(dir, "index.db"), filepath.Join(dir, "sent")
	testIndex(t, index, [3]string{"Acme.Tunnel", "Tunnel Studio", "acme"})
	if err := os.Mkdir(sent, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sent, "a.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	cat := namesCatalogue{example: func(communityfeed.IdentityKey) string { return "CVE-2026-1234" }, about: func(communityfeed.IdentityKey) string { return "A tunnel." },
		names: []findings.OutsideName{{CatalogueName: findings.CatalogueName{Vendor: "acme", Product: "tunnel", CVEs: 2}, MatchVendor: "acme", MatchProduct: "tunnel"}}}
	for name, c := range map[string]struct {
		private string
		opens   bool
	}{"the pair": {private, true}, "another's": {other, false}, "not a key": {"x", false}, "no secret": {"", false}} {
		var out, warned strings.Builder
		at := filepath.Join(dir, strings.ReplaceAll(name, "'", ""))
		r := &namesRunner{client: srv.Client(), base: srv.URL, now: time.Now, sleep: sleepCtx, key: provider.NewSecret("k"), namesKey: c.private, public: public, out: &out, cat: &cat}
		if err := r.run(t.Context(), []string{"--state", at, "--winget", index, "--catalogue-db", "unused", "--out", at, "--submissions", sent}, &warned); err != nil {
			t.Fatal(err)
		}
		if says := strings.Contains(out.String(), "- the secret "+namesPrivateEnv) && strings.HasPrefix(warned.String(), "::warning::"); says == c.opens {
			t.Errorf("%s: warned %q, %s", name, warned.String(), out.String())
		}
		if read := strings.Contains(out.String(), "names boxes sent: 1; files that did not open: 0"); read != c.opens {
			t.Errorf("%s: %s", name, out.String())
		}
	}
}

func TestBoundNames(t *testing.T) {
	t.Parallel()
	var old []namemap.Entry
	for i := range 200 {
		old = append(old, namemap.Entry{Hash: namemap.Hash("acme", fmt.Sprint("p", i)), Kind: "cpe", Vendor: "acme", Product: "p", Fit: namemap.FitExact, Model: "claude-haiku"})
	}
	if got, note := boundNames(old, old[50:], nil); note != "" || len(got) != 150 {
		t.Errorf("fifty lost: %d %q", len(got), note)
	}
	if got, note := boundNames(old, old[51:], nil); note == "" || len(got) != 200 {
		t.Errorf("fifty-one lost: %d %q", len(got), note)
	}
	gone := map[string]bool{}
	for _, e := range old {
		gone[e.Hash+"\x00"+shortKey(e.Key())] = true
	}
	if got, note := boundNames(old, nil, gone); note != "" || len(got) != 0 {
		t.Errorf("withdrawn names are no loss: %d %q", len(got), note)
	}
}

// A one-word name is the product itself only when its publisher shows the maker; else nothing is said of it.
func TestFitOf_OneWordNames(t *testing.T) {
	t.Parallel()
	e := &nameEntry{Fit: namemap.FitExact, Product: &communityfeed.IdentityKey{Kind: "cpe", Vendor: "monicahq", Product: "monica"}}
	for publisher, want := range map[string]string{"ButterflyEffect": "", "MonicaHQ": namemap.FitExact} {
		if got := fitOf(e, &nameAsk{publisher: publisher, name: "Monica"}); got != want {
			t.Errorf("%s: %q, want %q", publisher, got, want)
		}
	}
}

func TestReadLedger_TheCheckedAndTheLaterLineStand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name string, es ...nameEntry) string {
		var b bytes.Buffer
		for _, e := range es {
			line, _ := json.Marshal(e)
			b.Write(append(line, '\n'))
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := write("base", nameEntry{Key: "a", Day: "2026-12-29", Checked: "same"}, nameEntry{Key: "b", Day: "2026-12-28"})
	state := write("state", nameEntry{Key: "a", Day: "2026-12-29"}, nameEntry{Key: "b", Day: "2026-12-29"})
	got, err := readLedger(base, "", state)
	if err != nil || got["a"].Checked != "same" || got["b"].Day != "2026-12-29" {
		t.Errorf("%+v %+v %v", got["a"], got["b"], err)
	}
}

// The names file and its ledger go into a release like the CVE readings: a new one unsigned, the one before with its signature.
func TestReview_CarriesThePlacedNames(t *testing.T) {
	t.Parallel()
	l := ledgeredFiles[1]
	mk := func(dir, version, ledger string) {
		sum := sha256.Sum256([]byte(ledger))
		data, _ := json.Marshal(namemap.Map{Schema: namemap.Schema, Version: version, KeyVersion: 1, Ledger: hex.EncodeToString(sum[:]), Names: []namemap.Entry{}})
		for name, b := range map[string][]byte{l.file: data, l.ledger: []byte(ledger)} {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	base, next, out := t.TempDir(), t.TempDir(), t.TempDir()
	mk(base, "2026.12.29.1", "old")
	if err := os.WriteFile(filepath.Join(base, l.file+".minisig"), []byte("sig"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &reviewRun{namesDir: next}
	carry := func() reviewPlan {
		plan := reviewPlan{}
		if err := r.releaseLedgered(&plan, l, r.newLedgered(l, base), base, out); err != nil {
			t.Fatal(err)
		}
		return plan
	}
	if p := carry(); !slices.Equal(p.Signed, []string{l.file}) || !slices.Equal(p.Assets, []string{l.ledger}) {
		t.Fatalf("nothing new: %+v", p)
	}
	mk(next, "2026.12.29.1", "new")
	if p := carry(); len(p.Signed) != 1 || len(r.notes) == 0 {
		t.Fatalf("no newer version: %+v", p)
	}
	mk(next, "2026.12.30.1", "new")
	if p := carry(); len(p.Signed) != 0 || !slices.Equal(p.Files, []string{l.file}) || !slices.Equal(p.Assets, []string{l.ledger}) {
		t.Fatalf("a new one: %+v", p)
	}
}

// The ledger is public: of a name a box sent it holds no hash anyone can compute and no word, until the answer is published.
func TestNames_ABoxNameNotPublishedLeavesNothingToTestItAgainst(t *testing.T) {
	t.Parallel()
	public := namemap.Hash("acme", "payroll bridge")
	k := communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "acme", Product: "bridge"}
	a := &nameAsk{key: "keyed", src: "box", publisher: "acme", name: "payroll bridge", cleanPublisher: "acme", cleaned: "payroll bridge",
		hashes: []string{public}, cands: []findings.NameCandidate{{Key: k}}, secret: []byte("secret")}
	e := entryOf(a, namesChoice{Choice: candidateID(0), Match: namemap.FitExact}, true, "2026-12-29")
	if e.Product == nil || e.Hashes != nil || e.Words != nil {
		t.Fatalf("an answer not yet checked: %+v", e)
	}
	// checked, and published: only then does the hash stand there, and words only when all are the product's
	if e := checkedName(t, a); !slices.Equal(e.Hashes, []string{public}) || e.Words != nil { // "payroll" is no word of the product
		t.Fatalf("a published answer: %+v", e)
	}
	b := *a // a maker the product is not linked to: nothing is published
	b.publisher, b.cleanPublisher, b.name, b.cleaned = "zyxo", "zyxo", "bridge", "bridge"
	b.hashes = []string{namemap.Hash("zyxo", "bridge")}
	if e := checkedName(t, &b); e.Checked == "" || e.Fit != "" || e.Hashes != nil || e.Words != nil {
		t.Fatalf("an answer that is not published: %+v", e)
	}
}

// A flood of junk lists takes no more than the box names' share, and the honest name posted before and after it is still reached.
func TestAskingOrder_BoxNamesTakeABoundedShare(t *testing.T) {
	t.Parallel()
	var due []*nameAsk
	add := func(src, ref string, file int) *nameAsk {
		a := &nameAsk{src: src, ref: ref, file: file}
		due = append(due, a)
		return a
	}
	old := add("box", "old honest", 0)
	for f := 1; f <= 8; f++ {
		for i := range 200 {
			add("box", fmt.Sprintf("junk %d %d", f, i), f)
		}
	}
	fresh := add("box", "new honest", 9)
	for i := range 500 {
		add("index", fmt.Sprintf("pkg%03d", i), 0)
	}
	first := askingOrder(due, 150)[:150]
	boxes := 0
	for _, a := range first {
		if a.src == "box" {
			boxes++
		}
	}
	if boxes != 50 || !slices.Contains(first, old) || !slices.Contains(first, fresh) {
		t.Errorf("%d box names of 150, the old honest one %v, the new %v", boxes, slices.Contains(first, old), slices.Contains(first, fresh))
	}
	if all := askingOrder(due, 0); len(all) != len(due) {
		t.Errorf("%d of %d names with no limit", len(all), len(due))
	}
}

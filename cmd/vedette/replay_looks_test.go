package main

import (
	"bufio"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
	"github.com/knt048/vedette/modules/logs"
)

// The AI watch and check over a replayed site (replay_test.go): a model that answers as the test tells it, days of
// ordinary history before the site's own, and what each look was sent. TestReplayLooks runs no real model: it says at which look the
// lines of every attack of an answer key reach one.
//
// VEDETTE_REPLAY_SITES names a folder of sites, VEDETTE_REPLAY_KEYS folders (comma-separated) with <site>/TRUTH.json:
// {"stories":[{"id","kind" ("innocent" or else an attack),"steps":[{"what","line_nos":[...]}]}]}. VEDETTE_REPLAY_HISTORY is the days of
// history before each site (14), VEDETTE_REPLAY_OUT a folder for the reports.

// modelAsk is one request a model was sent.
type modelAsk struct {
	N       int
	Tools   []string
	Text    string // the instructions, the messages and the results of the lookups
	Request provider.Request
}

// wants reports whether the run is answered by this tool.
func (a modelAsk) wants(tool string) bool { return slices.Contains(a.Tools, tool) }

// modelTurn is one call a model makes: a tool and its arguments, or words.
type modelTurn struct {
	Tool string          `json:"tool,omitempty"`
	Args json.RawMessage `json:"arguments,omitempty"`
	Text string          `json:"text,omitempty"`
}

// testModel answers for the box's AI profile (deps.AIModel) with what answer returns: no request leaves the process.
type testModel struct {
	answer func(modelAsk) []modelTurn
	mu     sync.Mutex
	n      int
}

func (m *testModel) Complete(_ context.Context, req provider.Request) (provider.Response, error) {
	m.mu.Lock()
	m.n++
	ask := modelAsk{N: m.n, Request: req}
	m.mu.Unlock()
	text := []string{req.System}
	for _, x := range req.Messages {
		text = append(text, x.Text)
		for _, r := range x.ToolResults {
			text = append(text, r.Content)
		}
	}
	ask.Text = strings.Join(text, "\n")
	for _, x := range req.Tools {
		ask.Tools = append(ask.Tools, x.Name)
	}
	res := provider.Response{Stop: provider.StopEnd}
	said := 0
	for i, turn := range m.answer(ask) {
		said += len(turn.Args) + len(turn.Text)
		if turn.Tool == "" {
			res.Text += turn.Text
			continue
		}
		res.ToolCalls = append(res.ToolCalls, provider.ToolCall{ID: fmt.Sprintf("call-%d-%d", ask.N, i), Name: turn.Tool, Arguments: turn.Args})
		res.Stop = provider.StopToolUse
	}
	res.Usage = provider.Usage{InputTokens: len(ask.Text) / 4, OutputTokens: max(said/4, 1)}
	return res, nil
}

// answering puts a model of the test behind every AI profile of a box.
func answering(answer func(modelAsk) []modelTurn) func(*deps) {
	m := &testModel{answer: answer}
	return func(d *deps) { d.AIModel = func(ai.Profile) (provider.Provider, error) { return m, nil } }
}

// quiet is a model that finds nothing and needs nothing: every look and check reads its pack and ends.
func quiet(a modelAsk) []modelTurn {
	switch {
	case a.wants("answer_watch"):
		return []modelTurn{{Tool: "answer_watch", Args: json.RawMessage(`{"call":"no","what":"nothing","sentence":"","lines":[],"innocent":"","not_checked":[]}`)}}
	case a.wants("answer_check"):
		return []modelTurn{{Tool: "answer_check", Args: json.RawMessage(`{"verdict":"cannot_tell","text":"","points":[],"more":[],"not_checked":[]}`)}}
	}
	return []modelTurn{{Text: "{}"}}
}

// giveAI gives the box a model inside the network for the AI watch and the AI check; what it says comes from deps.AIModel.
func giveAI(t *testing.T, s *stack) {
	t.Helper()
	p, err := s.d.AI.AddProfile(t.Context(), "admin@acme.example", ai.ProfileInput{Name: "Replay", Kind: "openai-compatible", APIStyle: provider.StyleOpenAI,
		BaseURL: "http://192.168.77.5:11434/v1", Model: "replay", Location: ai.LocationInternal})
	if err != nil {
		t.Fatal(err)
	}
	a := s.d.AI.Assignments()
	a.Jobs[string(ai.JobLogDigest)] = ai.SlotView{Primary: &p.ID}
	a.Jobs[string(ai.JobLogInvestigate)] = ai.SlotView{Primary: &p.ID}
	if _, err := s.d.AI.SetAssignments(t.Context(), "admin@acme.example", a); err != nil {
		t.Fatal(err)
	}
}

// lookNow is one pass of the job that decides whether a look is due.
func lookNow(t *testing.T, s *stack) {
	t.Helper()
	for _, j := range s.d.AI.Jobs() {
		if j.Name == "logs-look" {
			if err := j.Run(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// passTheTest has the box ask for the test of its model, which it does once a source can be read, and stores it as passed. It
// reports whether there was one to pass.
func passTheTest(t *testing.T, s *stack, now time.Time) bool {
	t.Helper()
	lookNow(t, s)
	var passed int64
	if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		res, err := tx.ExecContext(t.Context(), `UPDATE ai_log_run SET state = 'done', result = '{"caught":5,"attacks":5,"ordinary":4}', finished_at = ? WHERE kind = 'test' AND state = 'waiting'`,
			now.UTC().Format("2006-01-02T15:04:05.000Z"))
		if err != nil {
			return err
		}
		passed, err = res.RowsAffected()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return passed > 0
}

// siteLine is a line of a site's lines.tsv.
type siteLine struct {
	no                         int
	at                         time.Time
	source, kind, sender, text string
}

func readSite(t *testing.T, dir string) []siteLine {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "lines.tsv")) //nolint:gosec // the folder whoever runs the replay names
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	var out []siteLine
	for sc.Scan() {
		c := strings.SplitN(sc.Text(), "\t", 6)
		if len(c) != 6 || c[0] == "line_no" {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, c[1])
		if err != nil {
			t.Fatal(err)
		}
		no, err := strconv.Atoi(c[0])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, siteLine{no, at, c[2], c[3], c[4], c[5]})
	}
	if err := sc.Err(); err != nil || len(out) == 0 {
		t.Fatalf("%s: no lines (%v)", dir, err)
	}
	return out
}

var signInWordsRE = regexp.MustCompile(`(?i)log[- ]?[io]n|log[- ]?off|sign[- ]?in|logged|session|auth|accepted|password|4624|4625|4672`)

// historyNo is added to the number of a line for each day it is repeated before the site's own.
const historyNo = 1_000_000

// withHistory writes a copy of the site with days of ordinary life before it and returns it with the time the site's own lines start.
// History is the lines of the first day that belong to no story (of told): every one that reads like a sign-in, and a tenth of the
// rest, again on each day before. So the box knows who signs in from where, and what kinds of message are usual.
func withHistory(t *testing.T, dir string, days int, told map[int]bool) (string, time.Time) {
	t.Helper()
	lines := readSite(t, dir)
	start := lines[0].at
	var usual []siteLine
	rest := 0
	for _, l := range lines {
		if l.at.Sub(start) >= 24*time.Hour {
			break
		}
		if told[l.no] {
			continue
		}
		if !signInWordsRE.MatchString(l.text) {
			if rest++; rest%10 != 0 {
				continue
			}
		}
		usual = append(usual, l)
	}
	var b strings.Builder
	write := func(l siteLine) {
		fmt.Fprintf(&b, "%d\t%s\t%s\t%s\t%s\t%s\n", l.no, l.at.UTC().Format("2006-01-02T15:04:05.000Z"), l.source, l.kind, l.sender, l.text)
	}
	for day := days; day > 0; day-- {
		for _, l := range usual {
			l.no, l.at = l.no+day*historyNo, l.at.Add(-time.Duration(day)*24*time.Hour)
			write(l)
		}
	}
	for _, l := range lines {
		write(l)
	}
	out := filepath.Join(t.TempDir(), filepath.Base(dir))
	inventory, err := os.ReadFile(filepath.Join(dir, "inventory.json")) //nolint:gosec // the folder whoever runs the replay names
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "lines.tsv"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "inventory.json"), inventory, 0o600); err != nil { //nolint:gosec // a folder of this test
		t.Fatal(err)
	}
	return out, start
}

// watched are the hooks of a replay that runs the AI: history first without it, and from the site's own start a pass of the watch
// every five minutes of the box, with what is due run at once.
func watched(t *testing.T, answer func(modelAsk) []modelTurn, start time.Time) replayOptions {
	t.Helper()
	var began, tested bool
	var passed time.Time
	return replayOptions{
		box: answering(answer),
		built: func(r *replayer) {
			r.s.setModule("ai", true)
			giveAI(t, r.s)
		},
		ticked: func(r *replayer) {
			now := r.clock.now()
			if now.Before(start) {
				return
			}
			if !began { // what history raised was looked at then: the box was running
				began = true
				if err := r.s.d.LogsDB.Write(t.Context(), func(tx *sql.Tx) error {
					_, err := tx.ExecContext(t.Context(), `UPDATE logs_news SET seen_by = 'history', seen_at = ? WHERE seen_by = ''`, now.Format("2006-01-02T15:04:05.000Z"))
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			if now.Sub(passed) < 5*time.Minute {
				return
			}
			passed = now
			if !tested {
				tested = passTheTest(t, r.s, now)
			}
			lookNow(t, r.s)
			r.s.idle()
			if err := r.s.d.AI.RunDueLogs(t.Context()); err != nil {
				t.Fatal(err)
			}
			r.s.idle()
			if err := r.svc.CatchUp(t.Context()); err != nil {
				t.Fatal(err)
			}
			r.s.idle()
		},
	}
}

var packLineRE = regexp.MustCompile(`(?m)^L\d+ (\d{1,2} \w{3}(?: \d{4})?) (\d\d:\d\d:\d\d) ([^:\n]+): (.*)$`)

// siteIndex finds the lines of a site that a line of a pack shows: by source and second, then by what it says.
type siteIndex map[string][]siteLine

func indexSite(lines []siteLine, zone *time.Location) siteIndex {
	ix := siteIndex{}
	for _, l := range lines {
		k := strings.ReplaceAll(l.source, " ", "-") + "|" + l.at.In(zone).Format("2 Jan 15:04:05")
		ix[k] = append(ix[k], l)
	}
	return ix
}

// shown are the numbers of the lines a request holds. A sentence of the box about a stored line (the diary) stands for the lines of
// that source in that second.
func (ix siteIndex) shown(request string) map[int]bool {
	out := map[int]bool{}
	for _, m := range packLineRE.FindAllStringSubmatch(request, -1) {
		at := ix[m[3]+"|"+m[1]+" "+m[2]]
		head := []rune(m[4])
		if len(head) > 60 {
			head = head[:60]
		}
		exact := false
		for _, l := range at {
			if strings.HasPrefix(strings.Join(strings.Fields(logs.MaskLine(l.text)), " "), strings.Join(strings.Fields(string(head)), " ")) {
				out[l.no], exact = true, true
			}
		}
		if !exact {
			for _, l := range at {
				out[l.no] = true
			}
		}
	}
	return out
}

type siteKey struct {
	Stories []struct {
		ID    string `json:"id"`
		Kind  string `json:"kind"`
		Steps []struct {
			What  string `json:"what"`
			Lines []int  `json:"line_nos"`
		} `json:"steps"`
	} `json:"stories"`
}

func readKey(t *testing.T, roots []string, site string) (siteKey, bool) {
	t.Helper()
	var k siteKey
	for _, root := range roots {
		raw, err := os.ReadFile(filepath.Join(root, site, "TRUTH.json")) //nolint:gosec // the folder whoever runs the replay names
		if err != nil {
			continue
		}
		if err := json.Unmarshal(raw, &k); err != nil {
			t.Fatal(err)
		}
		return k, true
	}
	return k, false
}

type lookSeen struct {
	at    time.Time
	lines map[int]bool
	text  string
}

func TestReplayLooks(t *testing.T) {
	root, keys := os.Getenv("VEDETTE_REPLAY_SITES"), os.Getenv("VEDETTE_REPLAY_KEYS")
	if root == "" || keys == "" {
		t.Skip("VEDETTE_REPLAY_SITES and VEDETTE_REPLAY_KEYS are not set")
	}
	days, err := strconv.Atoi(cmp.Or(os.Getenv("VEDETTE_REPLAY_HISTORY"), "14"))
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := filepath.Glob(filepath.Join(root, "*", "lines.tsv"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no sites under %s (%v)", root, err)
	}
	for _, p := range dirs {
		dir := filepath.Dir(p)
		site := filepath.Base(dir)
		key, ok := readKey(t, strings.Split(keys, ","), site)
		if !ok {
			continue
		}
		t.Run(site, func(t *testing.T) {
			began := time.Now()
			told := map[int]bool{}
			for _, s := range key.Stories {
				for _, step := range s.Steps {
					for _, n := range step.Lines {
						told[n] = true
					}
				}
			}
			withDir, start := withHistory(t, dir, days, told)
			var ix siteIndex // built with the box: a pack shows the time of the box's zone
			var mu sync.Mutex
			var looks []lookSeen
			var clock func() time.Time
			checks := 0
			model := func(a modelAsk) []modelTurn {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case a.wants("answer_watch"):
					looks = append(looks, lookSeen{clock(), ix.shown(a.Text), a.Text})
				case a.wants("answer_check"):
					checks++
				}
				return quiet(a)
			}
			o := watched(t, model, start)
			built := o.built
			o.built = func(r *replayer) {
				clock = r.clock.now
				zone, err := time.LoadLocation(orgZone(r.s.d)(t.Context()))
				if err != nil {
					t.Fatal(err)
				}
				ix = indexSite(readSite(t, dir), zone)
				built(r)
			}
			incidents := replay(t, withDir, o)

			var b strings.Builder
			fmt.Fprintf(&b, "%s: %d looks and %d checks in %s, site from %s\n", site, len(looks), checks, time.Since(began).Round(time.Second), start.Format("2 Jan 15:04"))
			for _, s := range key.Stories {
				if s.Kind == "innocent" {
					continue
				}
				caught := ""
				for _, in := range incidents {
					if (in.Level == "high" || in.Level == "critical") && slices.ContainsFunc(in.What, func(w replayWhat) bool {
						return slices.ContainsFunc(w.Lines, func(n int) bool {
							return slices.ContainsFunc(s.Steps, func(step struct {
								What  string `json:"what"`
								Lines []int  `json:"line_nos"`
							}) bool {
								return slices.Contains(step.Lines, n)
							})
						})
					}) {
						caught = in.Level + " " + in.Title
					}
				}
				fmt.Fprintf(&b, "  attack %s; the rules: %s\n", s.ID, cmp.Or(caught, "nothing sent"))
				seen := 0
				for _, step := range s.Steps {
					where := "in no look"
					for i, l := range looks {
						n := 0
						for _, no := range step.Lines {
							if l.lines[no] {
								n++
							}
						}
						if n > 0 {
							where = fmt.Sprintf("look %d at %s (%d of %d lines)", i+1, l.at.UTC().Format("2 Jan 15:04"), n, len(step.Lines))
							seen++
							break
						}
					}
					fmt.Fprintf(&b, "    %-95.95s %s\n", step.What, where)
				}
				if caught == "" && seen == 0 {
					t.Errorf("%s: no rule catches it and no look was sent a line of it", s.ID)
				}
			}
			t.Log(b.String())
			if out := os.Getenv("VEDETTE_REPLAY_OUT"); out != "" {
				var packs strings.Builder
				for i, l := range looks {
					_, data, _ := strings.Cut(l.text, "\nIt is now ")
					fmt.Fprintf(&packs, "\n===== look %d at %s, %d lines of the site\nIt is now %s", i+1, l.at.UTC().Format("2 Jan 15:04"), len(l.lines), data)
				}
				for name, text := range map[string]string{site + ".looks.txt": b.String(), site + ".packs.txt": packs.String()} {
					if err := os.WriteFile(filepath.Join(out, name), []byte(text), 0o600); err != nil { //nolint:gosec // the folder whoever runs the replay names
						t.Fatal(err)
					}
				}
			}
		})
	}
}

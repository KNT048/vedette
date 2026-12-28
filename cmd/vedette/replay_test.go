package main

import (
	"bufio"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/logs"
	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/notify/channel"
)

// A replay of recorded log lines through the wired box: lines in; incidents, questions and messages out. The clock follows the lines.
// A site is a folder with lines.tsv (line number, receive time, source name, source kind, sender address, line; kind "span" is what a
// mirror port read) and inventory.json (devices and the listed addresses and names).
//
// testdata/sites holds small sites with a golden account of each. VEDETTE_REPLAY_SITES names a folder of larger ones; their incidents
// are written as <site>.json into VEDETTE_REPLAY_OUT, with VEDETTE_REPLAY_LEARN as the learning time ("24h").

var updateGolden = flag.Bool("update-replay", false, "rewrite the golden accounts of the replayed sites")

type replaySite struct {
	Devices []struct{ IP, Name, Kind, Vendor, Role, Notes string } `json:"devices"`
	Threat  []struct{ Value, List string }                         `json:"threat_list"`
}

type replayStep struct {
	At, Type, Level, Text string
}

type replaySent struct {
	At  string `json:"at"`
	Why string `json:"why"`
}

type replayWhat struct {
	At    string `json:"at"`
	Text  string `json:"text"`
	Lines []int  `json:"line_nos"`
}

// replayIncident is an incident as the scorer of the recorded sites reads it, with what the golden account adds.
type replayIncident struct {
	ID       string       `json:"id"`
	Title    string       `json:"title"`
	Level    string       `json:"level"`
	Kind     string       `json:"kind"`
	Opened   string       `json:"opened"`
	Updated  string       `json:"updated"`
	Sent     []replaySent `json:"sent"`
	Who      string       `json:"who"`
	From     string       `json:"from"`
	Question string       `json:"question,omitempty"`
	What     []replayWhat `json:"what"`
	steps    []replayStep
}

type replayOptions struct {
	learn time.Duration
	// restart is the line before which the box is started again (0: never): what it holds in memory is gone.
	restart int
	// box changes the deps of the site's box before it is built. built, when set, is called once the box of the site is made; ticked
	// every time the box has done what it does by itself.
	box           func(*deps)
	built, ticked func(*replayer)
}

func TestReplaySites(t *testing.T) {
	t.Parallel()
	dirs, err := filepath.Glob("testdata/sites/*/lines.tsv")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no sites under testdata/sites (%v)", err)
	}
	for _, p := range dirs {
		dir := filepath.Dir(p)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			t.Parallel()
			got := replayAccount(replay(t, dir, replayOptions{}))
			site := folder(t, dir)
			if *updateGolden {
				if err := site.WriteFile("golden.txt", []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := site.ReadFile("golden.txt")
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("the account of this site changed (- golden, + now); go test -run TestReplaySites -update-replay rewrites it:\n%s", lineDiff(string(want), got))
			}
		})
	}
}

// A box that starts again while somebody is guessing still counts the guesses before it: the account of the site is the same.
func TestReplayOfABoxThatStartsAgain(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]int{"slow-guessing": 100, "office-rdp": 60, "office-vpn": 100} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join("testdata", "sites", name)
			want, err := folder(t, dir).ReadFile("golden.txt")
			if err != nil {
				t.Fatal(err)
			}
			if got := replayAccount(replay(t, dir, replayOptions{restart: line})); got != string(want) {
				t.Errorf("after a restart before line %d the account differs (- golden, + now):\n%s", line, lineDiff(string(want), got))
			}
		})
	}
}

func TestReplayRecordedSites(t *testing.T) {
	root, out := os.Getenv("VEDETTE_REPLAY_SITES"), os.Getenv("VEDETTE_REPLAY_OUT")
	if root == "" || out == "" {
		t.Skip("VEDETTE_REPLAY_SITES and VEDETTE_REPLAY_OUT are not set")
	}
	var o replayOptions
	if v := os.Getenv("VEDETTE_REPLAY_LEARN"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatal(err)
		}
		o.learn = d
	}
	dirs, err := filepath.Glob(filepath.Join(root, "*", "lines.tsv"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no sites under %s (%v)", root, err)
	}
	for _, p := range dirs {
		dir := filepath.Dir(p)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			incidents := replay(t, dir, o)
			raw, err := json.MarshalIndent(map[string]any{"incidents": incidents}, "", " ")
			if err != nil {
				t.Fatal(err)
			}
			if err := folder(t, out).WriteFile(filepath.Base(dir)+".json", raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := folder(t, out).WriteFile(filepath.Base(dir)+".txt", []byte(replayAccount(incidents)), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: %d incidents in %s", filepath.Base(dir), len(incidents), time.Since(start).Round(time.Second))
		})
	}
}

// folder is a folder whose files are read and written by their name.
func folder(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// replayer is one box that is being told the lines of a site.
type replayer struct {
	t       *testing.T
	s       *stack
	svc     *logs.Service
	clock   *manualClock
	anomaly func(context.Context) error
	sources map[string]string // name -> source id

	batch      []logs.Line
	batchNos   []int
	mirror     []logs.MirrorItem
	batchStart time.Time
	lastLine   int64          // the id of the last stored line
	lines      map[int64]int  // id of a stored line -> its number in the file
	text       map[int]string // number in the file -> the line
	detected   time.Time
	ticked     func(*replayer)
}

const (
	replayBatch     = 2 * time.Second // the listener hands lines on at least this often
	replayTick      = time.Minute     // how finely time passes while something waits for it
	replayAfterEnd  = 3 * time.Hour   // long enough for what was held or paused at the last line
	replayDetection = 5 * time.Minute
)

var replayMirrorVerbs = map[string]string{" looked up ": "dns", " opened a TLS connection to ": "sni", " sent a web request to ": "http", " connected to ": "flow"}

func replay(t *testing.T, dir string, o replayOptions) []replayIncident {
	t.Helper()
	files := folder(t, dir)
	f, err := files.Open("lines.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var site replaySite
	raw, err := files.ReadFile("inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &site); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	type line struct {
		no                         int
		at                         time.Time
		source, kind, sender, text string
	}
	var lines []line
	for sc.Scan() {
		c := strings.SplitN(sc.Text(), "\t", 6)
		if len(c) != 6 || c[0] == "line_no" {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, c[1])
		if err != nil {
			t.Fatal(err)
		}
		var no int
		if _, err := fmt.Sscan(c[0], &no); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line{no, at, c[2], c[3], c[4], c[5]})
	}
	if err := sc.Err(); err != nil || len(lines) == 0 {
		t.Fatalf("no lines (%v)", err)
	}

	r := &replayer{t: t, clock: newManualClock(lines[0].at.Add(-time.Minute)), sources: map[string]string{}, lines: map[int64]int{}, text: map[int]string{}}
	r.s = newStackWith(t, func(d *deps) {
		d.Clock = r.clock.now
		if o.box != nil {
			o.box(d)
		}
	})
	r.setUp(site, o)
	r.ticked = o.ticked
	if o.built != nil {
		o.built(r)
	}
	for _, l := range lines {
		if l.no == o.restart {
			r.flush()
			again, err := r.svc.Restarted()
			if err != nil {
				t.Fatal(err)
			}
			r.use(again, o)
		}
		r.text[l.no] = l.text
		if !r.batchStart.IsZero() && (l.at.Sub(r.batchStart) > replayBatch || len(r.batch) >= 480 || len(r.mirror) >= 900) {
			r.flush()
		}
		if r.batchStart.IsZero() {
			r.passTime(l.at)
			r.batchStart = l.at
		}
		r.clock.ns.Store(max(r.clock.ns.Load(), l.at.UnixNano()))
		if l.kind == "span" {
			for verb, kind := range replayMirrorVerbs {
				if a, b, ok := strings.Cut(l.text, verb); ok {
					if ip, err := netip.ParseAddr(a); err == nil {
						r.mirror = append(r.mirror, logs.MirrorItem{Kind: kind, At: l.at, Src: ip, Dest: b})
					}
				}
			}
			continue
		}
		id, ok := r.sources[l.source]
		if !ok {
			src, err := r.svc.AddSource(t.Context(), "admin@acme.example", logs.Input{Kind: l.kind, Name: strings.ReplaceAll(l.source, " ", "-"), SenderIP: l.sender, Proto: "udp", Port: 514})
			if err != nil {
				t.Fatalf("source %q of kind %q: %v", l.source, l.kind, err)
			}
			id, r.sources[l.source] = src.ID, src.ID
		}
		r.batch = append(r.batch, logs.Line{SourceID: id, At: l.at, Text: l.text})
		r.batchNos = append(r.batchNos, l.no)
	}
	r.flush()
	r.passTime(r.clock.now().Add(replayAfterEnd))
	if p := os.Getenv("VEDETTE_REPLAY_DEBUG"); p != "" {
		r.dump(folder(t, p), filepath.Base(dir)+".events")
	}
	return r.incidents()
}

// setUp makes the box of the site: its devices, the lists, and one mail channel that takes messages from high up.
func (r *replayer) setUp(site replaySite, o replayOptions) {
	t, s := r.t, r.s
	s.enableNotify()
	s.setModule("logs", true)
	sink := newSMTPSink(t)
	if _, err := newNotify(s.d).SaveChannel(t.Context(), "admin@acme.example", channel.Email, notify.ChannelInput{Enabled: true, MinSeverity: notify.High, Secret: testRelayLogin,
		Fields: map[string]string{"host": "127.0.0.1", "port": sink.port(), "security": "none", "username": "alerts@acme.example", "from": "alerts@acme.example", "to": "it@acme.example"}}); err != nil {
		t.Fatal(err)
	}
	// The devices. One whose note says it has a flaw under attack gets an open finding of one.
	for _, dev := range site.Devices {
		role := cmp.Or(dev.Role, dev.Kind, "computer")
		added, err := s.d.Inventory.AddDevice(t.Context(), "it@acme.example", inventory.AddInput{Vendor: cmp.Or(dev.Vendor, "Acme"), Product: role[:min(len(role), 60)], Name: dev.Name, IP: dev.IP})
		if err != nil {
			t.Fatalf("device %s: %v", dev.Name, err)
		}
		if strings.Contains(strings.ToLower(dev.Notes), "exploited") {
			r.flaw(added.ID)
		}
	}
	if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		const stamp = "2026-01-01T00:00:00.000Z"
		for i, x := range site.Threat {
			list := strings.ToLower(x.List)
			feed := "ipsum"
			for word, id := range map[string]string{"drop": "spamhaus-drop", "hagezi": "hagezi-tif", "tor": "tor-exit", "feodo": "abusech-feodo"} {
				if strings.Contains(list, word) {
					feed = id
				}
			}
			kind := "domain"
			if _, err := netip.ParsePrefix(x.Value); err == nil {
				kind = "ip"
			} else if _, err := netip.ParseAddr(x.Value); err == nil {
				kind = "ip"
			}
			id := fmt.Sprintf("ioc-replay-%d", i)
			if _, err := tx.ExecContext(t.Context(), `INSERT OR IGNORE INTO feeds_ioc (id, type, value, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)`, id, kind, x.Value, stamp, stamp); err != nil {
				return err
			}
			if _, err := tx.ExecContext(t.Context(), `INSERT OR IGNORE INTO feeds_ioc_source (ioc_id, source_id, last_seen, confidence) VALUES (?, ?, ?, 0.5)`, id, feed, stamp); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.use(logsService(*s.d), o)
	s.idle()
}

// use makes svc the service the replay tells the lines to.
func (r *replayer) use(svc *logs.Service, o replayOptions) {
	r.svc = svc
	if o.learn > 0 {
		svc.SetLearning(o.learn)
	}
	for _, j := range logs.Jobs(svc) {
		if j.Name == "anomaly" {
			r.anomaly = j.Run
		}
	}
}

// flaw gives a device an open finding of a flaw that is exploited: what the rules ask of the findings module.
func (r *replayer) flaw(asset string) {
	r.t.Helper()
	r.s.idle()
	if err := r.s.d.DB.Write(r.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(r.t.Context(), `INSERT INTO fnd_finding (id, asset_id, cve, detected, basis, verified, range_origin, fix_kind, fix_key, state, urgency, urgency_at, first_seen, last_seen, updated_at)
			VALUES (?1, ?2, 'CVE-2026-0001', 0, 'replay', 'no', 'replay', 'none', 'replay', 'open', 2, ?3, ?3, ?3, ?3)`, "fd-replay-"+asset, asset, "2026-01-01T00:00:00.000Z")
		return err
	}); err != nil {
		r.t.Fatal(err)
	}
}

// flush hands over the lines that wait and lets the box deal with them.
func (r *replayer) flush() {
	r.t.Helper()
	ctx := r.t.Context()
	if len(r.batch) > 0 {
		if _, err := r.svc.Ingest(ctx, r.batch); err != nil {
			r.t.Fatal(err)
		}
		var last int64
		if err := r.s.d.LogsDB.Reader().QueryRowContext(ctx, `SELECT ifnull(max(id), 0) FROM logs_events`).Scan(&last); err != nil {
			r.t.Fatal(err)
		}
		if int(last-r.lastLine) == len(r.batchNos) {
			for i, no := range r.batchNos {
				r.lines[r.lastLine+int64(i)+1] = no
			}
		}
		r.lastLine = last
		r.batch, r.batchNos = r.batch[:0], r.batchNos[:0]
	}
	if len(r.mirror) > 0 {
		if err := r.svc.MatchMirror(ctx, r.mirror); err != nil {
			r.t.Fatal(err)
		}
		r.mirror = r.mirror[:0]
	}
	r.batchStart = time.Time{}
	r.settle()
}

// settle does what the box does by itself at the time of the clock.
func (r *replayer) settle() {
	r.t.Helper()
	ctx := r.t.Context()
	if now := r.clock.now(); now.Sub(r.detected) >= replayDetection {
		r.detected = now
		if err := r.anomaly(ctx); err != nil {
			r.t.Fatal(err)
		}
	}
	if err := r.svc.CatchUp(ctx); err != nil {
		r.t.Fatal(err)
	}
	r.s.idle()
	if r.waiting() > 0 {
		if err := newNotify(r.s.d).Flush(ctx); err != nil {
			r.t.Fatal(err)
		}
	}
	if r.ticked != nil {
		r.ticked(r)
	}
}

func (r *replayer) waiting() (n int) {
	r.t.Helper()
	if err := r.s.d.DB.Reader().QueryRowContext(r.t.Context(), `SELECT count(*) FROM notify_pending`).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// passTime moves the clock to until, stopping on the way while an event or a message waits for its time.
func (r *replayer) passTime(until time.Time) {
	r.t.Helper()
	for r.clock.now().Add(replayTick).Before(until) {
		var held int
		if err := r.s.d.LogsDB.Reader().QueryRowContext(r.t.Context(), `SELECT count(*) FROM logs_hold`).Scan(&held); err != nil {
			r.t.Fatal(err)
		}
		if held == 0 && r.waiting() == 0 {
			break
		}
		r.clock.advance(replayTick)
		r.settle()
	}
	r.clock.ns.Store(max(r.clock.ns.Load(), until.UnixNano()))
}

func (r *replayer) rows(db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, scan func(*sql.Rows) error, args ...any) {
	r.t.Helper()
	rows, err := db.QueryContext(r.t.Context(), query, args...)
	if err != nil {
		r.t.Fatalf("%s: %v", query, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			r.t.Fatalf("%s: %v", query, err)
		}
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
}

// incidents reads what the box made of the lines.
func (r *replayer) incidents() []replayIncident {
	r.t.Helper()
	main, volume := r.s.d.DB.Reader(), r.s.d.LogsDB.Reader()
	type row struct {
		in          replayIncident
		story, what string
	}
	var found []row
	r.rows(main, `SELECT id, kind, title, severity, first_seen, last_seen, ifnull(account, ''), ifnull(address, ''), ifnull(question, ''), ifnull(story, ''), what FROM notify_incident
		WHERE kind IN ('access', 'bad_address', 'log_anomaly', 'intrusion') ORDER BY first_seen, title`, func(q *sql.Rows) error {
		var x row
		var question string
		if err := q.Scan(&x.in.ID, &x.in.Kind, &x.in.Title, &x.in.Level, &x.in.Opened, &x.in.Updated, &x.in.Who, &x.in.From, &question, &x.story, &x.what); err != nil {
			return err
		}
		var asked struct{ Kind string }
		if question != "" {
			if err := json.Unmarshal([]byte(question), &asked); err != nil {
				return err
			}
		}
		x.in.Question, x.in.Sent = asked.Kind, []replaySent{}
		found = append(found, x)
		return nil
	})
	out := make([]replayIncident, 0, len(found))
	for _, x := range found {
		in := x.in
		r.rows(main, `SELECT at, type, level, text || ifnull(' [' || detail || ']', '') FROM notify_incident_step WHERE incident_id = ? ORDER BY at, rowid`, func(q *sql.Rows) error {
			var st replayStep
			err := q.Scan(&st.At, &st.Type, &st.Level, &st.Text)
			in.steps = append(in.steps, st)
			return err
		}, in.ID)
		r.rows(main, `SELECT at, what, ok FROM notify_send WHERE kind = 'incident' AND ref_id = ? ORDER BY at, rowid`, func(q *sql.Rows) error {
			var s replaySent
			var ok bool
			err := q.Scan(&s.At, &s.Why, &ok)
			if !ok {
				s.Why = "NOT SENT " + s.Why
			}
			in.Sent = append(in.Sent, s)
			return err
		}, in.ID)
		lines := []int{}
		add := func(id int64) {
			if no, ok := r.lines[id]; ok {
				lines = append(lines, no)
			}
		}
		switch {
		case x.story != "":
			r.rows(volume, `SELECT line_first, line_last FROM logs_sec_events WHERE story = ?`, func(q *sql.Rows) error {
				var first, last int64
				err := q.Scan(&first, &last)
				add(first)
				add(last)
				return err
			}, x.story)
		default:
			// The other kinds keep no line: those that hold what the incident names.
			match := func(words ...string) {
				for no, text := range r.text {
					if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) }) {
						lines = append(lines, no)
					}
				}
			}
			if _, example, ok := strings.Cut(x.what, "Example line: "); ok {
				match(strings.TrimSuffix(strings.TrimSpace(example), "..."))
			}
			r.rows(volume, `SELECT src_ip, dest FROM logs_ioc_hits`, func(q *sql.Rows) error {
				var src, dest string
				if err := q.Scan(&src, &dest); err != nil {
					return err
				}
				if strings.Contains(x.in.Title, dest) && (strings.Contains(x.in.Title, src) || strings.Contains(x.what, src)) {
					match(src, dest)
				}
				return nil
			})
		}
		slices.Sort(lines)
		lines = slices.Compact(lines)
		in.What = []replayWhat{{At: in.Opened, Text: in.Title, Lines: lines[:min(len(lines), 2000)]}}
		out = append(out, in)
	}
	return out
}

// replayAccount is the golden account of a site: every incident with its question, its steps in order and its messages.
func replayAccount(incidents []replayIncident) string {
	var b strings.Builder
	short := func(at string) string {
		t, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return at
		}
		return t.UTC().Format("01-02 15:04:05")
	}
	for _, in := range incidents {
		fmt.Fprintf(&b, "%s %s: %s\n", in.Level, in.Kind, in.Title)
		if in.Who != "" || in.From != "" {
			fmt.Fprintf(&b, "  who %s from %s\n", cmp.Or(in.Who, "-"), cmp.Or(in.From, "-"))
		}
		if in.Question != "" {
			fmt.Fprintf(&b, "  question %s\n", in.Question)
		}
		for _, s := range in.steps {
			fmt.Fprintf(&b, "  step %s %s %s: %s\n", short(s.At), cmp.Or(s.Level, "low"), s.Type, s.Text)
		}
		for _, s := range in.Sent {
			fmt.Fprintf(&b, "  message %s: %s\n", short(s.At), s.Why)
		}
	}
	if b.Len() == 0 {
		return "nothing\n"
	}
	return b.String()
}

// lineDiff shows the lines of two texts that differ, in order.
func lineDiff(want, got string) string {
	a, b := strings.Split(want, "\n"), strings.Split(got, "\n")
	// the longest common subsequence: the accounts are short
	n := make([][]int, len(a)+1)
	for i := range n {
		n[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				n[i][j] = n[i+1][j+1] + 1
			} else {
				n[i][j] = max(n[i+1][j], n[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case j >= len(b) || i < len(a) && n[i+1][j] >= n[i][j+1]:
			fmt.Fprintf(&out, "- %s\n", a[i])
			i++
		default:
			fmt.Fprintf(&out, "+ %s\n", b[j])
			j++
		}
	}
	return out.String()
}

// dump writes every stored event with its story, to find out why a site reads as it does.
func (r *replayer) dump(into *os.Root, name string) {
	r.t.Helper()
	var b strings.Builder
	r.rows(r.s.d.LogsDB.Reader(), `SELECT at, type, ok, class, account, from_ip, object, count, line_first, actor, story, detail, source_id FROM logs_sec_events ORDER BY seq`, func(q *sql.Rows) error {
		var at, typ, class, account, from, object, actor, story, detail, source string
		var ok bool
		var count int
		var line int64
		err := q.Scan(&at, &typ, &ok, &class, &account, &from, &object, &count, &line, &actor, &story, &detail, &source)
		for name, id := range r.sources {
			if id == source {
				source = name
			}
		}
		fmt.Fprintf(&b, "%s %s %s ok=%t %s acct=%q from=%s obj=%q n=%d line=%d actor=%q story=%s %s\n", at[5:19], source, typ, ok, class, account, from, object, count, r.lines[line], actor, story, detail)
		return err
	})
	r.rows(r.s.d.LogsDB.Reader(), `SELECT id, key, opened_at, last_at, level FROM logs_story ORDER BY opened_at`, func(q *sql.Rows) error {
		var id, key, first, last string
		var level int
		err := q.Scan(&id, &key, &first, &last, &level)
		fmt.Fprintf(&b, "story %s key=%q %s..%s level=%d\n", id, key, first[5:19], last[5:19], level)
		return err
	})
	if err := into.WriteFile(name, []byte(b.String()), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

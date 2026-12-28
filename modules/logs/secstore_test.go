package logs

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// evLine is a line that fakeReader reads as an event: type, "ok" or "no", class, account and address ("-" for none), and for an
// inside connection its two addresses.
func evLine(typ, ok, class, account, from string) string {
	return fmt.Sprintf("EV %s %s %s %s %s", typ, ok, class, account, from)
}

func refusedLine(account, from string) string { return evLine("signin", "no", "admin", account, from) }
func okLine(account, from string) string      { return evLine("signin", "ok", "admin", account, from) }

// fakeReader stands in for the event files: the signature is the real one.
func (e *env) fakeReader() {
	of := e.svc.sigs.Of
	e.svc.reads = func(string) signature.Reads { return signature.ReadsChanges }
	e.svc.read = func(kind, line string) signature.Result {
		r := of(kind, line)
		f := strings.Fields(line)
		switch {
		case len(f) == 6 && f[0] == "EV":
			r.Read = true
			r.Event = signature.Event{Type: f[1], OK: f[2] == "ok", Class: f[3]}
			if f[4] != "-" {
				r.Event.Account = f[4]
			}
			if f[5] != "-" {
				r.Event.From = netip.MustParseAddr(f[5])
			}
		case len(f) == 3 && f[0] == "IN":
			r.Read = true
			r.Inside = signature.InsideConn{Src: netip.MustParseAddr(f[1]), Dst: netip.MustParseAddr(f[2]), Port: 445}
		case len(f) == 1 && f[0] == "NOTHING":
			r.Read = true
		}
		return r
	}
}

func secEnv(t *testing.T) (*env, Source) {
	t.Helper()
	e := newEnv(t)
	e.fakeReader()
	return e, e.addLinux("SRV", "192.168.10.9")
}

// events reads every stored event in the order of its change counter.
func (e *env) events() []story.Row {
	e.t.Helper()
	rows, err := secRows(e.t.Context(), e.vol.Reader(), `SELECT `+secColumns+` FROM logs_sec_events ORDER BY seq`)
	if err != nil {
		e.t.Fatal(err)
	}
	return rows
}

// eventsOf is those from one address, as "type ok count refused/whos tried".
func eventsOf(rows []story.Row, from string) []string {
	var out []string
	for _, r := range rows {
		if addrText(r.From) != from {
			continue
		}
		s := fmt.Sprintf("%s %v x%d %q", r.Type, r.OK, r.Count, r.Account)
		if r.OK {
			s += fmt.Sprintf(" before=%d/%d day=%d/%d tried=%v", r.RefusedAddr, r.RefusedWho, r.RefusedAddrDay, r.RefusedWhoDay, r.Tried)
		}
		out = append(out, s)
	}
	return out
}

func wantEvents(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestEvents_EverySplitIntoBatchesGivesTheSameRows(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	const lines = 9 // 5 refused, 1 accepted, 3 refused
	for split := range 1 << (lines - 1) {
		from, account := fmt.Sprintf("45.9.%d.%d", split/250, split%250+1), fmt.Sprintf("anna%d", split)
		var batch []string
		for i := range lines {
			if i == 5 {
				batch = append(batch, okLine(account, from))
			} else {
				batch = append(batch, refusedLine(account, from))
			}
			if i == lines-1 || split&(1<<i) != 0 {
				e.feedAll(src, batch)
				batch = nil
			}
		}
		got := eventsOf(e.events(), from)
		wantEvents(t, got,
			fmt.Sprintf("signin false x5 %q", account),
			fmt.Sprintf("signin true x1 %q before=5/5 day=5/5 tried=[%s]", account, account),
			fmt.Sprintf("signin false x3 %q", account))
		for _, table := range []string{"logs_sec_events", "logs_sec_quota"} {
			if err := e.svc.volumeExec(t.Context(), `DELETE FROM `+table); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestEvents_AFloodOfOtherAddressesAndNamesDoesNotHideTheGuessing(t *testing.T) {
	t.Parallel()
	var c secCounters
	c.addrs, c.whos = refusalTable[netip.Addr]{}, refusalTable[accountKey]{}
	guesser := netip.MustParseAddr("45.9.1.1")
	at := t0
	flood := func(n int) {
		for i := range n {
			at = at.Add(time.Millisecond)
			c.refused("ls-1", fmt.Sprintf("u%d", i), netip.MustParseAddr(spoof(i)), []string{fmt.Sprintf("u%d", i)}, at, 1)
		}
	}
	guess := func(n int) {
		for range n {
			at = at.Add(time.Millisecond)
			c.refused("ls-1", "anna", guesser, []string{"anna"}, at, 1)
		}
	}
	guess(4)
	flood(20000)
	guess(2)
	row := story.Row{SourceID: "ls-1", Who: "anna", At: at.Add(time.Second), Event: signature.Event{From: guesser}}
	c.accepted(&row)
	if row.RefusedAddr != secTimes || row.RefusedWho != secTimes || row.RefusedAddrDay != 6 || row.RefusedWhoDay != 6 {
		t.Fatalf("got %d/%d day %d/%d", row.RefusedAddr, row.RefusedWho, row.RefusedAddrDay, row.RefusedWhoDay)
	}
	if len(c.addrs) > maxSecCounted || len(c.whos) > maxSecCounted {
		t.Fatalf("unbounded: %d addresses, %d accounts", len(c.addrs), len(c.whos))
	}
}

func TestEvents_AnHourAndADayBeforeASignIn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		after          time.Duration
		hour, ofTheDay int
	}{{time.Hour, 5, 5}, {time.Hour + time.Millisecond, 0, 5}, {23 * time.Hour, 0, 5}, {24 * time.Hour, 0, 0}} {
		e, src := secEnv(t)
		e.feed(src, refusedLine("anna", "45.9.1.1"), 5)
		e.advance(tc.after)
		e.feed(src, okLine("anna", "45.9.1.1"), 1)
		r := e.events()[len(e.events())-1]
		if r.RefusedAddr != tc.hour || r.RefusedWho != tc.hour || r.RefusedAddrDay != tc.ofTheDay || r.RefusedWhoDay != tc.ofTheDay {
			t.Errorf("after %v: %d/%d day %d/%d, want %d and %d", tc.after, r.RefusedAddr, r.RefusedWho, r.RefusedAddrDay, r.RefusedWhoDay, tc.hour, tc.ofTheDay)
		}
	}
}

func TestEvents_TheCountersAreRebuiltAfterAStart(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	e.feed(src, refusedLine("anna", "45.9.1.1"), 6)
	e.svc.sec = secCounters{} // a new process
	e.advance(time.Minute)
	e.feed(src, okLine("anna", "45.9.1.1"), 1)
	wantEvents(t, eventsOf(e.events(), "45.9.1.1"), `signin false x6 "anna"`, `signin true x1 "anna" before=5/5 day=6/6 tried=[anna]`)
}

// Several names tried from one address are one row; after a start each account still has its own refusals.
func TestEvents_EachAccountKeepsItsCountAfterAStart(t *testing.T) {
	t.Parallel()
	for name, stop := range map[string]bool{"running on": false, "started again": true} {
		t.Run(name, func(t *testing.T) {
			e, src := secEnv(t)
			for range 6 {
				e.feedAll(src, []string{refusedLine("admin", "45.9.1.1"), refusedLine("root", "45.9.1.1"), refusedLine("root", "45.9.1.1")})
			}
			if stop {
				e.svc.sec = secCounters{}
			}
			e.advance(time.Minute)
			e.feedAll(src, []string{okLine("admin", "203.0.113.9"), okLine("root", "198.51.100.9")})
			for _, r := range e.events() {
				if want := map[string]int{"admin": 6, "root": 12}[r.Who]; r.OK && (r.RefusedWho != 5 || r.RefusedWhoDay != want) {
					t.Errorf("%s: %d in the hour, %d in the day, want 5 and %d", r.Who, r.RefusedWho, r.RefusedWhoDay, want)
				}
			}
		})
	}
}

func TestEvents_GuessesFromInsideDoNotCountForTheDayOfAnAccount(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	e.feed(src, refusedLine("anna", "192.168.10.30"), 3)
	e.feed(src, okLine("anna", "192.168.10.30"), 1)
	r := e.events()[1]
	if r.RefusedAddr != 3 || r.RefusedWho != 3 || r.RefusedAddrDay != 3 || r.RefusedWhoDay != 0 {
		t.Fatalf("got %d/%d day %d/%d", r.RefusedAddr, r.RefusedWho, r.RefusedAddrDay, r.RefusedWhoDay)
	}
}

func TestEvents_Folding(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	// seven names from one address within 5 minutes are one row without an account
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		e.feed(src, refusedLine(name, "45.9.1.1"), 1)
	}
	r := e.events()[0]
	if len(e.events()) != 1 || r.Count != 7 || r.Account != "" || r.Who != "" || len(r.Tried) != story.MaxTried || !r.MoreTried {
		t.Fatalf("%+v", r)
	}
	// the next 5 minutes are a new row
	e.advance(5 * time.Minute)
	e.feed(src, refusedLine("a", "45.9.1.1"), 1)
	// accepted ones fold by the hour; the row keeps its id and gets a new change counter
	e.feed(src, okLine("bo", "45.9.2.2"), 1)
	first := e.events()[2]
	e.advance(time.Minute)
	e.feed(src, okLine("Bo", "45.9.2.2"), 2)
	got := e.events()[2]
	if len(e.events()) != 3 || got.ID != first.ID || got.Seq <= first.Seq || got.Count != 3 || !got.At.After(got.FirstAt) || got.LineLast <= got.LineFirst {
		t.Fatalf("%d rows; %+v", len(e.events()), got)
	}
	e.advance(time.Hour)
	e.feed(src, okLine("bo", "45.9.2.2"), 1)
	// an IPv6 computer is one by its /64
	e.feed(src, refusedLine("x", "2001:db8:1:2::1"), 1)
	e.feed(src, refusedLine("x", "2001:db8:1:2:ffff::9"), 1)
	if rows := e.events(); len(rows) != 5 || rows[4].Count != 2 {
		t.Fatalf("%d rows", len(rows))
	}
	// anything else is one row a line
	e.feed(src, evLine("settings_changed", "no", "-", "bo", "45.9.2.2"), 3)
	if n := len(e.events()); n != 8 {
		t.Fatalf("%d rows", n)
	}
}

func TestEvents_ARefusalAfterAnAcceptedSignInStartsANewRowForTheNextOne(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	e.feed(src, okLine("anna", "45.9.1.1"), 1)
	e.feed(src, refusedLine("anna", "45.9.7.7"), 1) // another address, the same account
	e.feed(src, okLine("anna", "45.9.1.1"), 1)
	wantEvents(t, eventsOf(e.events(), "45.9.1.1"), `signin true x1 "anna" before=0/0 day=0/0 tried=[]`, `signin true x1 "anna" before=0/1 day=0/1 tried=[]`)
}

func TestEvents_ASourceWithoutSavedLinesKeepsOnlyTheFields(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	if _, err := e.svc.SetPolicy(t.Context(), "admin@acme.example", src.ID, Policy{SaveLines: false, KeepHours: 24}); err != nil {
		t.Fatal(err)
	}
	e.feed(src, okLine("anna", "45.9.1.1"), 1)
	r := e.events()[0]
	if r.Account != "anna" || r.LineFirst != 0 || r.LineLast != 0 || !r.LineAt.IsZero() {
		t.Fatalf("%+v", r)
	}
}

func TestEvents_TheSenderOfTheLogIsNotWhereThePersonCameFrom(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	e.feed(src, okLine("anna", "192.168.10.9"), 1)
	if r := e.events()[0]; r.From.IsValid() {
		t.Fatalf("from %v", r.From)
	}
}

func TestEvents_AnOverlongTextOfAHostileLineDoesNotLoseTheBatch(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	e.feed(src, okLine(strings.Repeat("é", 300), "45.9.1.1"), 1)
	e.feed(src, evLine("Bad-Type", "ok", "admin", "a", "45.9.1.1"), 1)
	rows := e.events()
	if len(rows) != 1 || len([]rune(rows[0].Account)) != 64 {
		t.Fatalf("%+v", rows)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_events`); n != 2 {
		t.Fatalf("%d lines", n)
	}
}

func TestEvents_AQuotaPerSourceAndHourAndRoomForTheAddressThatKeepsGuessing(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	var lines []string
	for i := range 600 {
		lines = append(lines, refusedLine("u", spoof(i)))
	}
	e.feedAll(src, lines)
	refused := func() int { return count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE type = 'signin'`) }
	if refused() != 500 {
		t.Fatalf("%d rows", refused())
	}
	e.feed(src, refusedLine("u", "45.9.1.1"), refusedForExtra)
	e.feed(src, okLine("u", "45.9.1.1"), 1)
	e.feed(src, evLine("logging_off", "no", "-", "u", "45.9.1.1"), 1) // another class is not touched
	wantEvents(t, eventsOf(e.events(), "45.9.1.1"), `signin false x5 "u"`, `signin true x1 "u" before=5/5 day=5/605 tried=[u]`, `logging_off false x1 "u"`)
	view, err := e.svc.Sources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	c := view.Sources[0].Coverage
	if c.Over24h != 100 || c.Events24h != 607 || c.SigninAt == nil || c.RefusedAt == nil || c.ChangeAt == nil {
		t.Fatalf("%+v", c)
	}
}

// However many sign-ins and sign-outs of programs there are, the sign-in of an intruder is stored.
func TestEvents_AFloodOfSessionsNeverHidesSomebodyWhoGotIn(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	var lines []string
	for i := range 1200 {
		who := "job" + strconv.Itoa(i)
		lines = append(lines, okLine(who, "192.168.10.30"), evLine("signout", "no", "-", who, "192.168.10.30"))
	}
	e.feedAll(src, lines)
	stored := func(where string) int { return count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE `+where) }
	if a, b := stored(`type = 'signin' AND ok = 1`), stored(`type = 'signout'`); a != 1000 || b != 500 {
		t.Fatalf("%d sign-ins and %d sign-outs", a, b)
	}
	e.feed(src, refusedLine("admin", "45.9.1.1"), 6)
	e.feed(src, okLine("admin", "45.9.1.1"), 1)
	wantEvents(t, eventsOf(e.events(), "45.9.1.1"), `signin false x6 "admin"`, `signin true x1 "admin" before=5/5 day=6/6 tried=[admin]`)
	// the same act over and over is one row an hour
	e.advance(time.Hour)
	for range 50 {
		e.feedAll(src, []string{okLine("backup", "192.168.10.31"), evLine("signout", "no", "-", "backup", "192.168.10.31")})
	}
	wantEvents(t, eventsOf(e.events(), "192.168.10.31"), `signin true x50 "backup" before=0/0 day=0/0 tried=[]`, `signout false x50 "backup"`)
}

func TestEvents_AreStoredWhileStoringLinesIsPaused(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	disk := &fakeDisk{vol: e.vol}
	disk.set(-1_000_000_000)
	e.svc.disk, e.svc.cfg.DataDir = disk.read, t.TempDir()
	e.advance(time.Hour) // past the last disk reading
	res, err := e.svc.Ingest(t.Context(), []Line{{SourceID: src.ID, At: e.svc.now(), Text: okLine("anna", "45.9.1.1")}})
	if err != nil {
		t.Fatal(err)
	}
	if rows := e.events(); res.Dropped != 1 || len(rows) != 1 || rows[0].LineLast != 0 {
		t.Fatalf("%+v %+v", res, rows)
	}
}

func TestEvents_ABatchWakesTheStoriesOnce(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	e.feed(src, "some words", 1)
	select {
	case <-e.svc.wake:
		t.Fatal("woken without an event")
	default:
	}
	e.feed(src, okLine("anna", "45.9.1.1"), 1)
	e.feed(src, okLine("anna", "45.9.1.1"), 1) // does not block
	if len(e.svc.wake) != 1 {
		t.Fatal("not woken")
	}
}

func TestEvents_AScanIsOneRowPerAddressAndHour(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	targets := 14
	e.svc.scanned = func(signature.InsideConn, time.Time) int {
		if targets++; targets < 15 {
			return 0
		}
		return targets
	}
	e.feed(src, "IN 192.168.10.50 192.168.10.60", 1)
	e.feed(src, "IN 192.168.10.50 192.168.10.61", 2)
	rows := e.events()
	if len(rows) != 1 || rows[0].Type != story.RowScan || rows[0].Targets != 17 || addrText(rows[0].From) != "192.168.10.50" {
		t.Fatalf("%+v", rows)
	}
}

func TestEvents_TheOpenRowsOfAnAccountAreFoundByTheirIndex(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, q := range []string{closeByAddr, closeByWho} {
		rows, err := e.vol.Reader().QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+q, "a", "b", true)
		if err != nil {
			t.Fatal(err)
		}
		plan := ""
		for rows.Next() {
			var a, b, c int
			var d string
			if err := rows.Scan(&a, &b, &c, &d); err != nil {
				t.Fatal(err)
			}
			plan += d + "; "
		}
		_ = rows.Close()
		if !strings.Contains(plan, "USING INDEX") && !strings.Contains(plan, "USING COVERING INDEX") {
			t.Fatalf("%s: %s", q, plan)
		}
	}
}

// Ingest cost with events against without them: VEDETTE_MEASURE=1.
func TestMeasureIngestCostOfEvents(t *testing.T) {
	if os.Getenv("VEDETTE_MEASURE") == "" {
		t.Skip("set VEDETTE_MEASURE=1 to measure")
	}
	for _, tc := range []struct {
		name string
		line func(i int) string
	}{
		{"ordinary lines", func(int) string { return fw(1, "10.0.0.1") }},
		{"refused, one address", func(int) string { return refusedLine("admin", "45.9.1.1") }},
		{"refused, 500 addresses", func(i int) string { return refusedLine("admin", spoof(i%500)) }},
		{"accepted, 500 people", func(i int) string { return okLine(fmt.Sprintf("u%d", i%500), spoof(i%500)) }},
		{"settings changes", func(int) string { return evLine("settings_changed", "no", "-", "a", "45.9.1.1") }},
	} {
		for _, on := range []bool{false, true} {
			e, src := secEnv(t)
			if !on {
				read := e.svc.read
				e.svc.read = func(kind, line string) signature.Result {
					r := read(kind, line)
					r.Event = signature.Event{}
					return r
				}
			}
			batch := make([]string, MaxBatch)
			for i := range batch {
				batch[i] = tc.line(i)
			}
			start := time.Now()
			const n = 20
			for range n {
				e.feedAll(src, batch)
			}
			t.Logf("%s, events %v: %v per batch of 500", tc.name, on, time.Since(start)/n)
		}
	}
}

// Some devices write two or three lines for one wrong password, each in its own words: that is one try, whatever batches they come in.
// The same words again are another try, also within the same second.
func TestEvents_OneTryThatADeviceTellsInSeveralWaysCountsOnce(t *testing.T) {
	t.Parallel()
	const (
		ive   = "PulseSecure: - - - 2026-12-19 10:12:11 - ive - [45.9.1.1] bob(Office)[] - Login failed"
		wrong = ive + ". Reason: Wrong Password"
		after = ive + " using auth server Office (Local Authentication). Reason: Failed"
		host  = "<166>2026-12-11T22:03:00.000Z esx1 Hostd[2100]: "
	)
	for name, c := range map[string]struct {
		kind    string
		batches [][]string
		want    int
	}{
		"two wordings":                {"ivanti", [][]string{{wrong, after}}, 1},
		"in two batches":              {"ivanti", [][]string{{wrong}, {after}}, 1},
		"three tries in one second":   {"ivanti", [][]string{{wrong, after, wrong, after}, {after, wrong}}, 3},
		"the same words three times":  {"ivanti", [][]string{{wrong, wrong, wrong}}, 3},
		"an ESXi host and its events": {"esxi", [][]string{{host + "Rejected password for user root from 45.9.1.1", host + "[Originator@6876 sub=Vimsvc.ha-eventmgr] Event 5 : Cannot login root@45.9.1.1"}}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			src, err := e.svc.AddSource(t.Context(), "admin@acme.example", Input{Kind: c.kind, Name: "DEVICE", SenderIP: "192.168.10.9", Proto: "udp", Port: 514})
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range c.batches {
				e.feedAll(src, b)
			}
			rows := e.events()
			if len(rows) != 1 || rows[0].Count != c.want || rows[0].OK || len(rows[0].TriedN) != 1 || rows[0].TriedN[0] != c.want {
				t.Fatalf("got %+v, want one row of %d", rows, c.want)
			}
			e.advance(time.Minute)
			e.feedAll(src, []string{strings.Replace(wrong, "- Login failed. Reason: Wrong Password", "- Login succeeded for bob/Office (session:1a) from 45.9.1.1 with x.", 1)})
			if last := e.events()[len(e.events())-1]; c.kind == "ivanti" && (!last.OK || last.RefusedAddr != c.want || last.RefusedWhoDay != c.want) {
				t.Fatalf("what came before the sign-in: %+v, want %d", last, c.want)
			}
		})
	}
}

// The second wording of a try can come in the next five minutes' row: that row is not written for it alone.
func TestEvents_AnotherWordingOfATryMakesNoRowOfItsOwn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	src, err := e.svc.AddSource(t.Context(), "admin@acme.example", Input{Kind: "ivanti", Name: "DEVICE", SenderIP: "192.168.10.9", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	const ive = "PulseSecure: - - - 2026-12-19 10:12:11 - ive - [45.9.1.1] bob(Office)[] - Login failed"
	*e.clock = e.clock.Truncate(5 * time.Minute).Add(10*time.Minute - 200*time.Millisecond)
	e.feedAll(src, []string{ive + ". Reason: Wrong Password"})
	e.advance(400 * time.Millisecond)
	e.feedAll(src, []string{ive + " using auth server Office (Local Authentication). Reason: Failed"})
	if rows := e.events(); len(rows) != 1 || rows[0].Count != 1 {
		t.Fatalf("got %+v, want one row of one try", rows)
	}
}

// An AOS-CX switch writes one line that names the account alone and, a moment later, one that also says from where: one sign-in.
func TestEvents_ASignInToldWithAndWithoutTheAddressIsTheOneWithIt(t *testing.T) {
	t.Parallel()
	const at = "2026-12-01T15:15:22.599529-05:00 sw1 hpe-restd[1956]: Event|"
	for name, c := range map[string]struct {
		lines []string
		ok    bool
	}{
		"refused":  {[]string{at + "4601|LOG_ERR|AMM|-|Authentication failed for user satori in session -ZW", at + "4656|LOG_ERR|AMM|-|User satori login from 203.0.113.45 for REST session has failed"}, false},
		"accepted": {[]string{at + "4602|LOG_INFO|AMM|-|Authentication succeeded for user satori in session ZW", at + "4655|LOG_INFO|AMM|-|User satori logged in from 203.0.113.45 through REST session"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			src, err := e.svc.AddSource(t.Context(), "admin@acme.example", Input{Kind: "aruba-cx", Name: "SW", SenderIP: "192.168.10.9", Proto: "udp", Port: 514})
			if err != nil {
				t.Fatal(err)
			}
			e.feedAll(src, c.lines)
			rows := e.events()
			if len(rows) != 1 || rows[0].OK != c.ok || rows[0].Count != 1 || rows[0].From.String() != "203.0.113.45" {
				t.Fatalf("got %+v, want one from 203.0.113.45", rows)
			}
			e.advance(time.Minute)
			e.feedAll(src, c.lines[:1]) // alone it is all the box knows
			if rows = e.events(); len(rows) != 2 || rows[1].From.IsValid() || rows[1].Who != "satori" {
				t.Fatalf("got %+v, want a second row without an address", rows)
			}
		})
	}
}

// A line without an address goes only where the device is known to tell the same in another: a guess at the console is not a guess from
// the network that came in the same second.
func TestEvents_TriesWithoutAnAddressAreNotLostBesideOneFromTheNetwork(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	src := e.addLinux("web01", "192.168.10.9")
	lines := []string{"<86>Dec 25 08:00:00 web01 sshd[7]: Failed password for root from 203.0.113.9 port 22 ssh2"}
	for range 6 {
		lines = append(lines, "<86>Dec 25 08:00:00 web01 su[4410]: FAILED SU (to root) anna on pts/1")
	}
	e.feedAll(src, lines)
	var n [2]int
	for _, r := range e.events() {
		if r.From.IsValid() {
			n[0] += r.Count
		} else {
			n[1] += r.Count
		}
	}
	if n != [2]int{1, 6} {
		t.Fatalf("%d with and %d without an address, want 1 and 6: %+v", n[0], n[1], e.events())
	}
	// Two switch sign-ins without an address, one with: one of the two is told twice.
	sw, err := e.svc.AddSource(t.Context(), "admin@acme.example", Input{Kind: "aruba-cx", Name: "SW", SenderIP: "192.168.10.8", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	const at = "2026-12-01T15:15:22.599529-05:00 sw1 hpe-restd[1956]: Event|"
	alone := at + "4601|LOG_ERR|AMM|-|Authentication failed for user satori in session -ZW"
	e.feedAll(sw, []string{alone, alone, at + "4656|LOG_ERR|AMM|-|User satori login from 203.0.113.45 for REST session has failed"})
	n = [2]int{}
	for _, r := range e.events() {
		if r.SourceID == sw.ID && r.From.IsValid() {
			n[0] += r.Count
		} else if r.SourceID == sw.ID {
			n[1] += r.Count
		}
	}
	if n != [2]int{1, 1} {
		t.Fatalf("%d with and %d without an address, want one of each", n[0], n[1])
	}
}

// The first line of a refused try at the administrators' page of Ivanti does not say so when the realm has a name of its own; the second does.
func TestEvents_ATryTakesTheMostTellingClassOfItsLines(t *testing.T) {
	t.Parallel()
	const ive = "PulseSecure: - - - 2026-12-19 10:12:11 - ive - [45.9.1.1] boss(Staff Admins)"
	first, second := ive+"[] - Login failed. Reason: Wrong Password", ive+"[ROLE] - Login failed using auth server Administrators (Local Authentication). Reason: Failed"
	for _, lines := range [][]string{{first, second}, {second, first}} {
		e := newEnv(t)
		src, err := e.svc.AddSource(t.Context(), "admin@acme.example", Input{Kind: "ivanti", Name: "DEVICE", SenderIP: "192.168.10.9", Proto: "udp", Port: 514})
		if err != nil {
			t.Fatal(err)
		}
		e.feedAll(src, lines)
		if rows := e.events(); len(rows) != 1 || rows[0].Count != 1 || rows[0].Class != signature.ClassAdmin {
			t.Fatalf("got %+v, want one try at the administrators' page", rows)
		}
	}
}

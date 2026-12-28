package logs

import (
	"database/sql"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The link of an incident opens the lines it is about, on the Logs page: the parameters are the page's own.

func linkQuery(t *testing.T, link string) url.Values {
	t.Helper()
	path, raw, _ := strings.Cut(link, "?")
	if path != "/logs" || len(link) > maxLink || strings.ContainsAny(link, " \t\n\r") {
		t.Fatalf("link %q", link)
	}
	v, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatalf("link %q: %v", link, err)
	}
	return v
}

// linesAt reads what the page of an events link shows.
func linesAt(t *testing.T, e *env, link string) []Event {
	t.Helper()
	v := linkQuery(t, link)
	if v.Get("view") != "events" || v.Get("events.window") != "7d" {
		t.Fatalf("link %q", link)
	}
	got, err := e.svc.Events(t.Context(), EventQuery{Window: v.Get("events.window"), Source: v.Get("events.source"), Q: v.Get("events.q")})
	if err != nil {
		t.Fatal(err)
	}
	return got.Events
}

// A story links to its steps on the Logs page, and each step names the stored line that shows it, also two days later.
func TestLinkOfFailedLoginsFindsTheirLinesTwoDaysLater(t *testing.T) {
	t.Parallel()
	for name, addr := range map[string]string{"IPv4": "45.9.148.20", "IPv6": "2001:db8:1:2:a1b2:c3d4:e5f6:7890"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, src, p := authEnv(t)
			e.keepDays(7)
			e.guess(src, "root", addr, 5)
			ev := p.last(t)
			if q := linkQuery(t, ev.Link); q.Get("view") != "activity" || q.Get("story") != ev.Story {
				t.Fatalf("link %q", ev.Link)
			}
			e.advance(48 * time.Hour)
			got, err := e.svc.Lines(t.Context(), ev.Steps[0].Line)
			if err != nil || len(got) != 1 || !strings.Contains(got[0].Line, "Admin login failed") {
				t.Errorf("the line of the step: %+v, %v", got, err)
			}
		})
	}
}

func TestLinkOfASourceThatDoesNotSaveItsLines(t *testing.T) {
	t.Parallel()
	e, src, p := authEnv(t)
	if err := e.cfg.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE logs_sources SET save_lines = 0 WHERE id = ?`, src.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.guess(src, "root", "45.9.148.20", 5)
	if ev := p.last(t); ev.Steps[0].Line != "" || !strings.HasPrefix(ev.Link, "/logs?view=activity&story=") {
		t.Fatalf("%+v", ev)
	}
}

func TestLinkOfABadConnectionOpensItsDestination(t *testing.T) {
	t.Parallel()
	e, ff, p := mirrorEnv(t)
	ff.listed["domain:tracker.example.com"] = Listing{Feeds: []string{"s"}, Confidence: 0.7, SubFeeds: []string{"s"}, SubConfidence: 0.7}
	e.mirror(mi("sni", pc1, "a.tracker.example.com"), mi("flow", pc2, badIP))
	got := map[string]string{}
	for _, b := range p.bad {
		q := linkQuery(t, b.Link)
		if q.Get("view") != "bad" {
			t.Fatalf("link %q", b.Link)
		}
		got[b.Dest] = q.Get("bad.q")
	}
	if got["a.tracker.example.com"] != "tracker.example.com" || got[badIP] != badIP {
		t.Fatalf("%v", got)
	}
}

func TestLinkTextStaysEncodedAndShort(t *testing.T) {
	t.Parallel()
	hostile := `a b&view=ai#x"<script>`
	q := linkQuery(t, badLink(hostile))
	if q.Get("view") != "bad" || q.Get("bad.q") != hostile || len(q) != 2 {
		t.Fatalf("%v", q)
	}
	if got := badLink(strings.Repeat("é", 200)); got != "/logs?view=bad" { // encoded, past the bound: without the search
		t.Errorf("%q", got)
	}
	if got := linkQuery(t, badLink(strings.Repeat("a", 250))).Get("bad.q"); len(got) != maxLinkSearch { // what the page searches for
		t.Errorf("%d characters", len(got))
	}
}

func TestLinkSearchPieceOfASignature(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ sig, sample, want string }{
		{"link <name> went down on port <n>", "link eth1 went down on port 7", "went down on port"},
		{"<ip> gone <n>", "10.0.0.1 gone 3", ""},                         // shorter than 6 characters
		{"4625: Failed logon", "4625: An account failed to log on.", ""}, // a title of the product, not text of the line
		{"disk almost full <n>", "Disk almost full 3", ""},               // not in the sample as it is
	} {
		if got := searchPiece(c.sig, c.sample); got != c.want {
			t.Errorf("%q: %q, want %q", c.sig, got, c.want)
		}
	}
}

// The event of a source's new messages links to the lines of the newest: by its own words.
func TestLinkOfEveryAnomaly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := &pubs{}
	e.svc.cfg.Events = p
	src := e.addKind("nginx", "WEB-1", "192.168.10.11")
	e.feed(src, "the worker started", 10)
	*e.clock = t0.Add(25 * time.Hour)
	e.feed(src, "the fan of the chassis stopped turning", 2)
	e.detect()
	got := p.events()
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	notifyAccepts(t, got[0])
	if q := linkQuery(t, got[0].Link); q.Get("events.source") != src.ID || q.Get("events.q") != "the fan of the chassis stopped turning" {
		t.Fatalf("link %q of %q", got[0].Link, got[0].Title)
	}
	if len(linesAt(t, e, got[0].Link)) == 0 {
		t.Error("the link finds no line")
	}
}

func TestLinkOfTheSummaryOfBadConnections(t *testing.T) {
	t.Parallel()
	e, src, ff, p := iocEnv(t)
	for k := 1; k <= 3; k++ {
		e.feedAll(src, listFlood(ff, k, MaxIocHitsPerBatch, weakListing))
	}
	if len(p.summaries) != 1 || p.summaries[0].Link != "/logs?view=bad" {
		t.Fatalf("%+v", p.summaries)
	}
}

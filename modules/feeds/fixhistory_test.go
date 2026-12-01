package feeds

import (
	"database/sql"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// historyEnv is a pull env with the fix history feed pointed at the origin (endoflife.date on, so its release lines count, but never
// pulled) and one exploited CVE NVD changed recently: CVE-2021-22205, whose fixes NVD first stated on 30 Apr 2021 (the recorded
// answer testdata/nvdhistory/CVE-2021-22205.json, as NVD's CVE Change History API gave it) and whose record NVD last modified on
// 6 Aug 2026 (SSVC updates), with GitLab's release lines 13.11 (first released before NVD stated the fixes), 14.0 (between the two
// dates) and 18.6 (after both).
func historyEnv(t *testing.T) (*env, *origin) {
	t.Helper()
	e, o := pullEnv(t)
	e.only(fixHistoryFeedID, eolFeedID)
	e.setURL(fixHistoryFeedID, o.url("/rest/json/cvehistory/2.0"))
	const gitlab = "cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:*"
	write(t, e.db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO feeds_cve (cve, published, modified, assigner, updated_at) VALUES ('CVE-2021-22205', '2021-04-23T18:15:08.127Z', '2026-08-06T05:16:35.427Z', 'gitlab', '2026-11-01T00:00:00.000Z')`,
			`INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at) VALUES ('CVE-2021-22205', 'kev', 'cisa-kev', 'GitLab', 'GitLab', 'GitLab Community and Enterprise Edition Remote Code Execution', '2021-11-03', '2026-11-01T00:00:00.000Z')`,
			rangeSQL("CVE-2021-22205", "nvd", "gitlab", "gitlab", gitlab, "11.9.0", "13.8.8"),
			rangeSQL("CVE-2021-22205", "nvd", "gitlab", "gitlab", gitlab, "13.9.0", "13.9.6"),
			rangeSQL("CVE-2021-22205", "nvd", "gitlab", "gitlab", gitlab, "13.10.0", "13.10.3"),
			`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('gitlab', 'gitlab', '13.11', 'endoflife-date', '2021-04-22')`,
			`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('gitlab', 'gitlab', '14.0', 'endoflife-date', '2021-06-22')`,
			`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('gitlab', 'gitlab', '18.6', 'endoflife-date', '2026-11-20')`,
		} {
			if _, err := tx.ExecContext(t.Context(), q); err != nil {
				return err
			}
		}
		return nil
	})
	return e, o
}

// serveHistory answers the change history API with the recorded answer of CVE-2021-22205 and, for any other CVE, the answers of
// others (404 when none).
func serveHistory(t *testing.T, o *origin, others map[string]string) {
	t.Helper()
	recorded := testFile(t, "nvdhistory/CVE-2021-22205.json")
	o.serve("/rest/json/cvehistory/2.0", func(w http.ResponseWriter, r *http.Request) {
		cve := r.URL.Query().Get("cveId")
		body, ok := others[cve]
		if cve == "CVE-2021-22205" {
			body, ok = recorded, true
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	})
}

// gitlabBound is the fix bound FixBounds gives GitLab for CVE-2021-22205.
func gitlabBound(t *testing.T, e *env) (FixBound, bool) {
	t.Helper()
	const cve = "CVE-2021-22205"
	got, err := NewStore(e.db).FixBounds(t.Context(), []string{cve})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range got[cve] {
		if b.Vendor == "gitlab" && b.Product == "gitlab" {
			return b, true
		}
	}
	return FixBound{}, false
}

// The bound of a fix is the day NVD first stated it, read from NVD's change history, not NVD's last modification of the record: NVD
// keeps touching old records (here SSVC updates in 2026), which would leave every release line shipped since the fix unproved. Each
// request asks for one CVE a public list names, by its ID only. Without the history (not read yet, the feed off) the bound is the
// record's last modification again, never earlier.
func TestFixHistory_BoundIsTheDayNVDFirstStatedTheFix(t *testing.T) {
	t.Parallel()
	e, o := historyEnv(t)
	modified := time.Date(2026, 8, 6, 5, 16, 35, 427_000_000, time.UTC)
	if b, ok := gitlabBound(t, e); !ok || !b.At.Equal(modified) {
		t.Fatalf("before the history is read: %+v %v, want NVD's last modification", b, ok)
	}
	serveHistory(t, o, nil)
	if err := e.svc.Fetch(t.Context(), fixHistoryFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(fixHistoryFeedID); f.Status != "ok" {
		t.Fatalf("%+v", f)
	}
	hits := o.all()
	if len(hits) != 1 || hits[0].query != "cveId=CVE-2021-22205&resultsPerPage=5000&startIndex=0" {
		t.Fatalf("requests %+v, want the one CVE by its ID", hits)
	}
	stated := time.Date(2021, 4, 30, 19, 37, 16, 103_000_000, time.UTC)
	b, ok := gitlabBound(t, e)
	if !ok || !b.At.Equal(stated) || b.Origin != OriginNVD || !slices.Equal(b.Fixes, []string{"13.10.3", "13.8.8", "13.9.6"}) {
		t.Fatalf("bound %+v %v, want the fixes dated by NVD's initial analysis of %s", b, ok, stated)
	}
	if note := e.shown(fixHistoryFeedID).Error; note == nil || !strings.Contains(*note, "first stated the fixes of 1 CVE,") {
		t.Errorf("note %v", note)
	}
	// nothing changed in NVD's rows: the history is not asked again
	e.setNow(e.clock().Add(2 * time.Hour))
	if err := e.svc.Fetch(t.Context(), fixHistoryFeedID); err != nil {
		t.Fatal(err)
	}
	if n := len(o.all()); n != 1 {
		t.Errorf("%d requests after a pull with nothing new, want the first one alone", n)
	}
	// NVD now states a fix the history did not date: the history is asked again, and until then that fix keeps the record's time
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), rangeSQL("CVE-2021-22205", "nvd", "gitlab", "gitlab", "cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:*", "13.11.0", "13.11.2"))
		return err
	})
	if b, _ := gitlabBound(t, e); !b.At.Equal(modified) {
		t.Errorf("a fix the history does not date: bound %s, want NVD's last modification", b.At)
	}
	if err := e.svc.Fetch(t.Context(), fixHistoryFeedID); err != nil {
		t.Fatal(err)
	}
	if n := len(o.all()); n != 2 {
		t.Errorf("%d requests, want the history asked again once NVD's fixes changed", n)
	}
	// the feed switched off: the record's time again
	if c, body := e.put(fixHistoryFeedID, `{"enabled":false}`); c != 200 {
		t.Fatalf("%d %v", c, body)
	}
	if b, _ := gitlabBound(t, e); !b.At.Equal(modified) {
		t.Errorf("feed off: bound %s, want NVD's last modification", b.At)
	}
}

// A history Vedette cannot read (NVD has none for the CVE, or an answer not in the API's format) leaves the bound as it was, and the
// pull goes on with the next CVE.
func TestFixHistory_UnreadHistoryKeepsTheRecordTime(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]string{
		"no history":             "",
		"another CVE's changes":  strings.ReplaceAll(testFile(t, "nvdhistory/CVE-2021-22205.json"), `"CVE-2021-22205"`, `"CVE-2021-22204"`),
		"not the API's format":   `{"totalResults":1,"format":"NVD_CVE","cveChanges":[]}`,
		"a configuration object": `{"totalResults":1,"format":"NVD_CVEHistory","cveChanges":[{"change":{"cveId":"CVE-2021-22205","sourceIdentifier":"nvd@nist.gov","created":"2021-04-30T19:37:16.103","details":[{"type":"CPE Configuration","newValue":{"cpe":"x"}}]}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, o := historyEnv(t)
			o.serve("/rest/json/cvehistory/2.0", func(w http.ResponseWriter, r *http.Request) {
				if answer == "" {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write([]byte(answer))
			})
			if err := e.svc.Fetch(t.Context(), fixHistoryFeedID); err != nil {
				t.Fatal(err)
			}
			if f := e.feed(fixHistoryFeedID); f.Status != "ok" {
				t.Fatalf("%+v", f)
			}
			if b, _ := gitlabBound(t, e); !b.At.Equal(time.Date(2026, 8, 6, 5, 16, 35, 427_000_000, time.UTC)) {
				t.Errorf("bound %s, want NVD's last modification", b.At)
			}
		})
	}
}

// fixIntroductions dates each fix by the NVD change that introduced its current value and that no later change took away. A fix a
// CNA's change introduced, one stated before the first detailed change, an included end and a platform match date nothing.
func TestFixIntroductions(t *testing.T) {
	t.Parallel()
	at := func(s string) time.Time { x, _ := time.Parse(time.DateOnly, s); return x }
	cfg := func(lines ...string) string { return "OR\n     " + strings.Join(lines, "\n     ") }
	const (
		w15 = "*cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:* versions from (including) 1.0 up to (excluding) 1.5"
		w16 = "*cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:* versions up to (excluding) 1.6"
		w17 = "*cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:* versions from (including) 1.6 up to (excluding) 1.7"
		g20 = "*cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:* versions up to (including) 2.0"
		h30 = "*cpe:2.3:a:acme:hub:*:*:*:*:*:*:*:* versions up to (excluding) 3.0"
		os  = "cpe:2.3:o:acme:os:-:*:*:*:*:*:*:*"
	)
	changes := []historyChange{
		{At: at("2021-04-30"), NVD: true, New: []string{cfg(w15, w16, g20, os)}},
		{At: at("2021-05-02"), NVD: false, New: []string{cfg(h30)}},                                                // a CNA's configuration
		{At: at("2022-01-10"), NVD: true, Old: []string{cfg(w15, w16, g20, os)}, New: []string{cfg(w15, g20, os)}}, // 1.6 taken away
		{At: at("2023-03-01"), NVD: true, New: []string{cfg(w16, w17)}},                                            // and stated again, with 1.7
		{At: at("2026-08-06"), NVD: true, Old: []string{cfg(w16, w17)}, New: []string{cfg(w16, w17)}},              // a change that keeps them
	}
	since, covers := fixIntroductions(changes)
	want := map[fixKey]time.Time{
		{"acme", "widget_server", "1.5"}: at("2021-04-30"),
		{"acme", "widget_server", "1.6"}: at("2023-03-01"),
		{"acme", "widget_server", "1.7"}: at("2023-03-01"),
	}
	if len(since) != len(want) {
		t.Errorf("dated %v, want %v", since, want)
	}
	for k, w := range want {
		if !since[k].Equal(w) {
			t.Errorf("%v: %s, want %s", k, since[k], w)
		}
	}
	if !covers.Equal(at("2026-08-06")) {
		t.Errorf("covers %s", covers)
	}
	// a remap at one time: the same fix leaves one configuration and comes in another, read as one change, so it keeps its day
	remap := []historyChange{
		{At: at("2021-04-30"), NVD: true, New: []string{cfg(w15)}},
		{At: at("2024-12-20"), NVD: true, Old: []string{cfg(w15)}},
		{At: at("2024-12-20"), NVD: true, New: []string{cfg(w15, os)}},
	}
	if since, _ := fixIntroductions(remap); !since[fixKey{"acme", "widget_server", "1.5"}].Equal(at("2021-04-30")) {
		t.Errorf("remap: %v", since)
	}
}

// addGitlabCVE adds an exploited CVE with the same GitLab rows as CVE-2021-22205 (so the history could help it the same way),
// published on published, NVD last modified on 6 Aug 2026.
func addGitlabCVE(t *testing.T, e *env, cve, published string) {
	t.Helper()
	const gitlab = "cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:*"
	write(t, e.db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO feeds_cve (cve, published, modified, assigner, updated_at) VALUES ('` + cve + `', '` + published + `', '2026-08-06T05:16:35.427Z', 'gitlab', '2026-11-01T00:00:00.000Z')`,
			`INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at) VALUES ('` + cve + `', 'kev', 'cisa-kev', 'GitLab', 'GitLab', 'x', '2021-11-03', '2026-11-01T00:00:00.000Z')`,
			rangeSQL(cve, "nvd", "gitlab", "gitlab", gitlab, "11.9.0", "13.8.8"),
			rangeSQL(cve, "nvd", "gitlab", "gitlab", gitlab, "13.9.0", "13.9.6"),
			rangeSQL(cve, "nvd", "gitlab", "gitlab", gitlab, "13.10.0", "13.10.3"),
		} {
			if _, err := tx.ExecContext(t.Context(), q); err != nil {
				return err
			}
		}
		return nil
	})
}

// recordedFor is, for each of cves, the recorded history of CVE-2021-22205 as its answer (the same changes); the handler writes only
// these fixed answers, never what the request carries.
func recordedFor(t *testing.T, cves ...string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, cve := range cves {
		out[cve] = []byte(strings.ReplaceAll(testFile(t, "nvdhistory/CVE-2021-22205.json"), `"CVE-2021-22205"`, `"`+cve+`"`))
	}
	return out
}

// boundAt is the time of GitLab's fix bound of cve (zero when it has none).
func boundAt(t *testing.T, e *env, cve string) time.Time {
	t.Helper()
	got, err := NewStore(e.db).FixBounds(t.Context(), []string{cve})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range got[cve] {
		if b.Vendor == "gitlab" && b.Product == "gitlab" {
			return b.At
		}
	}
	return time.Time{}
}

// historyCalls counts the requests of each CVE.
func historyCalls(o *origin) map[string]int {
	out := map[string]int{}
	for _, h := range o.all() {
		for p := range strings.SplitSeq(h.query, "&") {
			if v, ok := strings.CutPrefix(p, "cveId="); ok {
				out[v]++
			}
		}
	}
	return out
}

var (
	gitlabStated   = time.Date(2021, 4, 30, 19, 37, 16, 103_000_000, time.UTC)
	gitlabModified = time.Date(2026, 8, 6, 5, 16, 35, 427_000_000, time.UTC)
)

// Review r1 M1: a CVE NVD never answers for (503 after every try) is set aside for a day: the next pull goes on with the next CVE
// instead of asking it first again, and it is asked again the day after. A refusal (403) stops the pull, keeps what was read, and sets
// nothing aside: the refused CVE is asked first again.
func TestFixHistory_ACVENVDDoesNotAnswerIsSetAside(t *testing.T) {
	t.Parallel()
	for _, refused := range []bool{false, true} {
		e, o := historyEnv(t)
		addGitlabCVE(t, e, "CVE-2021-10001", "2021-01-05T00:00:00.000Z") // older: asked first
		code := http.StatusServiceUnavailable
		if refused {
			code = http.StatusForbidden
		}
		answers := recordedFor(t, "CVE-2021-22205")
		o.serve("/rest/json/cvehistory/2.0", func(w http.ResponseWriter, r *http.Request) {
			if a, ok := answers[r.URL.Query().Get("cveId")]; ok {
				_, _ = w.Write(a)
				return
			}
			w.WriteHeader(code)
		})
		_ = e.svc.Fetch(t.Context(), fixHistoryFeedID)
		e.setNow(e.clock().Add(2 * time.Hour))
		_ = e.svc.Fetch(t.Context(), fixHistoryFeedID)
		calls := historyCalls(o)
		if refused {
			if calls["CVE-2021-22205"] != 0 || calls["CVE-2021-10001"] != 2 {
				t.Errorf("refused: requests %v, want the refused CVE asked first at each pull, the other never", calls)
			}
			continue
		}
		if calls["CVE-2021-10001"] != 1+len(nvdRetryWaits) || calls["CVE-2021-22205"] != 1 {
			t.Fatalf("requests %v: want the failing CVE tried once (with its retries), then the next CVE read", calls)
		}
		if got := boundAt(t, e, "CVE-2021-22205"); !got.Equal(gitlabStated) {
			t.Errorf("the next CVE's bound %s, want %s", got, gitlabStated)
		}
		if got := boundAt(t, e, "CVE-2021-10001"); !got.Equal(gitlabModified) {
			t.Errorf("the CVE NVD did not answer for: bound %s, want the record's time", got)
		}
		e.setNow(e.clock().Add(23 * time.Hour)) // a day after it was set aside
		_ = e.svc.Fetch(t.Context(), fixHistoryFeedID)
		if n := historyCalls(o)["CVE-2021-10001"]; n != 2*(1+len(nvdRetryWaits)) {
			t.Errorf("a day later: %d requests of the CVE set aside, want it asked again", n)
		}
	}
}

// Review r1 M1 and L2: a refusal after a good read keeps that read; the pull stops there.
func TestFixHistory_RefusalKeepsTheReadsSoFar(t *testing.T) {
	t.Parallel()
	e, o := historyEnv(t)
	addGitlabCVE(t, e, "CVE-2021-90001", "2021-05-01T00:00:00.000Z") // newer: asked second
	addGitlabCVE(t, e, "CVE-2021-90002", "2021-05-02T00:00:00.000Z") // third, never asked
	answers := recordedFor(t, "CVE-2021-22205")
	o.serve("/rest/json/cvehistory/2.0", func(w http.ResponseWriter, r *http.Request) {
		if a, ok := answers[r.URL.Query().Get("cveId")]; ok {
			_, _ = w.Write(a)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	if err := e.svc.Fetch(t.Context(), fixHistoryFeedID); err != nil {
		t.Fatal(err)
	}
	if calls := historyCalls(o); calls["CVE-2021-22205"] != 1 || calls["CVE-2021-90001"] != 1 || calls["CVE-2021-90002"] != 0 {
		t.Errorf("requests %v, want the pull stopped at the refusal", calls)
	}
	if got := boundAt(t, e, "CVE-2021-22205"); !got.Equal(gitlabStated) {
		t.Errorf("the read before the refusal: bound %s, want %s", got, gitlabStated)
	}
	if f := e.feed(fixHistoryFeedID); f.Status != "ok" {
		t.Errorf("%+v", f)
	}
}

// Review r1 L2 and r2 Low 1: a history of several pages is read from each next startIndex; one that ends before totalResults (an
// empty page), changes its total between pages, or needs more than historyMaxPages pages is unreadable: the bound stays the record's.
func TestFixHistory_Pages(t *testing.T) {
	t.Parallel()
	page := func(total int, changes ...string) string {
		return `{"resultsPerPage":1,"startIndex":0,"totalResults":` + strconv.Itoa(total) + `,"format":"NVD_CVEHistory","version":"2.0","cveChanges":[` + strings.Join(changes, ",") + `]}`
	}
	change := func(at, fix string) string {
		return `{"change":{"cveId":"CVE-2021-22205","sourceIdentifier":"nvd@nist.gov","created":"` + at + `","details":[{"type":"CPE Configuration","newValue":"OR\n     *cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:* versions up to (excluding) ` + fix + `"}]}}`
	}
	all := []string{change("2021-04-30T19:37:16.103", "13.8.8"), change("2021-05-02T10:00:00.000", "13.9.6"), change("2021-05-03T10:00:00.000", "13.10.3")}
	// every fix in the first change: a history cut after it would date them all
	first := `{"change":{"cveId":"CVE-2021-22205","sourceIdentifier":"nvd@nist.gov","created":"2021-04-30T19:37:16.103","details":[{"type":"CPE Configuration","newValue":"OR\n     *cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:* versions up to (excluding) 13.8.8\n     *cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:* versions up to (excluding) 13.9.6\n     *cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:* versions up to (excluding) 13.10.3"}]}}`
	cases := []struct {
		name  string
		pages func(start int) string
		want  time.Time
		asked int
	}{
		{"three pages", func(start int) string { return page(3, all[start]) }, time.Date(2021, 5, 3, 10, 0, 0, 0, time.UTC), 3},
		{"an empty page before the total", func(start int) string {
			if start == 0 {
				return page(3, first)
			}
			return page(3)
		}, gitlabModified, 2},
		{"the total changes", func(start int) string {
			if start == 0 {
				return page(2, first)
			}
			return page(3, all[2])
		}, gitlabModified, 2},
		{"more pages than the cap", func(start int) string { return page(100, all[min(start, 2)]) }, gitlabModified, historyMaxPages},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, o := historyEnv(t)
			var starts []string
			var mu sync.Mutex
			o.serve("/rest/json/cvehistory/2.0", func(w http.ResponseWriter, r *http.Request) {
				start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
				mu.Lock()
				starts = append(starts, r.URL.Query().Get("startIndex"))
				mu.Unlock()
				_, _ = w.Write([]byte(c.pages(start)))
			})
			if err := e.svc.Fetch(t.Context(), fixHistoryFeedID); err != nil {
				t.Fatal(err)
			}
			if len(starts) != c.asked || starts[0] != "0" || len(starts) > 1 && starts[1] != "1" {
				t.Errorf("startIndex asked %v, want %d pages from 0, 1, ...", starts, c.asked)
			}
			if got := boundAt(t, e, "CVE-2021-22205"); !got.Equal(c.want) {
				t.Errorf("bound %s, want %s", got, c.want)
			}
		})
	}
}

// Review r1 L2: the requests of one pull, one CVE after another, are nvdPause apart (the slot every NVD request of the box shares).
// Not parallel: it sets nvdPause (0 in the other tests).
func TestFixHistory_RequestsAreNVDPauseApart(t *testing.T) {
	pause := nvdPause
	t.Cleanup(func() { nvdPause = pause })
	nvdPause = 6 * time.Second
	e, o := historyEnv(t)
	addGitlabCVE(t, e, "CVE-2021-90001", "2021-05-01T00:00:00.000Z")
	addGitlabCVE(t, e, "CVE-2021-90002", "2021-05-02T00:00:00.000Z")
	answers := recordedFor(t, "CVE-2021-22205", "CVE-2021-90001", "CVE-2021-90002")
	o.serve("/rest/json/cvehistory/2.0", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(answers[r.URL.Query().Get("cveId")])
	})
	if err := e.svc.Fetch(t.Context(), fixHistoryFeedID); err != nil {
		t.Fatal(err)
	}
	if n := len(o.all()); n != 3 {
		t.Fatalf("%d requests, want 3", n)
	}
	// the test clock stands still while a wait is faked: the slots are booked at +0 s, +6 s and +12 s, one nvdPause apart
	if got := e.waited(); !slices.Equal(got, []time.Duration{6 * time.Second, 12 * time.Second}) {
		t.Errorf("waits %v, want the requests booked nvdPause apart", got)
	}
}

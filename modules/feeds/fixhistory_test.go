package feeds

import (
	"database/sql"
	"net/http"
	"slices"
	"strings"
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

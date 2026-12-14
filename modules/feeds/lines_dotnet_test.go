package feeds

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

const dotnetBase = "https://builds.dotnet.microsoft.com"

// dotnetFixture reads the trimmed real index and channel files (testdata/dotnet) as the pull does, the index's addresses on base.
func dotnetFixture(t *testing.T, now time.Time) (dotnetIndex, []dotnetRead) {
	t.Helper()
	base, _ := url.Parse(dotnetBase + "/dotnet/release-metadata/releases-index.json")
	idx, err := parseDotnetIndex([]byte(testFile(t, "dotnet/releases-index.json")), base, now)
	if err != nil {
		t.Fatal(err)
	}
	var reads []dotnetRead
	for _, ch := range idx.read {
		rd, err := parseDotnetChannel([]byte(testFile(t, "dotnet/"+ch.Channel+".json")), ch)
		if err != nil {
			t.Fatal(err)
		}
		reads = append(reads, rd)
	}
	return idx, reads
}

// rowsText is a statement's rows as "line status fixed" texts, the convention's rows marked "conv".
func rowsText(st lineStatement) []string {
	var out []string
	for _, r := range st.Rows {
		s := r.Line + " " + r.Status
		if r.Fixed != "" {
			s += " " + r.Fixed
		}
		if r.Status == "unaffected" && !r.Explicit {
			s += " conv"
		}
		out = append(out, s)
	}
	return out
}

func statementOf(sts []lineStatement, product, cve string) (lineStatement, bool) {
	i := slices.IndexFunc(sts, func(s lineStatement) bool { return s.Product == product && s.CVE == cve })
	if i < 0 {
		return lineStatement{}, false
	}
	return sts[i], true
}

// The real releases of four days of 2026: a channel that lists a CVE is fixed from the highest release that lists it; a channel with a
// release the day the CVE first appears that does not list it is not affected by the convention, unless its support ends within 30
// days of that day (9.0 and 8.0 ended on 2026-11-10: 9.0.23 that day did not list CVE-2026-118747, which affected 9.0); a preview
// says nothing; a channel whose support ended years ago is not read.
func TestDotnetStatements_RealDays(t *testing.T) {
	t.Parallel()
	idx, reads := dotnetFixture(t, time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	if len(idx.read) != 4 || !slices.Equal(idx.notRead, []string{"2022-05-10"}) {
		t.Fatalf("read %+v, not read %v", idx.read, idx.notRead)
	}
	sts := dotnetStatements(reads, idx, map[string]string{"rt": "runtime", "asp": "aspnetcore-runtime"})
	for _, c := range []struct {
		cve, day string
		rows     []string
	}{
		{"CVE-2026-118747", "2026-11-10", []string{"10.0 fixed 10.0.15", "11.0 fixed 11.0.0", "8.0 fixed 8.0.34"}},
		{"CVE-2026-118746", "2026-11-10", []string{"10.0 unaffected conv", "11.0 fixed 11.0.0"}},
		{"CVE-2026-26127", "2026-03-10", []string{"10.0 fixed 10.0.4", "8.0 unaffected conv", "9.0 fixed 9.0.14"}},
		{"CVE-2026-58649", "2026-09-08", []string{"10.0 fixed 10.0.12", "8.0 fixed 8.0.31", "9.0 fixed 9.0.20"}},
		{"CVE-2026-70175", "2026-10-13", []string{"10.0 fixed 10.0.15", "11.0 fixed 11.0.0", "8.0 fixed 8.0.34", "9.0 fixed 9.0.23"}},
		// 8.0 and 9.0 had releases that day without it, but their support ended 28 days later
		{"CVE-2026-96957", "2026-10-13", []string{"10.0 fixed 10.0.13"}},
	} {
		for _, product := range []string{"rt", "asp"} {
			st, ok := statementOf(sts, product, c.cve)
			if !ok || st.StatedAt != c.day || !slices.Equal(rowsText(st), c.rows) || !strings.HasPrefix(st.Ref, "https://github.com/dotnet/core/") {
				t.Errorf("%s %s: %+v, rows %v, want %v from %s", product, c.cve, st, rowsText(st), c.rows, c.day)
			}
		}
	}
	// a channel not read with a release on or after the day: it could list the CVE, so the convention says nothing
	idx.notRead = append(idx.notRead, "2026-03-10")
	st, _ := statementOf(dotnetStatements(reads, idx, map[string]string{"rt": "runtime"}), "rt", "CVE-2026-26127")
	if got := rowsText(st); !slices.Equal(got, []string{"10.0 fixed 10.0.4", "9.0 fixed 9.0.14"}) {
		t.Errorf("with a channel not read that day: %v", got)
	}
}

// The index and a channel's file fail closed: an entry Vedette cannot follow, or a release that does not read, fails the pull.
func TestDotnetParse_FailsClosed(t *testing.T) {
	t.Parallel()
	base, _ := url.Parse(dotnetBase + "/dotnet/release-metadata/releases-index.json")
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	entry := func(ch, u string) string {
		return fmt.Sprintf(`{"channel-version":%q,"latest-release-date":"2026-11-10","eol-date":"2028-11-14","releases.json":%q}`, ch, u)
	}
	good := dotnetBase + "/dotnet/release-metadata/10.0/releases.json"
	for name, body := range map[string]string{
		"another host":    `{"releases-index":[` + entry("10.0", "https://example.com/dotnet/release-metadata/10.0/releases.json") + `]}`,
		"another path":    `{"releases-index":[` + entry("10.0", dotnetBase+"/dotnet/release-metadata/9.0/releases.json") + `]}`,
		"another scheme":  `{"releases-index":[` + entry("10.0", "http://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json") + `]}`,
		"a query":         `{"releases-index":[` + entry("10.0", good+"?x=1") + `]}`,
		"not a channel":   `{"releases-index":[` + entry("10", dotnetBase+"/dotnet/release-metadata/10/releases.json") + `]}`,
		"a channel twice": `{"releases-index":[` + entry("10.0", good) + `,` + entry("10.0", good) + `]}`,
		"no channel":      `{"releases-index":[]}`,
		"not json":        `<html>`,
	} {
		if _, err := parseDotnetIndex([]byte(body), base, now); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	var many []string
	for i := range dotnetMaxChannels + 1 {
		ch := fmt.Sprintf("%d.0", 20+i)
		many = append(many, entry(ch, dotnetBase+"/dotnet/release-metadata/"+ch+"/releases.json"))
	}
	if _, err := parseDotnetIndex([]byte(`{"releases-index":[`+strings.Join(many, ",")+`]}`), base, now); err == nil {
		t.Error("more channels than the pull reads: read")
	}
	ch := dotnetChannel{Channel: "10.0", URL: good, EOL: "2028-11-14"}
	release := func(version, rt, cve string) string {
		return fmt.Sprintf(`{"channel-version":"10.0","releases":[{"release-date":"2026-11-10","release-version":%q,"runtime":{"version":%q},"cve-list":[{"cve-id":%q}]}]}`, version, rt, cve)
	}
	for name, body := range map[string]string{
		"another channel":       strings.Replace(release("10.0.15", "10.0.15", "CVE-2026-1234"), `"channel-version":"10.0"`, `"channel-version":"9.0"`, 1),
		"a release of another":  release("9.0.15", "9.0.15", "CVE-2026-1234"),
		"a runtime of another":  release("10.0.15", "9.0.15", "CVE-2026-1234"),
		"a CVE id that is not":  release("10.0.15", "10.0.15", "CVE-26-1"),
		"no releases":           `{"channel-version":"10.0","releases":[]}`,
		"a day that is not one": strings.Replace(release("10.0.15", "10.0.15", "CVE-2026-1234"), "2026-11-10", "10/11/2026", 1),
	} {
		if _, err := parseDotnetChannel([]byte(body), ch); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	rd, err := parseDotnetChannel([]byte(release("10.0.0-rc.2", "10.0.0-rc.2.25502.107", "CVE-2026-1234")), ch)
	if err != nil || len(rd.releases) != 0 {
		t.Errorf("a release candidate: %+v %v", rd, err)
	}
	rd, err = parseDotnetChannel([]byte(release("10.0.15", "10.0.15", "cve-2026-1234")), ch)
	if err != nil || len(rd.releases) != 1 || !slices.Equal(rd.releases[0].cves, []string{"CVE-2026-1234"}) {
		t.Errorf("a lower-case id: %+v %v", rd, err)
	}
}

// The pull reads the index, then each channel; a channel that fails fails the pull and the stored statements stay. Findings reads the
// statements as a one-way source whose conventions need other ranges.
func TestDotnetPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(dotnetFeedID)
	e.setURL(dotnetFeedID, o.url("/dotnet/release-metadata/releases-index.json"))
	o.body("/dotnet/release-metadata/releases-index.json", `"i1"`, strings.ReplaceAll(testFile(t, "dotnet/releases-index.json"), dotnetBase, o.url("")))
	for _, ch := range []string{"8.0", "9.0", "10.0", "11.0"} {
		o.body("/dotnet/release-metadata/"+ch+"/releases.json", `"c1"`, testFile(t, "dotnet/"+ch+".json"))
	}
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2026-118746", "CVE-2026-118747", "CVE-2026-26127"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-11-10T18:00:00.000Z', 'Analyzed', '2026-11-12T00:00:00.000Z')`, c); err != nil {
				return err
			}
		}
		return nil
	})
	if err := e.svc.Fetch(t.Context(), dotnetFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(dotnetFeedID); f.Status != "ok" {
		t.Fatalf("%+v", f)
	}
	if n := rowsOf(t, e.db, "feeds_line_cve"); n != 6 { // three catalogue CVEs, two products
		t.Fatalf("covers %d, want 6", n)
	}
	if o.count("/dotnet/release-metadata/5.0/releases.json") != 0 {
		t.Error("a channel whose support ended years ago was read")
	}
	rows, covers, _, err := NewStore(e.db).LineData(t.Context(), []string{"CVE-2026-118746"}, e.clock())
	if err != nil || len(covers) != 2 || !covers[0].NeedsRanges || covers[0].Listed != ListedFixedRelease || covers[0].Rank != RankVendor ||
		covers[0].StatedAt.Format(time.DateOnly) != "2026-11-10" {
		t.Fatalf("covers %+v %v", covers, err)
	}
	if len(rows) != 4 {
		t.Errorf("rows %+v", rows)
	}
	// rows of a source line-sources.json does not name (stored by a later build) say nothing
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_line_cve (source_id, product, cve, stated_at, ref) VALUES ('cisa-kev', 'microsoft|.net', 'CVE-2026-118746', '2026-11-10', '')`); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_line_status (source_id, product, cve, line, status, fixed, explicit) VALUES ('cisa-kev', 'microsoft|.net', 'CVE-2026-118746', '8.0', 'fixed', '8.0.34', 1)`)
		return err
	})
	if rows, covers, _, err := NewStore(e.db).LineData(t.Context(), []string{"CVE-2026-118746"}, e.clock()); err != nil || len(covers) != 2 || len(rows) != 4 {
		t.Errorf("a source line-sources.json does not name was read: %d covers, %d rows, %v", len(covers), len(rows), err)
	}
	// a channel that fails: the pull fails, nothing stored changes
	o.serve("/dotnet/release-metadata/9.0/releases.json", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	o.body("/dotnet/release-metadata/releases-index.json", `"i2"`, strings.ReplaceAll(testFile(t, "dotnet/releases-index.json"), dotnetBase, o.url("")))
	e.setNow(e.clock().Add(25 * time.Hour))
	_ = e.svc.Fetch(t.Context(), dotnetFeedID)
	if f := e.feed(dotnetFeedID); f.Status == "ok" || o.count("/dotnet/release-metadata/9.0/releases.json") != 2 {
		t.Errorf("a channel that failed: %+v", f)
	}
	if n := rowsOf(t, e.db, "feeds_line_cve"); n != 7 { // the six of the source and the row of another
		t.Errorf("after a failed pull: %d covers", n)
	}
}

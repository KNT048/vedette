package feeds

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

const aspnetKey = "microsoft|asp.net core"

func announcementTestIssues(t testing.TB) []announcementIssue {
	t.Helper()
	var out []announcementIssue
	if err := json.Unmarshal([]byte(testFile(t, "announcements/issues.json")), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// saidOf writes statements as text: per statement its product, day, issue and components, then per row its line, releases and systems.
func saidOf(sts []lineStatement) string {
	var b strings.Builder
	for _, s := range sts {
		product := map[string]string{"microsoft|.net": "net", aspnetKey: "asp"}[s.Product]
		fmt.Fprintf(&b, "%s %s %s #%s %s", s.CVE, product, s.StatedAt, strings.TrimPrefix(s.Ref, announcementIssuePrefix), strings.Join(s.Components, ","))
		for _, r := range s.Rows {
			if r.Status != "affected" || !r.Explicit {
				b.WriteString(" NOT-AFFECTED-ROW")
			}
			fmt.Fprintf(&b, "; %s %s>%s", r.Line, r.Introduced, r.Fixed)
			if r.LastAffected != "" {
				b.WriteString(" last " + r.LastAffected)
			}
			if len(r.Platforms) > 0 {
				b.WriteString(" on " + strings.Join(r.Platforms, "+"))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func read(t testing.TB, issues []announcementIssue) ([]lineStatement, Stats) {
	t.Helper()
	d, err := dotnetParts()
	if err != nil {
		t.Fatal(err)
	}
	tl := newTally()
	return announcementStatements(d, issues, []string{d.familyKey, aspnetKey}, tl), tl.stats()
}

// Real announcements: the parts, the releases from runtime packs only, the systems from whole sentences, two issues of one CVE as one
// statement, a name not placed kept as "", and an old announcement without a table stating nothing.
func TestAnnouncementStatements_Real(t *testing.T) {
	t.Parallel()
	sts, st := read(t, announcementTestIssues(t))
	want := `CVE-2022-41089 net 2022-12-13 #242 desktop; 3.1/desktop 3.1.0>3.1.32 on windows; 6.0/desktop 6.0.0>6.0.12 on windows; 7.0/desktop 7.0.0>7.0.1 on windows
CVE-2024-21409 net 2024-04-09 #303 desktop; 6.0/desktop >6.0.29 on windows; 7.0/desktop >7.0.18 on windows; 8.0/desktop >8.0.4 on windows
CVE-2026-109475 net 2026-11-10 #500 runtime; 10.0 10.0.0>10.0.15 on linux+macos; 11.0 11.0.0>11.0.0 on linux+macos; 8.0 8.0.0>8.0.34 on linux+macos; 9.0 9.0.0>9.0.23 on linux+macos
CVE-2026-114155 net 2026-11-10 #502 sdk; 10.0/sdk > on linux+macos; 11.0/sdk > on linux+macos
CVE-2026-118740 net 2026-11-11 #526 ,package
CVE-2026-133284 net 2026-12-08 #528 runtime; 10.0 10.0.0>10.0.16 on linux; 11.0 11.0.0>11.0.1 on linux
CVE-2026-133285 net 2026-12-08 #529 runtime; 10.0 10.0.0>10.0.16; 11.0 11.0.0>11.0.1
CVE-2026-133286 net 2026-12-08 #530 package
CVE-2026-133298 net 2026-12-09 #553 aspnetcore
CVE-2026-133298 asp 2026-12-09 #553 aspnetcore; 10.0 10.0.0>10.0.16; 11.0 11.0.0>11.0.1; 2.3 >
CVE-2026-139922 net 2026-12-08 #536 runtime; 10.0 10.0.0>10.0.16 on windows; 11.0 11.0.0>11.0.1 on windows; 2.5 > on windows
CVE-2026-70197 net 2026-10-25 #493 package,runtime; 10.0 10.0.0>10.0.14 on windows; 11.0 11.0.0>11.0.0 on windows; 8.0 8.0.0>8.0.33 on windows; 9.0 9.0.0>9.0.22 on windows
CVE-2026-85790 net 2026-10-13 #470 runtime; 2.5 > on windows; 2.6 > on windows
CVE-2026-96235 net 2026-10-13 #483 desktop; 10.0/desktop 10.0.0>10.0.13 on windows; 11.0/desktop 11.0.0>11.0.0 on windows; 8.0/desktop 8.0.0>8.0.32 on windows; 9.0/desktop 9.0.0>9.0.21 on windows
CVE-2026-96960 net 2026-10-13 #490 aspnetcore,desktop; 10.0/desktop >; 11.0/desktop >; 8.0/desktop >; 9.0/desktop >
CVE-2026-96960 asp 2026-10-13 #490 aspnetcore,desktop; 10.0 >; 11.0 >; 8.0 >; 9.0 >
`
	if got := saidOf(sts); got != want {
		t.Errorf("statements:\n%s\nwant:\n%s", got, want)
	}
	if st.Accepted != 14 || st.Rejected != 0 {
		t.Errorf("stats %+v", st)
	}
}

func announcement(n int, title, body string) announcementIssue {
	i := announcementIssue{Number: n, Title: title, Body: body, HTMLURL: announcementIssuePrefix + strconv.Itoa(n), Created: "2026-12-08T17:00:00Z"}
	i.Labels = append(i.Labels, struct {
		Name string `json:"name"`
	}{"Security"})
	return i
}

const winPack = "Package | Affected version | Patched version\n--- | --- | ---\n" +
	"[Microsoft.NETCore.App.Runtime.win-x64](https://example.org) | >= 8.0.0, <= 8.0.10 | 8.0.11\n"

// The text is untrusted and only what reads states something.
func TestAnnouncementReading(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-1001"
	one := func(body string) string {
		sts, _ := read(t, []announcementIssue{announcement(7, "Advisory "+cve, body)})
		return strings.TrimSuffix(strings.ReplaceAll(saidOf(sts), cve+" net 2026-12-08 #7 ", ""), "\n")
	}
	linux := strings.ReplaceAll(winPack, "win-x64", "linux-x64")
	for name, c := range map[string]struct{ body, want string }{
		"a sentence":                        {"This issue only affects Linux systems.\n" + linux, "runtime; 8.0 8.0.0>8.0.11 on linux"},
		"a pack outside the sentence":       {"This issue only affects Linux systems.\n" + winPack, "runtime; 8.0 8.0.0>8.0.11"},
		"two sentences disagree":            {"- **Platforms:** Windows\nThis issue only affects Linux systems.\n" + winPack, "runtime; 8.0 8.0.0>8.0.11"},
		"a platform list not read":          {"- **Platforms:** Windows, Android\n" + winPack, "runtime; 8.0 8.0.0>8.0.11"},
		"a package of one system":           {"Package | Affected | Patched\n-|-|-\nMicrosoft.DiaSymReader.Native | <= 8.0.1 | 8.0.2", "runtime; 8.0 > on windows"},
		"the FAQ is not read":               {winPack + "## Advisory FAQ\nPackage | Affected | Patched\n-|-|-\nNuGet.Client | <= 8.0.1 | 8.0.2", "runtime; 8.0 8.0.0>8.0.11"},
		"the SDK by its own number":         {".NET 8.0\n\n### .NET SDK\n\n<= 8.0.110 | 8.0.111\n", "sdk; 8.0/sdk >"},
		"a lower number is not the SDK's":   {"Package | Affected | Patched\n-|-|-\nNuGet.Client | <= 6.8.1 | 6.8.2", "sdk"},
		"a release of another line dropped": {strings.ReplaceAll(winPack, ">= 8.0.0", ">= 6.0.0"), "runtime; 8.0 >8.0.11"},
		"no fix, a last affected release":   {strings.ReplaceAll(winPack, "| 8.0.11\n", "| 8 not fixed\n"), "runtime; 8.0 8.0.0> last 8.0.10"},
		"a name too long is not placed":     {winPack + strings.Repeat("x", 300) + " | <= 8.0.1 | 8.0.2", ",runtime; 8.0 8.0.0>8.0.11"},
		"no part named":                     {"Package | Affected | Patched\n-|-|-\nSomething.Else | <= 8.0.1 | 8.0.2", ""},
		"no table":                          {"A flaw in .NET Core 2.1.", ""},
	} {
		if got := one(c.body); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// how Microsoft's titles write the id
	for _, title := range []string{"Microsoft Security Advisory " + cve + " | .NET", "Microsoft Security Advisory  CVE 2026-1001 | .NET", "Microsoft Security AdvisoryCVE-2026-1001 – .NET"} {
		if sts, _ := read(t, []announcementIssue{announcement(7, title, winPack)}); len(sts) != 1 || sts[0].CVE != cve {
			t.Errorf("title %q: %s", title, saidOf(sts))
		}
	}
	// not announcements of the repository: they state nothing
	unlabelled, pull, foreign, lookalike, undated := announcement(1, cve, winPack), announcement(2, cve, winPack), announcement(3, cve, winPack),
		announcement(4, cve, winPack), announcement(5, cve, winPack)
	unlabelled.Labels[0].Name = "security-ish"
	raw := json.RawMessage(`{"url":"x"}`)
	pull.PullRequest = &raw
	foreign.HTMLURL = "https://github.com/someone/announcements/issues/3"
	lookalike.HTMLURL = announcementIssuePrefix + "4/../../../evil"
	undated.Created = "yesterday"
	if sts, _ := read(t, []announcementIssue{unlabelled, pull, foreign, lookalike, undated}); len(sts) != 0 {
		t.Errorf("stated: %s", saidOf(sts))
	}
	// a second announcement of the CVE with nothing read: the parts named stay, and another is not ruled out
	if sts, _ := read(t, []announcementIssue{announcement(1, cve, winPack), announcement(2, cve, "Also .NET Core 2.1.")}); len(sts) != 1 ||
		!slices.Equal(sts[0].Components, []string{"", "runtime"}) || sts[0].Ref != announcementIssuePrefix+"2" {
		t.Errorf("one announcement not read: %s", saidOf(sts))
	}
	// a CVE with an announcement too large to read is dropped whole: the parts it names are not known
	sts, st := read(t, []announcementIssue{announcement(1, cve, winPack), announcement(2, cve, strings.Repeat("a", announcementMaxBody+1))})
	if len(sts) != 0 || st.Rejected != 1 {
		t.Errorf("too large: %s %+v", saidOf(sts), st)
	}
}

func TestParseDotnetParts(t *testing.T) {
	t.Parallel()
	d, err := parseDotnetParts(catalogdata.DotnetParts)
	if err != nil {
		t.Fatal(err)
	}
	for part, want := range map[string]string{"runtime": PartOwn, "aspnetcore": PartApart, "desktop": PartBeside, "sdk": PartBeside, "package": PartApart} {
		if got := d.kind(part, d.familyKey); got != want {
			t.Errorf("%s is %s to .NET, want %s", part, got, want)
		}
	}
	if d.kind("aspnetcore", aspnetKey) != PartOwn || d.kind("runtime", aspnetKey) != PartApart {
		t.Error("ASP.NET Core's own part")
	}
	good := `{"family":"dotnet","parts":{"runtime":{"name":"r","product":"dotnet","packages":["A"]},"sdk":{"name":"s","beside":"dotnet"},"package":{"name":"p"}}}`
	if _, err := parseDotnetParts([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for old, bad := range map[string]string{
		`"family":"dotnet"`:      `"family":"no-such-product"`,
		`"product":"dotnet"`:     `"product":"no-such-product"`,
		`"beside":"dotnet"`:      `"beside":"dotnet","product":"dotnet"`,
		`["A"]`:                  `["A","a"]`,
		`"sdk":{`:                `"Sdk2":{`,
		`"package":{"name":"p"}`: `"package":{"name":""}`,
		`{"family"`:              `{"extra":1,"family"`,
		`"name":"p"}}`:           `"name":"p"}},"lines":[{"package":"B","part":"runtime","from":"8.0"}]`,
		`"name":"s","beside"`:    `"name":"s","other":1,"beside"`,
	} {
		if !strings.Contains(good, old) {
			t.Fatalf("%s is not in the sample", old)
		}
		if _, err := parseDotnetParts([]byte(strings.Replace(good, old, bad, 1))); err == nil {
			t.Errorf("%s -> %s was read", old, bad)
		}
	}
	for _, s := range []string{`{"source":"dotnet-announcements","name":"X","products":["dotnet"],"listed":"parts","absent":"unaffected_if_supported"}`,
		`{"source":"dotnet-announcements","name":"X","products":["dotnet"],"listed":"parts","absent":"unknown","raise_only":true}`,
		`{"source":"dotnet-announcements","name":"X","products":["aspnet-core"],"listed":"parts","absent":"unknown"}`,
		`{"source":"dotnet-announcements","name":"X","products":["dotnet","nodejs"],"listed":"parts","absent":"unknown"}`,
		`{"source":"dotnet-announcements","name":"X","products":["dotnet"],"listed":"parts","absent":"unknown","builds":["x"]}`,
		`{"source":"dotnet-announcements","name":"X","products":["dotnet"],"listed":"semver_range","absent":"unknown"}`,
		`{"source":"nodejs-security-wg","name":"X","products":["dotnet"],"listed":"parts","absent":"unknown"}`} {
		if _, err := parseLineSources([]byte(`{"sources":[` + s + `]}`)); err == nil {
			t.Errorf("%s was read", s)
		}
	}
}

// Another source's statements are stored and signed as before: parts without a limit to builds are kept only for a source listing parts.
func TestApplyLines_PartsOnlyForListedParts(t *testing.T) {
	e, _ := pullEnv(t)
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES ('CVE-2026-1001', '2026-12-08T00:00:00.000Z', 'Analyzed', '2026-12-08T00:00:00.000Z')`); err != nil {
			return err
		}
		st := lineStatement{CVE: "CVE-2026-1001", Product: "oracle|java se", Ref: "r", Components: []string{"JavaFX"}}
		if _, err := applyLines(t.Context(), tx, now, oracleLineFeedID, []lineStatement{st}); err != nil {
			return err
		}
		sigs, _, err := lineSigs(t.Context(), tx, oracleLineFeedID)
		if err != nil {
			return err
		}
		if got := sigs["oracle|java se|CVE-2026-1001"]; got != "r||[]" {
			t.Errorf("Oracle's signature %q", got)
		}
		st = lineStatement{CVE: "CVE-2026-1001", Product: "microsoft|.net", Ref: "r", Components: []string{"runtime"}}
		apply := func() []string {
			changed, err := applyLines(t.Context(), tx, now, announcementsFeedID, []lineStatement{st})
			if err != nil {
				t.Fatal(err)
			}
			return changed
		}
		if c := apply(); len(c) != 1 {
			t.Errorf("first: %v", c)
		}
		if c := apply(); len(c) != 0 {
			t.Errorf("unchanged: %v", c)
		}
		st.Components = []string{"desktop"}
		if c := apply(); !slices.Equal(c, []string{"CVE-2026-1001"}) {
			t.Errorf("other parts: %v", c)
		}
		return nil
	})
}

// The pull reads every page or nothing, only while a device runs .NET; findings reads the parts through LineData.
func TestAnnouncementPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(announcementsFeedID)
	const path = "/repos/dotnet/announcements/issues"
	e.setURL(announcementsFeedID, o.url(path))
	real := announcementTestIssues(t)
	first := slices.Clone(real)
	for n := 10000; len(first) < announcementPageSize; n++ { // fill the first page with issues that name no CVE
		first = append(first, announcement(n, "A release", ""))
	}
	second := []announcementIssue{announcement(900, "Advisory CVE-2026-1001", winPack)}
	mode := ""
	o.serve(path, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("labels") != "Security" || q.Get("state") != "all" || q.Get("per_page") != "100" || q.Get("sort") != "created" || q.Get("direction") != "asc" {
			t.Errorf("query %s", r.URL.RawQuery)
		}
		page := first
		if q.Get("page") != "1" {
			page = second
			switch mode {
			case "status":
				w.WriteHeader(http.StatusForbidden)
				return
			case "not json":
				_, _ = w.Write([]byte("<html>"))
				return
			case "an object":
				_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
				return
			case "null":
				_, _ = w.Write([]byte("null"))
				return
			case "too big":
				_, _ = w.Write([]byte("[" + strings.Repeat(" ", announcementPageBytes) + "]"))
				return
			}
		}
		if mode == "endless" {
			page = first
		}
		_ = json.NewEncoder(w).Encode(page)
	})
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2026-133298", "CVE-2026-96235", "CVE-2026-1001"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-11-10T18:00:00.000Z', 'Analyzed', '2026-11-12T00:00:00.000Z')`, c); err != nil {
				return err
			}
		}
		return nil
	})
	pull := func() sourceRow {
		t.Helper()
		e.setNow(e.clock().Add(25 * time.Hour))
		_ = e.svc.Fetch(t.Context(), announcementsFeedID)
		return e.feed(announcementsFeedID)
	}
	pull()
	if note := e.shown(announcementsFeedID).Error; o.count(path) != 0 || note == nil || !strings.Contains(*note, "Not updated: no device runs .NET") {
		t.Fatalf("no .NET device: %d requests, note %v", o.count(path), note)
	}
	e.inv.mu.Lock()
	e.inv.matches = map[string][]MatchedAsset{aspnetKey: {{ID: "a", IP: "10.0.0.9", Display: "ASP.NET Core", How: HaveYes}}}
	e.inv.mu.Unlock()
	if f := pull(); f.Status != "ok" || o.count(path) != 2 {
		t.Fatalf("%+v %v, %d requests", f, orEmpty(f.Error), o.count(path))
	}
	store := NewStore(e.db)
	rows, covers, _, err := store.LineData(t.Context(), []string{"CVE-2026-133298", "CVE-2026-1001"}, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range covers {
		for _, p := range c.In {
			got = append(got, c.CVE+" "+c.Product+" "+p.ID+" "+p.Kind+" "+p.Name)
		}
		if c.Listed != ListedParts || c.Absent != AbsentUnknown || c.Rank != RankVendor || c.RaiseOnly || len(c.Parts)+len(c.AbsentFrom) != 0 ||
			!strings.HasPrefix(c.Ref, announcementIssuePrefix) {
			t.Errorf("cover %+v", c)
		}
	}
	want := []string{"CVE-2026-1001 microsoft|.net runtime own the .NET runtime", "CVE-2026-133298 microsoft|asp.net core aspnetcore own ASP.NET Core",
		"CVE-2026-133298 microsoft|.net aspnetcore apart ASP.NET Core"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || len(rows) != 4 {
		t.Errorf("parts %q, rows %+v", got, rows)
	}
	cves, err := store.LineCVEs(t.Context(), []string{"microsoft|.net"})
	if err != nil || !slices.Equal(cves, []string{"CVE-2026-1001", "CVE-2026-133298", "CVE-2026-96235"}) {
		t.Errorf("line CVEs %v %v", cves, err)
	}
	stored, covered := rowsOf(t, e.db, "feeds_line_status"), rowsOf(t, e.db, "feeds_line_cve")
	for _, m := range []string{"status", "not json", "an object", "null", "too big", "endless"} {
		mode = m
		before := o.count(path)
		if f := pull(); f.Status != "error" {
			t.Errorf("%s: %+v", m, f)
		}
		if m == "endless" && o.count(path)-before != announcementMaxPages {
			t.Errorf("endless: %d requests", o.count(path)-before)
		}
		if rowsOf(t, e.db, "feeds_line_status") != stored || rowsOf(t, e.db, "feeds_line_cve") != covered {
			t.Errorf("%s: the stored statements changed", m)
		}
	}
	// an answer with no announcement never replaces what is stored
	first, mode = []announcementIssue{}, ""
	if f := pull(); f.Status != "error" || rowsOf(t, e.db, "feeds_line_cve") != covered {
		t.Errorf("an empty list: %+v", f)
	}
	// stored parts that do not read: the source says nothing about the CVE
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_line_cve SET components = CASE cve WHEN 'CVE-2026-1001' THEN '["later"]' ELSE NULL END`)
		return err
	})
	if _, covers, _, err := store.LineData(t.Context(), []string{"CVE-2026-133298", "CVE-2026-1001"}, e.clock()); err != nil || len(covers) != 0 {
		t.Errorf("unreadable parts: %+v %v", covers, err)
	}
}

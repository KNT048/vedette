package exposure

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/modules/findings"
)

// wpMatcher answers like the real matcher for a few WordPress components: by the CPE 2.3 name's vendor, product and version, a CVE
// while the version is below its fix. Each row's summary names its fix, so a row shows which call made it.
type wpMatcher struct {
	asked [][]ServiceRow
	err   error
	held  map[string]bool // versions the comparison cannot decide: their CVEs are held (Matches.Held), never matched
	// unlisted: the list has no entry under any component's name today (NVD's data missing): nothing is looked up or matched
	unlisted bool
}

var wpRanges = []struct{ vendor, product, cve, fixed string }{
	{"filemanagerpro", "file_manager", "CVE-2020-25213", "6.9"},
	{"wpfastestcache", "wp_fastest_cache", "CVE-2023-6063", "1.2.2"},
	{"wordpress", "wordpress", "CVE-2019-8942", "4.9.9"},
}

func (m *wpMatcher) Match(_ context.Context, rows []ServiceRow) (Matches, error) {
	m.asked = append(m.asked, rows)
	if m.err != nil {
		return Matches{}, m.err
	}
	out := Matches{}
	for _, r := range rows {
		f := strings.Split(r.CPE, ":")
		if len(f) != 13 || f[10] != "wordpress" {
			continue
		}
		if !m.unlisted && slices.ContainsFunc(wpRanges, func(x struct{ vendor, product, cve, fixed string }) bool {
			return f[3] == x.vendor && f[4] == x.product
		}) {
			out.ComparedPorts = append(out.ComparedPorts, PortRef{IP: r.IP, Port: r.Port}) // a product the list has entries under
		}
		for _, x := range wpRanges {
			if m.unlisted {
				break
			}
			if m.held[f[5]] && f[3] == x.vendor && f[4] == x.product {
				out.Held = append(out.Held, HeldRow{IP: r.IP, Port: r.Port, CVE: x.cve, Reason: "made up: version " + f[5] + " does not compare"})
				continue
			}
			if order, ok := findings.CompareVersions(f[5], x.fixed); f[3] == x.vendor && f[4] == x.product && ok && order < 0 {
				out.Vulns = append(out.Vulns, VulnRow{IP: r.IP, Port: r.Port, CVE: x.cve, Name: x.cve + " flaw", Basis: "version",
					Summary: fmt.Sprintf("%s runs %s %s; fixed in %s.", r.IP, r.Product, r.Version, x.fixed)})
			}
		}
	}
	return out, nil
}

// Exploited lists the CVEs of wpRanges (a CVE a JavaScript library ZAP saw names).
func (m *wpMatcher) Exploited(_ context.Context, cves []string) (map[string]KEVEntry, error) {
	out := map[string]KEVEntry{}
	for _, x := range wpRanges {
		if slices.Contains(cves, x.cve) {
			out[x.cve] = KEVEntry{Name: x.cve + " flaw"}
		}
	}
	return out, nil
}

// wpRow is a component read on site: version "" with outcome "installed" is one whose version could not be read.
func wpRow(site, kind, slug, version, outcome string, cpes ...string) WebComponentRow {
	host := strings.TrimPrefix(strings.TrimPrefix(site, "https://"), "http://")
	r := WebComponentRow{Site: site, Host: host, Port: 443, Kind: kind, Slug: slug, Version: version, Outcome: outcome, CPEs: cpes}
	switch kind {
	case "core":
		r.URL, r.From = site+"/", "generator"
	case "plugin":
		r.URL, r.From = site+"/wp-content/plugins/"+slug+"/readme.txt", "readme"
	case "theme":
		r.URL, r.From = site+"/wp-content/themes/"+slug+"/style.css", "style.css"
	}
	return r
}

const (
	wpFM    = "filemanagerpro:file_manager:free"
	wpCache = "wpfastestcache:wp_fastest_cache:"
)

func lineTexts[T CheckRow | NotCheckedRow](rows []T) []string {
	var out []string
	for _, r := range rows {
		switch x := any(r).(type) {
		case CheckRow:
			out = append(out, x.Text)
		case NotCheckedRow:
			out = append(out, x.Text)
		}
	}
	return out
}

// INV-50: the components a WordPress site showed are compared when the scan is saved, one Matcher call per component and CPE name
// targeting WordPress; a CVE matched is a "Version in range" row with the file that gave the version; a component installed without
// a version, and one the site refused, are lines, never rows; each component found is an info issue of its site and each CVE a match
// issue keyed by its site and component, and both reach the API in its shape.
func TestContract_INV50_WordPressComponentsAreMatchedWhenSaved(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	m := &wpMatcher{}
	e.svc.cfg.Matcher = m
	site := "https://" + ipA
	fm := wpRow(site, "plugin", "wp-file-manager", "6.0", "installed", wpFM)
	fm.Ver = "6.0"
	s := e.scanIP(Content{Ports: []PortRow{{IP: ipA, Port: 443, Service: "https"}},
		WebComponents: []WebComponentRow{
			wpRow(site, "core", "", "5.5.3", "installed", "wordpress:wordpress:"),
			fm,
			wpRow(site, "plugin", "wp-fastest-cache", "1.2.1", "installed", wpCache),
			wpRow(site, "theme", "astra", "", "installed", "brainstormforce:astra:"),
			wpRow(site, "plugin", "wp-hidden", "", "denied", "hidden:hidden:"),
			wpRow(site, "plugin", "Bad_Slug", "1.0", "installed", wpFM),            // not a folder's form: dropped
			wpRow("https://evil.example", "plugin", "x", "1.0", "installed", wpFM), // a site the reads did not cover: dropped
		},
		WordPressSites: []WPSiteRow{{Site: site, Finished: true, Asked: []string{"plugin:wp-file-manager", "plugin:wp-fastest-cache", "theme:astra", "plugin:wp-hidden"}}}})

	// One call per component with a version and CPE name, each one row.
	var cpes []string
	for _, a := range m.asked {
		if len(a) != 1 {
			t.Fatalf("a Matcher call with %d rows: %+v", len(a), a)
		}
		cpes = append(cpes, a[0].CPE)
	}
	want := []string{"cpe:2.3:a:wordpress:wordpress:5.5.3:*:*:*:*:wordpress:*:*", "cpe:2.3:a:filemanagerpro:file_manager:6.0:*:*:*:free:wordpress:*:*",
		"cpe:2.3:a:wpfastestcache:wp_fastest_cache:1.2.1:*:*:*:*:wordpress:*:*"}
	if !slices.Equal(cpes, want) {
		t.Fatalf("asked\n%q\nwant\n%q", cpes, want)
	}
	rows := map[string]VulnRow{}
	for _, v := range s.Vulns {
		rows[v.IP+" "+v.CVE] = v
	}
	if len(rows) != 2 {
		t.Fatalf("rows %+v", s.Vulns)
	}
	v := rows[ipA+" CVE-2020-25213"]
	if v.Basis != "version" || v.Port != 443 || !strings.HasSuffix(v.Summary, "fixed in 6.9. The version was read from "+site+
		"/wp-content/plugins/wp-file-manager/readme.txt (readme Stable tag and changelog); a plugin's readme can lag its real version.") {
		t.Fatalf("file manager row %+v", v)
	}
	if v := rows[ipA+" CVE-2023-6063"]; !strings.Contains(v.Summary, "WordPress plugin wp-fastest-cache 1.2.1; fixed in 1.2.2.") {
		t.Fatalf("fastest cache row %+v", v)
	}
	for _, v := range s.Vulns {
		if strings.Contains(strings.ToLower(v.Summary), "confirmed") {
			t.Fatalf("a version read is never a confirmation: %+v", v)
		}
	}
	checks := lineTexts(s.Checks)
	for _, line := range []string{
		"WordPress 5.5.3 at " + site + ": 4 exploited components asked, 3 found, 2 exploited CVEs matched.",
		"1 WordPress component is installed on " + site + ", but no version could be read: astra.",
		"WordPress at " + site + ": could not read 1 component (the site refused): wp-hidden.",
	} {
		if !slices.Contains(checks, line) {
			t.Errorf("missing check %q in %q", line, checks)
		}
	}

	// The issues: keyed by site, the CVEs critical like every version in range, the components info with their file as evidence.
	keys := map[string]string{}
	issues, err := e.svc.Issues(e.ctx(), e.detectedID())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range issues {
		keys[string(x.Engine)+" "+x.Key] = x.Severity
		if x.Key == "wp:plugin:wp-file-manager@"+ipA && !slices.Equal(x.Detail.Evidence, []string{fm.URL, "?ver=6.0"}) {
			t.Errorf("evidence %q", x.Detail.Evidence)
		}
		if strings.Contains(x.Key, "wp:") && x.ServiceID != nil {
			t.Errorf("issue %s is bound to the service %s: a site's issue is of no port", x.Key, *x.ServiceID)
		}
	}
	for k, sev := range map[string]string{ // keyed by the site's host: https on 443 and http on 80 are one site
		"match CVE-2020-25213@wp:plugin:wp-file-manager@" + ipA: "critical",
		"match CVE-2023-6063@wp:plugin:wp-fastest-cache@" + ipA: "critical",
		"surface wp:core@" + ipA:                                "info",
		"surface wp:plugin:wp-file-manager@" + ipA:              "info",
		"surface wp:theme:astra@" + ipA:                         "info",
	} {
		if keys[k] != sev {
			t.Errorf("issue %q: severity %q, want %q (all %v)", k, keys[k], sev, keys)
		}
	}
	if _, ok := keys["surface wp:plugin:wp-hidden@"+ipA]; ok {
		t.Error("a component the site refused to show is an issue")
	}
	if len(keys) != 6 {
		t.Errorf("issues %v", keys)
	}
	out, err := into[oas.ExposureGetExposureTreeIDIssuesOK](items[IssueView]{issues})
	if err != nil {
		t.Fatalf("the issues do not fit the API: %v", err)
	}
	if err := out.Validate(); err != nil {
		t.Fatalf("an issue has a value outside the API: %v", err)
	}
}

// INV-50: a comparison that cannot run is a "Not checked" line, never "no exploited CVE"; a row already listed for the address, port
// and CVE (ZAP's) is not listed twice.
func TestContract_INV50_WordPressComparisonFailsClosed(t *testing.T) {
	t.Parallel()
	site := "https://" + ipA
	c := Content{WebComponents: []WebComponentRow{wpRow(site, "plugin", "wp-file-manager", "6.0", "installed", wpFM)},
		WordPressSites: []WPSiteRow{{Site: site, Finished: true, Asked: []string{"plugin:wp-file-manager"}}}}
	for _, tc := range []struct {
		name string
		m    Matcher
		line string
	}{
		{"missing", nil, notWPMatcher},
		{"failing", &wpMatcher{err: errors.New("disk")}, notWPFail},
		{"off", &wpMatcher{err: &NotNeeded{Reason: "the Feeds module is off."}}, "Versions of WordPress components were not compared with exploited vulnerabilities: the Feeds module is off."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.svc.cfg.Matcher = tc.m
			s := e.scanIP(c)
			if len(s.Vulns) != 0 || !slices.Contains(notChecked(s), tc.line) {
				t.Fatalf("vulns %+v, not checked %q", s.Vulns, notChecked(s))
			}
			if l := lineTexts(s.Checks); !slices.Contains(l, "WordPress at "+site+": 1 exploited component asked, 1 found; their versions were not compared.") {
				t.Fatalf("checks %q", l)
			}
		})
	}

	// ZAP saw a JavaScript library that names the same CVE on the same page: one row, ZAP's.
	e := newEnv(t)
	e.svc.cfg.Matcher = &wpMatcher{}
	e.svc.cfg.Services = &fakeServices{scan: ServiceScan{Services: []ServiceRow{{IP: ipA, Port: 443, Name: "ssl/http", Method: "probed"}}}}
	e.wire(&fakeWeb{report: func(page string) []byte {
		return zapReportOf(t, page, zapAlert{PluginID: "10003", Alert: "Vulnerable JS Library", Risk: "2", Confidence: "2",
			Instances: []map[string]string{{"uri": page + "js/fm.js", "otherinfo": "The identified library fm, version 6.0 is vulnerable.\nCVE-2020-25213\n"}}})
	}})
	s := e.scanIP(c)
	var got []string
	for _, v := range s.Vulns {
		got = append(got, fmt.Sprintf("%s:%d %s %s", v.IP, v.Port, v.CVE, v.Basis))
	}
	if !slices.Equal(got, []string{ipA + ":443 CVE-2020-25213 js_library"}) {
		t.Fatalf("rows %q", got)
	}
}

// INV-50: a WordPress CVE issue of a domain (no service row) goes only when a later run's reads of its site finished, asked about
// its component and read it as absent or at a version outside the range; a site a firewall stopped, one not read, a component the
// settings left out, one the site refused, a comparison that failed: the issue stays. Two sites never share an issue.
func TestContract_INV50_WordPressIssuesGoOnlyWhenTheirSiteWasReadAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	m := &wpMatcher{}
	e.svc.cfg.Matcher = m
	dom := e.committedDomain()
	one, two := "https://acme.example", "https://www.acme.example"
	hosts := []HostRow{{Name: "acme.example", IP: ipB, Source: "dns", IPs: []HostIP{{IP: ipB, Family: "ipv4", Class: ClassPublic}}},
		{Name: "www.acme.example", IP: ipB, Source: "ct", IPs: []HostIP{{IP: ipB, Family: "ipv4", Class: ClassPublic}}}}
	asked := []string{"plugin:wp-file-manager"}
	finished := func(site string) WPSiteRow { return WPSiteRow{Site: site, Finished: true, Asked: asked} }
	scan := func(sites []WPSiteRow, rows ...WebComponentRow) {
		t.Helper()
		e.svc.SetRunner(&fakeRunner{content: Content{Hosts: hosts, Ports: []PortRow{}, WebComponents: rows, WordPressSites: sites}})
		if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", dom.ID); err != nil {
			t.Fatal(err)
		}
		e.advance(ScanEvery)
	}
	state := func(engine IssueEngine, key string) string {
		t.Helper()
		var st string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT state FROM exp_issue WHERE target_id = ? AND engine = ? AND key = ?`, dom.ID, string(engine), key).Scan(&st); err != nil {
			return "none"
		}
		return st
	}
	cve1, cve2 := "CVE-2020-25213@wp:plugin:wp-file-manager@acme.example", "CVE-2020-25213@wp:plugin:wp-file-manager@www.acme.example"
	comp1 := "wp:plugin:wp-file-manager@acme.example"
	fm := func(site, version string) WebComponentRow {
		return wpRow(site, "plugin", "wp-file-manager", version, "installed", wpFM)
	}
	check := func(step string, want map[string]string) {
		t.Helper()
		for key, st := range want {
			e := EngineMatch
			if strings.HasPrefix(key, keyWP) {
				e = EngineSurface
			}
			if got := state(e, key); got != st {
				t.Fatalf("%s: %s is %s, want %s", step, key, got, st)
			}
		}
	}

	scan([]WPSiteRow{finished(one), finished(two)}, fm(one, "6.0"), fm(two, "6.0"))
	check("both sites at 6.0", map[string]string{cve1: "open", cve2: "open", comp1: "open"})
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE target_id = ? AND engine = 'match' AND service_id IS NULL`, dom.ID); n != 2 {
		t.Fatalf("%d match issues without a service, want 2", n)
	}

	scan([]WPSiteRow{finished(one)}, fm(one, "6.9")) // the second site was not read this run
	check("updated on one site", map[string]string{cve1: "gone", cve2: "open", comp1: "open"})

	scan([]WPSiteRow{finished(one)}, fm(one, "6.0"))
	check("back at 6.0", map[string]string{cve1: "open"})

	scan([]WPSiteRow{{Site: one, Stopped: "waf:Wordfence"}}) // stopped before the plugin was asked
	check("a firewall stopped the reads", map[string]string{cve1: "open", comp1: "open"})
	scan([]WPSiteRow{{Site: one, Stopped: "waf:Wordfence", Asked: asked}}) // stopped after it was asked: still not known
	check("a firewall stopped the reads after the ask", map[string]string{cve1: "open", comp1: "open"})

	scan([]WPSiteRow{{Site: one, Finished: true, SkippedByPath: 1}})
	check("the settings skip its path", map[string]string{cve1: "open", comp1: "open"})

	scan([]WPSiteRow{finished(one)}, wpRow(one, "plugin", "wp-file-manager", "", "denied", wpFM))
	check("the site refused the readme", map[string]string{cve1: "open", comp1: "open"})

	scan([]WPSiteRow{finished(one)}, fm(one, ""))
	check("installed, no version read", map[string]string{cve1: "open", comp1: "open"})

	m.err = errors.New("disk")
	scan([]WPSiteRow{finished(one)}, fm(one, "6.9"))
	check("the comparison failed", map[string]string{cve1: "open", comp1: "open"})
	m.err = nil

	scan(nil)
	check("no WordPress read this run", map[string]string{cve1: "open", comp1: "open"})

	dropped := fm(one, "6.9")
	dropped.URL = "https://other.example/wp-content/plugins/wp-file-manager/readme.txt" // not a file of its site: the row is dropped
	scan([]WPSiteRow{finished(one)}, dropped)
	check("its row was dropped", map[string]string{cve1: "open", comp1: "open"})

	scan([]WPSiteRow{{Site: one, Stopped: "subpath:/blog/"}}) // WordPress under a path: not read
	check("WordPress under a path", map[string]string{cve1: "open", comp1: "open"})

	scan([]WPSiteRow{finished(one)}) // asked, and not there any more
	check("removed", map[string]string{cve1: "gone", comp1: "gone", cve2: "open"})
}

// INV-50: http on 80 and https on 443 of an address or name are one site for its issues, which are bound to no port: an issue
// opened when a scan read the site over http is the same issue when a later scan reads it over https (never closed and opened
// again), and goes when that read finds the component gone.
func TestContract_INV50_WordPressHTTPAndHTTPSAreOneSite(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.cfg.Matcher = &wpMatcher{}
	plain, secure := "http://"+ipA, "https://"+ipA
	content := func(site string, rows ...WebComponentRow) Content {
		return Content{Ports: []PortRow{{IP: ipA, Port: 80, Service: "http"}, {IP: ipA, Port: 443, Service: "https"}}, WebComponents: rows,
			WordPressSites: []WPSiteRow{{Site: site, Finished: true, Asked: []string{"plugin:wp-file-manager"}}}}
	}
	fm := func(site string, port int) WebComponentRow {
		r := wpRow(site, "plugin", "wp-file-manager", "6.0", "installed", wpFM)
		r.Port = port
		return r
	}
	type row struct {
		id, state string
		bound     bool
	}
	issue := func(engine IssueEngine, key string) row {
		t.Helper()
		var r row
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT id, state, service_id IS NOT NULL FROM exp_issue WHERE engine = ? AND key = ?`,
			string(engine), key).Scan(&r.id, &r.state, &r.bound); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		return r
	}
	cve, comp := "CVE-2020-25213@wp:plugin:wp-file-manager@"+ipA, "wp:plugin:wp-file-manager@"+ipA
	scan := func(c Content) {
		t.Helper()
		e.advance(ScanEvery)
		e.svc.SetRunner(&fakeRunner{content: c})
		if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", e.detectedID()); err != nil {
			t.Fatal(err)
		}
	}

	e.scanIP(content(plain, fm(plain, 80)))
	m, f := issue(EngineMatch, cve), issue(EngineSurface, comp)
	if m.state != IssueOpen || f.state != IssueOpen || m.bound || f.bound {
		t.Fatalf("read over http: match %+v, found %+v", m, f)
	}
	scan(content(secure, fm(secure, 443)))
	if gm, gf := issue(EngineMatch, cve), issue(EngineSurface, comp); gm != m || gf != f {
		t.Fatalf("read over https: match %+v, found %+v (were %+v, %+v)", gm, gf, m, f)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '%wp:plugin:wp-file-manager@%'`); n != 2 {
		t.Fatalf("%d issues of the plugin, want 2", n)
	}
	scan(content(secure)) // asked over https, not there any more
	if gm, gf := issue(EngineMatch, cve), issue(EngineSurface, comp); gm.state != IssueGone || gf.state != IssueGone {
		t.Fatalf("gone over https: match %+v, found %+v", gm, gf)
	}
}

// INV-50: WordPress's own version is like any component: its issues go only when this run's reads of the site asked it (the page
// named it or /wp-links-opml.php answered), never because the reads of the site finished.
func TestContract_INV50_WordPressCoreGoesOnlyWhenItWasRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.cfg.Matcher = &wpMatcher{}
	dom := e.committedDomain()
	site := "https://acme.example"
	hosts := []HostRow{{Name: "acme.example", IP: ipB, Source: "dns", IPs: []HostIP{{IP: ipB, Family: "ipv4", Class: ClassPublic}}}}
	scan := func(asked []string, rows ...WebComponentRow) {
		t.Helper()
		e.svc.SetRunner(&fakeRunner{content: Content{Hosts: hosts, Ports: []PortRow{}, WebComponents: rows,
			WordPressSites: []WPSiteRow{{Site: site, Finished: true, Asked: asked}}}})
		if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", dom.ID); err != nil {
			t.Fatal(err)
		}
		e.advance(ScanEvery)
	}
	state := func(engine IssueEngine, key string) string {
		t.Helper()
		var st string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT state FROM exp_issue WHERE target_id = ? AND engine = ? AND key = ?`, dom.ID, string(engine), key).Scan(&st); err != nil {
			return "none"
		}
		return st
	}
	match, found := "CVE-2019-8942@wp:core@acme.example", "wp:core@acme.example"
	core := func(version string) WebComponentRow {
		return wpRow(site, "core", "", version, "installed", "wordpress:wordpress:")
	}

	scan([]string{"core:"}, core("4.9.8"))
	if m, f := state(EngineMatch, match), state(EngineSurface, found); m != "open" || f != "open" {
		t.Fatalf("read at 4.9.8: match %s, found %s", m, f)
	}
	scan([]string{"plugin:wp-file-manager"}) // finished, WordPress's own version not asked (its OPML file skipped or not answered)
	if m, f := state(EngineMatch, match), state(EngineSurface, found); m != "open" || f != "open" {
		t.Fatalf("not asked: match %s, found %s", m, f)
	}
	scan([]string{"core:"}, core("5.0"))
	if m, f := state(EngineMatch, match), state(EngineSurface, found); m != "gone" || f != "open" {
		t.Fatalf("read at 5.0: match %s, found %s", m, f)
	}
}

// INV-50: a WordPress whose own links all sit under a path is not read; it says so under "Not checked", with no "Checked" line of
// components asked.
func TestContract_INV50_WordPressUnderAPathSaysSo(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.cfg.Matcher = &wpMatcher{}
	site := "https://" + ipA
	s := e.scanIP(Content{Ports: []PortRow{{IP: ipA, Port: 443, Service: "https"}}, WordPressSites: []WPSiteRow{{Site: site, Stopped: "subpath:/blog/"}}})
	if want := "WordPress under /blog/ on " + site + " was not read: only a WordPress site at / is read."; !slices.Contains(lineTexts(s.NotChecked), want) {
		t.Fatalf("not checked %q", lineTexts(s.NotChecked))
	}
	for _, line := range lineTexts(s.Checks) {
		if strings.Contains(line, "WordPress") {
			t.Fatalf("a check line of a site not read: %q", line)
		}
	}
}

// INV-47, INV-50: a WordPress component's CVE is its site's, never an address-level issue a domain's reuse copies.
func TestContract_INV50_WordPressIssuesAreNotAddressLevel(t *testing.T) {
	t.Parallel()
	if addressLevel(EngineMatch, "CVE-2020-25213@wp:plugin:wp-file-manager@acme.example") || addressLevel(EngineSurface, "wp:core@acme.example") {
		t.Fatal("a WordPress issue is address-level")
	}
	if !addressLevel(EngineMatch, "CVE-2021-41773") {
		t.Fatal("a service's CVE is no longer address-level")
	}
}

// INV-10: what the WordPress reads hand over is limited before it is stored or compared.
func TestContract_INV50_WordPressRowsAreSanitized(t *testing.T) {
	t.Parallel()
	site := "https://acme.example"
	ok := wpRow(site, "plugin", "wp-file-manager", "6.0", "installed", wpFM, "Bad CPE", "a:b:c:d")
	ok.Site = "https://Acme.Example:443/"
	cases := []WebComponentRow{
		ok,
		wpRow(site, "plugin", "-bad", "1.0", "installed"),
		wpRow(site, "plugin", strings.Repeat("a", 101), "1.0", "installed"),
		wpRow(site, "widget", "x", "1.0", "installed"),
		wpRow(site, "plugin", "y", "1.0", "maybe"),
		wpRow(site, "core", "z", "1.0", "installed"),
		{Site: site, Host: "acme.example", Port: 443, Kind: "plugin", Slug: "elsewhere", Version: "1.0", Outcome: "installed", URL: "https://other.example/wp-content/plugins/x/readme.txt"},
		{Site: "ftp://acme.example", Kind: "plugin", Slug: "w", Outcome: "installed"},
		{Site: "https://[2001:db8::1]", Kind: "plugin", Slug: "w", Outcome: "installed"},
		wpRow(site, "plugin", "v", "1.0<script>", "installed"),
		wpRow(site, "plugin", "wp-file-manager", "7.0", "installed"),  // the same component twice: the first is kept
		wpRow("https://b.example", "plugin", "w", "1.0", "installed"), // a site the reads did not cover
	}
	got, _ := sanitizeWebComponents(cases, []WPSiteRow{{Site: site}})
	if len(got) != 2 {
		t.Fatalf("kept %+v", got)
	}
	if r := got[0]; r.Site != site || r.Host != "acme.example" || r.Port != 443 || r.Version != "6.0" || !slices.Equal(r.CPEs, []string{wpFM}) {
		t.Fatalf("first %+v", r)
	}
	if r := got[1]; r.Slug != "v" || r.Version != "" || r.Outcome != "installed" {
		t.Fatalf("a version of another form is not read: %+v", r)
	}
	sites := sanitizeWPSites([]WPSiteRow{
		{Site: site, Finished: true, Asked: []string{"plugin:a", "plugin:a", "theme:B", "core:", "plugin:", "x:y"}},
		{Site: "https://acme.example/", Finished: true}, // the same site again
		{Site: "http://acme.example", Finished: true},   // and over http: the same site key
		{Site: "https://b.example", Finished: true, Stopped: "waf:Wordfence"},
		{Site: "https://c.example", Finished: true, Stopped: "anything else"},
		{Site: "https://d.example", Finished: true, SkippedByPath: -4},
		{Site: "https://e.example", Stopped: "subpath:/blog/news/"},
		{Site: "https://f.example", Stopped: "subpath:/<b>/"},
		{Site: "https://g.example", Stopped: "subpath"},
		{Site: "http://acme.example:8080", Finished: true, Stopped: "settings"}, // another port: a site of its own
	})
	if len(sites) != 8 || !slices.Equal(sites[0].Asked, []string{"plugin:a", "core:"}) || sites[1].Finished || sites[1].Stopped != "waf:Wordfence" ||
		sites[2].Finished || sites[2].Stopped != "other" || !sites[3].Finished || sites[3].SkippedByPath != 0 ||
		sites[4].Site != "https://f.example" || sites[4].Stopped != "other" || // a stop of no known form: read, stopped
		sites[5].Stopped != "subpath:/blog/news/" || sites[6].Stopped != "subpath" ||
		sites[7].Site != "http://acme.example:8080" || sites[7].Finished || sites[7].Stopped != "settings" {
		t.Fatalf("sites %+v", sites)
	}

	// the sites read come first: the rows of sites whose reads never started take the places left, and never a read site's key
	var many []WPSiteRow
	for i := range maxWPSites {
		many = append(many, WPSiteRow{Site: fmt.Sprintf("https://n%d.example", i), Stopped: []string{"subpath:/blog/", "settings", "port"}[i%3]})
	}
	many = append(many, WPSiteRow{Site: "https://n0.example:443", Finished: true, Asked: []string{"core:"}}, WPSiteRow{Site: "https://r1.example", Finished: true},
		WPSiteRow{Site: "https://r2.example", Stopped: "cap"})
	sites = sanitizeWPSites(many)
	var kept []string
	for _, r := range sites {
		kept = append(kept, r.Site+" "+r.Stopped)
	}
	want := []string{"https://n0.example ", "https://r1.example ", "https://r2.example cap", "https://n1.example settings", "https://n2.example port",
		"https://n3.example subpath:/blog/", "https://n4.example settings", "https://n5.example port", "https://n6.example subpath:/blog/", "https://n7.example settings"}
	if !slices.Equal(kept, want) || !sites[0].Finished || !slices.Equal(sites[0].Asked, []string{"core:"}) {
		t.Fatalf("read sites first: %q", kept)
	}

	// a row dropped leaves its site not finished (every site, when it names none of their form): nothing closes on what was not kept
	two := []WPSiteRow{{Site: site, Finished: true}, {Site: "https://b.example", Finished: true}}
	_, after := sanitizeWebComponents([]WebComponentRow{wpRow(site, "plugin", "y", "1.0", "maybe"), wpRow("https://b.example", "plugin", "z", "1.0", "installed")}, two)
	if after[0].Finished || !after[1].Finished || !two[0].Finished {
		t.Fatalf("a dropped row: sites %+v (given %+v)", after, two)
	}
	_, after = sanitizeWebComponents([]WebComponentRow{{Site: "https://b.example/#x", Kind: "plugin", Slug: "z", Outcome: "installed"}}, two)
	if after[0].Finished || after[1].Finished {
		t.Fatalf("a row of no site: sites %+v", after)
	}
	if _, after = sanitizeWebComponents([]WebComponentRow{wpRow("https://c.example", "plugin", "z", "1.0", "maybe")}, two); !after[0].Finished || !after[1].Finished {
		t.Fatalf("a row of a site not read: sites %+v", after)
	}
}

// INV-50: a site whose reads stopped early, or whose paths the settings skip, says so under "Not checked".
func TestContract_INV50_WordPressReadsThatStoppedSaySo(t *testing.T) {
	t.Parallel()
	site := "https://acme.example"
	for stop, why := range map[string]string{
		"waf:Wordfence": "a web application firewall (Wordfence) answered with its block page",
		"status:429":    "the site answered 429 (too many requests)",
		"time":          "they ran out of the time a scan gives them",
		"other":         "they stopped early",
	} {
		got := lineTexts(wpNotRead(WPSiteRow{Site: site, Stopped: stop}))
		want := "WordPress at " + site + ": the reads stopped because " + why + ", so the components not read by then were not checked; what earlier scans found there is kept."
		if !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %q", stop, got)
		}
	}
	if got := lineTexts(wpNotRead(WPSiteRow{Site: site, Finished: true, SkippedByPath: 2})); !slices.Equal(got, []string{
		"WordPress at " + site + ": 2 components are left out because this target's settings skip their paths."}) {
		t.Errorf("skipped: %q", got)
	}
	for stop, want := range map[string]string{
		"subpath:/blog/": "WordPress under /blog/ on " + site + " was not read: only a WordPress site at / is read.",
		"subpath":        "WordPress under another path on " + site + " was not read: only a WordPress site at / is read.",
	} {
		if got := lineTexts(wpNotRead(WPSiteRow{Site: site, Stopped: stop})); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %q", stop, got)
		}
	}
	if got := lineTexts(wpNotRead(WPSiteRow{Site: site, Stopped: "settings"})); !slices.Equal(got, []string{"WordPress at " + site +
		" was not read: its address is also an IP target of this box, and that target's stored deep-scan settings cannot be read. Save that target's settings again."}) {
		t.Errorf("settings: %q", got)
	}
	for at, want := range map[string]string{
		site:                       "WordPress at " + site + " was not read: its address is also an IP target of this box, and that target's settings skip port 443.",
		"http://acme.example:8443": "WordPress at http://acme.example:8443 was not read: its address is also an IP target of this box, and that target's settings skip port 8443.",
	} {
		if got := lineTexts(wpNotRead(WPSiteRow{Site: at, Stopped: "port"})); !slices.Equal(got, []string{want}) {
			t.Errorf("port: %q", got)
		}
	}
	if got := wpNotRead(WPSiteRow{Site: site, Finished: true}); len(got) != 0 {
		t.Errorf("finished: %q", lineTexts(got))
	}
}

// INV-53: a WordPress component's CVE the comparison could not decide on the version read keeps its open issue, and the run names it;
// decided on a later read, it goes.
func TestUnread_AnUndecidedWordPressCVEStaysOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	wm := &wpMatcher{}
	e.svc.cfg.Matcher = wm
	site := "http://" + ipA
	content := func(version string) Content {
		r := wpRow(site, "plugin", "wp-file-manager", version, "installed", wpFM)
		r.Port = 80
		return Content{Ports: []PortRow{{IP: ipA, Port: 80, Service: "http"}}, WebComponents: []WebComponentRow{r},
			WordPressSites: []WPSiteRow{{Site: site, Finished: true, Asked: []string{"plugin:wp-file-manager"}}}}
	}
	key := "CVE-2020-25213@wp:plugin:wp-file-manager@" + ipA
	state := func() string {
		t.Helper()
		var st string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT state FROM exp_issue WHERE engine = 'match' AND key = ?`, key).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	scan := func(c Content) ScanResult {
		t.Helper()
		e.advance(ScanEvery)
		e.svc.SetRunner(&fakeRunner{content: c})
		r, err := e.svc.Scan(e.ctx(), "admin@acme.example", e.detectedID())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	e.scanIP(content("6.0"))
	if state() != IssueOpen {
		t.Fatalf("after the first scan: %s", state())
	}
	wm.held = map[string]bool{"6.9-beta": true}
	r := scan(content("6.9-beta"))
	if state() != IssueOpen {
		t.Fatalf("a version the comparison could not decide closed the plugin's CVE: %s", state())
	}
	if !slices.ContainsFunc(r.NotChecked, func(l NotCheckedRow) bool {
		return l.Text == "CVE-2020-25213 on the WordPress plugin wp-file-manager of "+ipA+" stays open until it is marked patched: the comparison could not decide it. Made up: version 6.9-beta does not compare."
	}) {
		t.Fatalf("no line names the held CVE: %+v", r.NotChecked)
	}
	wm.unlisted = true // the comparison looks the plugin up no more: its read of 7.0 decides nothing
	scan(content("7.0"))
	if state() != IssueOpen {
		t.Fatalf("a component the comparison did not look up closed its CVE: %s", state())
	}
	wm.unlisted = false
	scan(content("7.0"))
	if state() != IssueGone {
		t.Fatalf("a version the comparison decided did not close the plugin's CVE: %s", state())
	}
}

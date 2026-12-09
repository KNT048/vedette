package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/content/wpcomponents"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/scan/surface"
)

// wpVuln is an exploited entry with one affected CPE and range.
func wpVuln(cve, cpe string, r findings.VersionRange) findings.Vuln {
	return findings.Vuln{CVE: cve, Vendor: "Vendor", Product: "Product", Name: cve + " flaw", DateAdded: time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC),
		Affected: []findings.Affected{{CPE: cpe, Range: r}}}
}

// The plan asks about every exploited product that targets WordPress: the table first, then the folder its CVE's references name;
// one folder carries every CPE name NVD gives it; a product the table says has no public file is counted, never asked; one neither
// names is Missing with its CVEs; a CPE that does not target WordPress, or is not an application, is not WordPress's.
func TestWordPressPlan_ResolvesEachProductOnce(t *testing.T) {
	t.Parallel()
	vulns := []findings.Vuln{
		wpVuln("CVE-2020-25213", "cpe:2.3:a:filemanagerpro:file_manager:*:*:*:*:free:wordpress:*:*", findings.VersionRange{EndExcl: "6.9"}),
		wpVuln("CVE-2099-0001", "cpe:2.3:a:webdesi9:file_manager:*:*:*:*:*:wordpress:*:*", findings.VersionRange{EndExcl: "7.0"}),
		wpVuln("CVE-2023-6063", "cpe:2.3:a:wpfastestcache:wp_fastest_cache:*:*:*:*:*:wordpress:*:*", findings.VersionRange{EndExcl: "1.2.2"}),
		wpVuln("CVE-2099-0002", "cpe:2.3:a:paid:premium_theme:*:*:*:*:*:wordpress:*:*", findings.VersionRange{}),
		wpVuln("CVE-2099-0003", "cpe:2.3:a:unknown:mystery:*:*:*:*:*:wordpress:*:*", findings.VersionRange{}),
		wpVuln("CVE-2099-0004", "cpe:2.3:a:unknown:mystery:*:*:*:*:*:wordpress:*:*", findings.VersionRange{}),
		wpVuln("CVE-2099-0005", "cpe:2.3:a:themevendor:astra:*:*:*:*:*:wordpress:*:*", findings.VersionRange{}),
		wpVuln("CVE-2021-44228", "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", findings.VersionRange{}),
		wpVuln("CVE-2099-0006", "cpe:2.3:o:router:firmware:*:*:*:*:*:wordpress:*:*", findings.VersionRange{}),
		wpVuln("CVE-2099-0007", "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*", findings.VersionRange{EndExcl: "5.5.4"}),
	}
	table := map[string]wpcomponents.Component{
		"filemanagerpro:file_manager:free": {Kind: "plugin", Slug: "wp-file-manager"},
		"wpfastestcache:wp_fastest_cache:": {Kind: "plugin", Slug: "wp-fastest-cache"},
		"paid:premium_theme:":              {Kind: "none"},
	}
	var looked []string
	lookup := func(vendor, product, edition string) (wpcomponents.Component, bool) {
		k := vendor + ":" + product + ":" + edition
		looked = append(looked, k)
		c, ok := table[k]
		return c, ok
	}
	refs := map[string][]string{
		"CVE-2099-0001":  {"https://wordpress.org/plugins/wp-file-manager/"},
		"CVE-2023-6063":  {"https://wordpress.org/plugins/not-this-one/"}, // the table decides first
		"CVE-2099-0005":  {"https://wordpress.org/themes/astra/"},
		"CVE-2021-44228": {"https://wordpress.org/plugins/log4j/"},
	}
	var fromRefsAsked [][]string
	fromRefs := func(urls []string) (string, string, bool) {
		fromRefsAsked = append(fromRefsAsked, urls)
		for _, u := range urls {
			if s, ok := strings.CutPrefix(u, "https://wordpress.org/plugins/"); ok {
				return "plugin", strings.TrimSuffix(s, "/"), true
			}
			if s, ok := strings.CutPrefix(u, "https://wordpress.org/themes/"); ok {
				return "theme", strings.TrimSuffix(s, "/"), true
			}
		}
		return "", "", false
	}
	plan := wordPressPlan(vulns, refs, lookup, fromRefs)
	want := []surface.WPComponent{{Kind: "plugin", Slug: "wp-fastest-cache"}, {Kind: "plugin", Slug: "wp-file-manager"}, {Kind: "theme", Slug: "astra"}}
	if !reflect.DeepEqual(plan.Asks, want) {
		t.Fatalf("asks %+v", plan.Asks)
	}
	wantCPEs := map[string][]string{
		"core:":                   {"wordpress:wordpress:"},
		"plugin:wp-fastest-cache": {"wpfastestcache:wp_fastest_cache:"},
		"plugin:wp-file-manager":  {"filemanagerpro:file_manager:free", "webdesi9:file_manager:"},
		"theme:astra":             {"themevendor:astra:"},
	}
	if !reflect.DeepEqual(plan.CPEs, wantCPEs) {
		t.Fatalf("cpes %v", plan.CPEs)
	}
	if plan.None != 1 || !reflect.DeepEqual(plan.Missing, []wpUnresolved{{Vendor: "unknown", Product: "mystery", CVEs: []string{"CVE-2099-0003", "CVE-2099-0004"}}}) {
		t.Fatalf("none %d, missing %+v", plan.None, plan.Missing)
	}
	for _, k := range looked {
		if strings.Contains(k, "log4j") || strings.Contains(k, "router") || strings.HasPrefix(k, "wordpress:") {
			t.Errorf("looked up %q, which is not a WordPress component", k)
		}
	}
	for _, urls := range fromRefsAsked {
		if slices.Contains(urls, "https://wordpress.org/plugins/not-this-one/") || slices.Contains(urls, "https://wordpress.org/plugins/log4j/") {
			t.Errorf("references read for a product the table resolved, or one not WordPress's: %v", urls)
		}
	}
	line := wpMissingLine(plan.Missing)
	if !strings.Contains(line, "1 WordPress product on the list") || !strings.Contains(line, "unknown mystery") {
		t.Fatalf("missing line %q", line)
	}
	// two editions of one product (CVE-2023-5761 names burst_statistics and its pro edition): named apart, not one name twice
	editions := wpMissingLine([]wpUnresolved{{Vendor: "burst-statistics", Product: "burst_statistics"},
		{Vendor: "burst-statistics", Product: "burst_statistics", Edition: "pro"}})
	if !strings.Contains(editions, "(burst-statistics burst_statistics, burst-statistics burst_statistics pro)") {
		t.Fatalf("editions line %q", editions)
	}
	many := make([]wpUnresolved, 40)
	for i := range many {
		many[i] = wpUnresolved{Vendor: "a_long_vendor_name", Product: "a_long_product_name"}
	}
	if l := wpMissingLine(many); len([]rune(l)) > 300 || !strings.HasSuffix(l, "…).") {
		t.Fatalf("a long line is cut to fit: %d runes, %q", len([]rune(l)), l)
	}
}

// A plugin's version is the higher of its readme's Stable tag and first changelog version, by findings' comparison.
func TestWordPressPlan_HigherVersion(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ stable, changelog, want string }{
		{"3.3.17", "3.3.26", "3.3.26"}, {"6.0", "6.0", "6.0"}, {"", "1.6.1", "1.6.1"}, {"2.2.11", "", "2.2.11"}, {"10.0", "9.9", "10.0"}, {"1.0", "x", "1.0"},
	} {
		if got := higherVersion(c.stable, c.changelog); got != c.want {
			t.Errorf("higherVersion(%q, %q) = %q, want %q", c.stable, c.changelog, got, c.want)
		}
	}
}

// The runner asks the surface scan about the plan's components and leaves out the target's skipped paths; what the WordPress reads
// found comes back as exposure's rows, with the CPE names of each; a plan that cannot be built leaves the components out and the scan
// runs, saying why; the products the plan cannot ask about and the sites past the cap are named.
func TestExposureRunnerAsksWordPressComponents(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("203.0.113.10")
	site := surface.WPSite{URL: "https://acme.example", Host: "acme.example", IP: ip, Port: 443,
		Core: surface.WPReading{Kind: "core", URL: "https://acme.example/", Outcome: "installed", Version: "5.5.3", From: "generator"},
		Readings: []surface.WPReading{
			{Kind: "plugin", Slug: "foogallery", URL: "https://acme.example/wp-content/plugins/foogallery/readme.txt", Outcome: "installed", Stable: "3.3.17", Changelog: "3.3.26", From: "readme", Ver: "3.3.26"},
			{Kind: "theme", Slug: "astra", URL: "https://acme.example/wp-content/themes/astra/style.css", Outcome: "installed", Version: "2.0", From: "style.css"},
			{Kind: "plugin", Slug: "wp-file-manager", URL: "https://acme.example/wp-content/plugins/wp-file-manager/readme.txt", Outcome: "denied"},
		},
		Asked: []string{"plugin:foogallery", "plugin:wp-file-manager", "theme:astra"}, SkippedByPath: 1}
	f := &fakeSurface{res: surface.Result{WordPress: []surface.WPSite{site}, WordPressCut: 1}}
	plan := wpPlan{Asks: []surface.WPComponent{{Kind: "plugin", Slug: "foogallery"}, {Kind: "plugin", Slug: "wp-file-manager"}, {Kind: "theme", Slug: "astra"}},
		CPEs: map[string][]string{"core:": {"wordpress:wordpress:"}, "plugin:foogallery": {"fooplugins:foogallery:"}, "theme:astra": {"brainstormforce:astra:"},
			"plugin:wp-file-manager": {"filemanagerpro:file_manager:free", "webdesi9:file_manager:"}},
		Missing: []wpUnresolved{{Vendor: "unknown", Product: "mystery", CVEs: []string{"CVE-2099-0003"}}}}
	var planErr error
	r := &exposureRunner{on: func() bool { return true }, scan: f, scope: func(context.Context, string, netip.Addr) (bool, error) { return true, nil },
		log: slog.New(slog.DiscardHandler), running: map[*int]context.CancelCauseFunc{},
		wordpress: func(context.Context) (wpPlan, error) { return plan, planErr }}
	target := exposure.ScanTarget{ID: "xt-1", Kind: exposure.KindDomain, Value: "acme.example", SkipPaths: []string{"/wp-content/themes/"}}
	c, err := r.Scan(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.opts.WordPress, plan.Asks) || !slices.Equal(f.opts.SkipPaths, []string{"/wp-content/themes/"}) {
		t.Fatalf("options %+v", f.opts)
	}
	want := []exposure.WebComponentRow{
		{Site: "https://acme.example", Host: "acme.example", IP: "203.0.113.10", Port: 443, Kind: "core", Version: "5.5.3", From: "generator", URL: "https://acme.example/", CPEs: []string{"wordpress:wordpress:"}, Outcome: "installed"},
		{Site: "https://acme.example", Host: "acme.example", IP: "203.0.113.10", Port: 443, Kind: "plugin", Slug: "foogallery", Version: "3.3.26", From: "readme",
			URL: "https://acme.example/wp-content/plugins/foogallery/readme.txt", CPEs: []string{"fooplugins:foogallery:"}, Outcome: "installed", Ver: "3.3.26"},
		{Site: "https://acme.example", Host: "acme.example", IP: "203.0.113.10", Port: 443, Kind: "theme", Slug: "astra", Version: "2.0", From: "style.css",
			URL: "https://acme.example/wp-content/themes/astra/style.css", CPEs: []string{"brainstormforce:astra:"}, Outcome: "installed"},
		{Site: "https://acme.example", Host: "acme.example", IP: "203.0.113.10", Port: 443, Kind: "plugin", Slug: "wp-file-manager",
			URL: "https://acme.example/wp-content/plugins/wp-file-manager/readme.txt", CPEs: []string{"filemanagerpro:file_manager:free", "webdesi9:file_manager:"}, Outcome: "denied"},
	}
	if !reflect.DeepEqual(c.WebComponents, want) {
		t.Fatalf("components\n%+v\nwant\n%+v", c.WebComponents, want)
	}
	if !reflect.DeepEqual(c.WordPressSites, []exposure.WPSiteRow{{Site: "https://acme.example", Finished: true, Asked: site.Asked, SkippedByPath: 1}}) {
		t.Fatalf("sites %+v", c.WordPressSites)
	}
	if len(c.NotChecked) != 2 || c.NotChecked[0] != (exposure.NotCheckedRow{Kind: "wordpress", Text: wpMissingLine(plan.Missing)}) ||
		c.NotChecked[1].Text != "1 more WordPress site was found and not read: a scan reads the plugins and themes of at most 1 site." {
		t.Fatalf("not checked %+v", c.NotChecked)
	}

	// A site the reads stopped on is not finished.
	f.res.WordPress[0].Stopped, f.res.WordPressCut = "waf:Wordfence", 0
	if c, err = r.Scan(t.Context(), target); err != nil || len(c.WordPressSites) != 1 || c.WordPressSites[0].Finished || c.WordPressSites[0].Stopped != "waf:Wordfence" {
		t.Fatalf("stopped: %+v %v", c.WordPressSites, err)
	}

	// The plan cannot be built: the scan runs without components and says why.
	planErr = errors.New("the list is gone")
	c, err = r.Scan(t.Context(), target)
	if err != nil || len(f.opts.WordPress) != 0 || len(c.NotChecked) != 1 || c.NotChecked[0] != (exposure.NotCheckedRow{Kind: "wordpress", Text: notWPPlan}) {
		t.Fatalf("plan failed: options %+v, not checked %+v, %v", f.opts, c.NotChecked, err)
	}
	if c.WebComponents[0].Kind != "core" || !slices.Equal(c.WebComponents[0].CPEs, []string{"wordpress:wordpress:"}) {
		t.Fatalf("WordPress itself is still compared: %+v", c.WebComponents[0])
	}

	// No WordPress site: no line, whatever the plan.
	f.res = surface.Result{}
	if c, err = r.Scan(t.Context(), target); err != nil || len(c.NotChecked) != 0 || len(c.WebComponents) != 0 {
		t.Fatalf("no site: %+v %v", c, err)
	}
}

// On a domain's scan, the WordPress reads of a site on the box's own IP target take that target's ports and web paths to skip and
// speed (exposure's IPTargetWebSettings); settings that cannot be read reach the surface scan as an error (it reads nothing there).
// An IP target's own scan carries its settings already. A site not read for its settings (unreadable, or its port skipped) takes no
// place among the sites read.
func TestExposureRunnerHandsTheAddressSettingsToTheWordPressReads(t *testing.T) {
	t.Parallel()
	box := netip.MustParseAddr("203.0.113.10")
	var asked []netip.Addr
	f := &fakeSurface{}
	r := &exposureRunner{on: func() bool { return true }, scan: f, scope: func(context.Context, string, netip.Addr) (bool, error) { return true, nil },
		log: slog.New(slog.DiscardHandler), running: map[*int]context.CancelCauseFunc{},
		ipSettings: func(_ context.Context, ip netip.Addr) ([]int, []string, bool, error) {
			asked = append(asked, ip)
			if ip == box {
				return []int{8443}, []string{"/wp-content/plugins/x/"}, true, nil
			}
			return nil, nil, false, errors.New("the store is down")
		}}
	if _, err := r.Scan(t.Context(), exposure.ScanTarget{ID: "xt-1", Kind: exposure.KindDomain, Value: "acme.example"}); err != nil {
		t.Fatal(err)
	}
	if f.opts.AtAddress == nil {
		t.Fatal("a domain's scan has no settings of its addresses")
	}
	if got, err := f.opts.AtAddress(t.Context(), box); err != nil || !got.Gentle || !slices.Equal(got.SkipPorts, []int{8443}) ||
		!slices.Equal(got.SkipPaths, []string{"/wp-content/plugins/x/"}) {
		t.Fatalf("the box's IP target: %+v %v", got, err)
	}
	if _, err := f.opts.AtAddress(t.Context(), netip.MustParseAddr("203.0.113.11")); err == nil {
		t.Fatal("settings that could not be read gave none")
	}
	if !slices.Equal(asked, []netip.Addr{box, netip.MustParseAddr("203.0.113.11")}) {
		t.Fatalf("asked %v", asked)
	}
	if _, err := r.Scan(t.Context(), exposure.ScanTarget{ID: "xt-2", Kind: exposure.KindIP, Value: "203.0.113.10"}); err != nil || f.opts.AtAddress != nil {
		t.Fatalf("an IP target's scan: %v %v", f.opts.AtAddress != nil, err)
	}

	var c exposure.Content
	wpContent(&c, surface.Result{WordPressCut: 1, WordPress: []surface.WPSite{
		{URL: "https://acme.example", Host: "acme.example", IP: box, Port: 443},
		{URL: "https://www.acme.example", Host: "www.acme.example", IP: netip.MustParseAddr("203.0.113.11"), Port: 443, Stopped: "settings"},
		{URL: "http://shop.acme.example:8443", Host: "shop.acme.example", IP: box, Port: 8443, Stopped: "port"},
	}}, wpPlan{}, nil)
	if len(c.NotChecked) != 1 || c.NotChecked[0].Text != "1 more WordPress site was found and not read: a scan reads the plugins and themes of at most 1 site." {
		t.Fatalf("not checked %+v", c.NotChecked)
	}
	if len(c.WordPressSites) != 3 || c.WordPressSites[1].Finished || c.WordPressSites[1].Stopped != "settings" || c.WordPressSites[2].Stopped != "port" {
		t.Fatalf("sites %+v", c.WordPressSites)
	}
}

// A full CPE 2.3 string is taken as it is when every attribute is "*" or plain, and refused otherwise, as strictly as a 2.2 URI.
func TestExposureMatcher_CPE23Strings(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"cpe:2.3:a:filemanagerpro:file_manager:6.0:*:*:*:free:wordpress:*:*":    "cpe:2.3:a:filemanagerpro:file_manager:6.0:*:*:*:free:wordpress:*:*",
		"cpe:2.3:a:wpfastestcache:wp_fastest_cache:1.2.1:*:*:*:*:wordpress:*:*": "cpe:2.3:a:wpfastestcache:wp_fastest_cache:1.2.1:*:*:*:*:wordpress:*:*",
		"CPE:2.3:A:WordPress:WordPress:5.5.3:*:*:*:*:wordpress:*:*":             "cpe:2.3:a:wordpress:wordpress:5.5.3:*:*:*:*:wordpress:*:*",
		"cpe:2.3:a:x:y:1.0-beta:*:*:*:-:wordpress:*:*":                          "cpe:2.3:a:x:y:1.0-beta:*:*:*:-:wordpress:*:*",
		"cpe:2.3:a:x:y:1.0:*:*:*:*:wordpress:*":                                 "", // 10 attributes
		"cpe:2.3:a:x:y:1.0:*:*:*:*:wordpress:*:*:*":                             "", // 12
		"cpe:2.3:a:x:y:1.0:*:*:*:*:word\\:press:*:*":                            "", // a quoted character
		"cpe:2.3:a:x:y:1.*:*:*:*:*:wordpress:*:*":                               "", // a wildcard inside a value
		"cpe:2.3:a:x:y:1.0:*:*:*:*::*:*":                                        "", // an empty attribute
		"cpe:2.3:a:*:y:1.0:*:*:*:*:wordpress:*:*":                               "", // no vendor
		"cpe:2.3:a:x:-:1.0:*:*:*:*:wordpress:*:*":                               "", // no product
		"cpe:2.3:x:x:y:1.0:*:*:*:*:wordpress:*:*":                               "", // no such part
		"cpe:2.3:a:x:y:1.0 :*:*:*:*:wordpress:*:*":                              "",
		"cpe:2.3:a:x:y:1.0%7e:*:*:*:*:wordpress:*:*":                            "",
	} {
		if got := cpe23(in); got != want {
			t.Errorf("cpe23(%q) = %q, want %q", in, got, want)
		}
	}
}

// The real matcher compares a WordPress component's CPE 2.3 name, version and target_sw pin included, with the exploited ranges: one
// call per component gives each its own CVEs and fix.
func TestExposureMatcher_WordPressComponents(t *testing.T) {
	t.Parallel()
	vulns := []findings.Vuln{
		wpVuln("CVE-2020-25213", "cpe:2.3:a:filemanagerpro:file_manager:*:*:*:*:free:wordpress:*:*", findings.VersionRange{EndExcl: "6.9"}),
		wpVuln("CVE-2023-6063", "cpe:2.3:a:wpfastestcache:wp_fastest_cache:*:*:*:*:*:wordpress:*:*", findings.VersionRange{EndExcl: "1.2.2"}),
		wpVuln("CVE-2099-0008", "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*", findings.VersionRange{StartIncl: "5.5", EndExcl: "5.5.4"}),
	}
	m := exposureMatcher{vulns: func(context.Context) ([]findings.Vuln, error) { return vulns, nil }, now: func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }}
	row := func(name, version string) exposure.ServiceRow {
		f := strings.Split(name, ":")
		ed := f[2]
		if ed == "" {
			ed = "*"
		}
		return exposure.ServiceRow{IP: "acme.example", Port: 443, Name: "http", Product: "WordPress plugin x", Version: version,
			CPE: "cpe:2.3:a:" + f[0] + ":" + f[1] + ":" + version + ":*:*:*:" + ed + ":wordpress:*:*"}
	}
	for _, c := range []struct {
		row     exposure.ServiceRow
		cve     string
		fixedIn string
	}{
		{row("filemanagerpro:file_manager:free", "6.0"), "CVE-2020-25213", "6.9"},
		{row("filemanagerpro:file_manager:free", "6.9"), "", ""},
		{row("wpfastestcache:wp_fastest_cache:", "1.2.1"), "CVE-2023-6063", "1.2.2"},
		{row("wpfastestcache:wp_fastest_cache:", "1.2.2"), "", ""},
		{row("wordpress:wordpress:", "5.5.3"), "CVE-2099-0008", "5.5.4"},
	} {
		got, fix, err := m.match(t.Context(), []exposure.ServiceRow{c.row})
		if err != nil {
			t.Fatal(err)
		}
		if c.cve == "" {
			if len(got.Vulns) != 0 {
				t.Errorf("%s: %+v", c.row.CPE, got.Vulns)
			}
			continue
		}
		if len(got.Vulns) != 1 || got.Vulns[0].CVE != c.cve || got.Vulns[0].Basis != "version" || got.Vulns[0].IP != "acme.example" || got.Vulns[0].Port != 443 {
			t.Errorf("%s: %+v (compared %d, unlisted %v, gaps %+v, ruled out %+v)", c.row.CPE, got.Vulns, got.Compared, got.Unlisted, got.Gaps, got.RuledOut)
			continue
		}
		if f := fix(c.row, c.cve); f.Kind != findings.FixUpdate || f.Version != c.fixedIn {
			t.Errorf("%s: fix %+v, want an update to %s", c.row.CPE, f, c.fixedIn)
		}
	}
}

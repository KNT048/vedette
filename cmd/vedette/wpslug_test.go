package main

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/knt048/vedette/content/wpcomponents"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/scan/surface"
)

// slugVuln is an exploited entry whose CVE record names a plugin by its folder (the list's words for the product differ).
func slugVuln(cve, vendor, product, kind, slug string, r findings.VersionRange) findings.Vuln {
	return findings.Vuln{CVE: cve, Vendor: vendor, Product: product, Name: cve + " flaw", DateAdded: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		Affected: []findings.Affected{{CPE: "cpe:2.3:a:wordpress" + kind + ":" + slug + ":*:*:*:*:*:wordpress:*:*", Range: r, AffectedOnly: true}}}
}

func slugMatch(t *testing.T, vulns []findings.Vuln, rows ...exposure.ServiceRow) map[string]bool {
	t.Helper()
	m := exposureMatcher{vulns: func(context.Context) ([]findings.Vuln, error) { return vulns, nil }, now: func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }}
	got, err := m.Match(t.Context(), rows)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, v := range got.Vulns {
		out[v.CVE+"@"+v.IP] = true
	}
	return out
}

// component is the row exposure hands the matcher for a WordPress component named by its folder (withWebComponents, wpCPE).
func component(ip, kind, slug, version string) exposure.ServiceRow {
	return exposure.ServiceRow{IP: ip, Port: 80, Name: "http", Product: "WordPress " + kind + " " + slug, Version: version,
		CPE: "cpe:2.3:a:wordpress" + kind + ":" + slug + ":" + version + ":*:*:*:*:wordpress:*:*"}
}

// A plugin named by its folder in a CVE record is found at a version inside the record's range and not at or above its fix; a
// plugin never reaches the product of the same name (Brave's browser), a theme is not the plugin of the same folder, and two
// folders that differ only by "-" and "_" are two products.
func TestExposureMatcher_AFolderRowReachesOnlyItsFolder(t *testing.T) {
	t.Parallel()
	vulns := []findings.Vuln{
		slugVuln("CVE-2025-66533", "Liquid Web / StellarWP", "GiveWP", "plugin", "give", findings.VersionRange{StartIncl: "0", EndIncl: "4.13.1"}),
		slugVuln("CVE-2025-68508", "Brave", "Brave", "plugin", "brave", findings.VersionRange{StartIncl: "0", EndIncl: "0.8.3"}),
		slugVuln("CVE-2025-26733", "ShineTheme", "Traveler", "theme", "traveler", findings.VersionRange{StartIncl: "0", EndExcl: "3.2.0"}),
		slugVuln("CVE-2025-10001", "Acme", "Bit Form", "plugin", "bit-form", findings.VersionRange{StartIncl: "0", EndExcl: "2.0"}),
	}
	got := slugMatch(t, vulns,
		component("203.0.113.1", "plugin", "give", "4.13.0"),    // inside the range
		component("203.0.113.2", "plugin", "give", "4.13.2"),    // at its fix
		component("203.0.113.3", "plugin", "brave", "0.8.1"),    // the plugin
		component("203.0.113.4", "plugin", "traveler", "3.0.0"), // a plugin of a theme's folder
		component("203.0.113.5", "theme", "traveler", "3.0.0"),  // the theme
		component("203.0.113.6", "plugin", "bitform", "1.0"),    // the other folder
		component("203.0.113.7", "plugin", "bit-form", "1.0"),
		exposure.ServiceRow{IP: "203.0.113.8", Port: 9000, Name: "http", Product: "Brave", Version: "0.8.1", CPE: "cpe:/a:brave:brave:0.8.1"}, // the browser's key
	)
	want := map[string]bool{"CVE-2025-66533@203.0.113.1": true, "CVE-2025-68508@203.0.113.3": true, "CVE-2025-26733@203.0.113.5": true, "CVE-2025-10001@203.0.113.7": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("found %v, want %v", got, want)
	}
}

// The browser's own entry (Brave, vendor brave) is never matched by a plugin's folder, nor the plugin by the browser's name.
func TestExposureMatcher_ThePluginNamedBraveIsNotTheBrowser(t *testing.T) {
	t.Parallel()
	browser := findings.Vuln{CVE: "CVE-2025-50001", Vendor: "Brave", Product: "Brave", Name: "browser flaw", DateAdded: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		Affected: []findings.Affected{{CPE: "cpe:2.3:a:brave:brave:*:*:*:*:*:*:*:*", Range: findings.VersionRange{EndExcl: "1.60"}}}}
	got := slugMatch(t, []findings.Vuln{browser}, component("203.0.113.9", "plugin", "brave", "0.5.0"))
	if len(got) != 0 {
		t.Fatalf("the plugin was matched with the browser's CVE: %v", got)
	}
}

// A slug a record names is asked only when the site's pages link to it; a folder the table or NVD's names give is asked as before.
func TestWordPressPlan_AFolderOnlyARecordNamesIsAskedWhenLinked(t *testing.T) {
	t.Parallel()
	vulns := []findings.Vuln{
		slugVuln("CVE-2025-66533", "Liquid Web / StellarWP", "GiveWP", "plugin", "give", findings.VersionRange{}),
		slugVuln("CVE-2025-26733", "ShineTheme", "Traveler", "theme", "traveler", findings.VersionRange{}),
		slugVuln("CVE-2025-60001", "FM", "File Manager", "plugin", "wp-file-manager", findings.VersionRange{}),
		wpVuln("CVE-2020-25213", "cpe:2.3:a:filemanagerpro:file_manager:*:*:*:*:free:wordpress:*:*", findings.VersionRange{EndExcl: "6.9"}),
	}
	lookup := func(vendor, product, edition string) (wpcomponents.Component, bool) {
		if vendor+":"+product+":"+edition == "filemanagerpro:file_manager:free" {
			return wpcomponents.Component{Kind: "plugin", Slug: "wp-file-manager"}, true
		}
		return wpcomponents.Component{}, false
	}
	fromRefs := func([]string) (string, string, bool) {
		t.Error("references read for a folder a record names")
		return "", "", false
	}
	plan := wordPressPlan(vulns, nil, lookup, fromRefs)
	want := []surface.WPComponent{{Kind: "plugin", Slug: "give", OnlyIfLinked: true}, {Kind: "plugin", Slug: "wp-file-manager"},
		{Kind: "theme", Slug: "traveler", OnlyIfLinked: true}}
	if !reflect.DeepEqual(plan.Asks, want) {
		t.Fatalf("asks %+v, want %+v", plan.Asks, want)
	}
	if got := plan.CPEs["plugin:give"]; !reflect.DeepEqual(got, []string{"wordpressplugin:give:"}) {
		t.Fatalf("names of give: %v", got)
	}
	if got := plan.CPEs["plugin:wp-file-manager"]; len(got) != 2 {
		t.Fatalf("names of wp-file-manager: %v (NVD's and the record's)", got)
	}
	if len(plan.Missing) != 0 {
		t.Fatalf("missing %+v", plan.Missing)
	}
}

// A folder's name reads as the product's name only through its own key: a slug with a pre-release word is read as a pre-release
// channel today (exposure names the row "WordPress plugin <slug>"), and stays so.
func TestPreReleaseChannel_ASlugWithAChannelWordIsAsItWas(t *testing.T) {
	t.Parallel()
	if got := productid.PreReleaseChannel("WordPress plugin link-preview", " "); got != "preview" {
		t.Fatalf("channel %q", got)
	}
	if got := productid.PreReleaseChannel("WordPress plugin give", " "); got != "" {
		t.Fatalf("channel %q", got)
	}
}

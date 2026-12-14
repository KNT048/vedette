package feeds

import (
	"fmt"
	"strings"
	"testing"
)

// wpRecord is a CVE JSON 5 record of cve assigned by assigner: affected is the CNA's affected list (JSON array), refs its references.
func wpRecord(cve, assigner, affected string, refs ...string) []byte {
	var r []string
	for _, u := range refs {
		r = append(r, fmt.Sprintf(`{"url":%q}`, u))
	}
	return []byte(fmt.Sprintf(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":%q,"state":"PUBLISHED","assignerShortName":%q},
"containers":{"cna":{"affected":%s,"references":[%s],"descriptions":[{"lang":"en","value":"x"}]}}}`, cve, assigner, affected, strings.Join(r, ",")))
}

func wpRows(t *testing.T, raw []byte, cve string) []Range {
	t.Helper()
	rec, err := ParseCVERecord(raw, cve)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Ranges
}

// withWPNames sets the name table for one test.
func withWPNames(t *testing.T, rows ...wpName) {
	t.Helper()
	wpNames()
	old := wpNamesMap
	wpNamesMap = map[string]wpName{}
	for _, r := range rows {
		wpNamesMap[wpNameKey(r.CNA, r.Vendor, r.Product)] = r
	}
	t.Cleanup(func() { wpNamesMap = old })
}

const patchstackEntry = `[{"vendor":%q,"product":%q,"packageName":%q,"collectionURL":%q,"defaultStatus":"unaffected",
"versions":[{"version":"0","versionType":"custom","status":"affected","lessThanOrEqual":"4.13.1","changes":[{"at":"4.13.2","status":"unaffected"}]}]}]`

func TestWPSlug_APatchstackPluginIsItsFolderAndItsChangesAreRead(t *testing.T) {
	raw := wpRecord("CVE-2025-66533", "Patchstack", fmt.Sprintf(patchstackEntry, "Liquid Web / StellarWP", "GiveWP", "give", "https://wordpress.org/plugins"))
	rows := wpRows(t, raw, "CVE-2025-66533")
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	r := rows[0]
	if r.Part != "a" || r.Vendor != "wordpressplugin" || r.Product != "give" || r.CPE != "cpe:2.3:a:wordpressplugin:give:*:*:*:*:*:wordpress:*:*" {
		t.Fatalf("identity = %q %q %q %q", r.Part, r.Vendor, r.Product, r.CPE)
	}
	if !r.Generic() || r.EndIncl != "4.13.1" || r.Fixed != "4.13.2" {
		t.Fatalf("row = %+v: want a generic range up to 4.13.1 fixed at 4.13.2", r)
	}
}

func TestWPSlug_ABravePluginIsNeverTheBrowsersKey(t *testing.T) {
	raw := wpRecord("CVE-2025-68508", "Patchstack", fmt.Sprintf(patchstackEntry, "Brave", "Brave", "brave", "https://wordpress.org/plugins"))
	for _, r := range wpRows(t, raw, "CVE-2025-68508") {
		if r.Vendor == "brave" || r.Product == "brave" && r.Vendor != "wordpressplugin" {
			t.Fatalf("a row keyed as the browser: %+v", r)
		}
		if r.Vendor != "wordpressplugin" || r.Product != "brave" {
			t.Fatalf("row = %+v, want the plugin's folder", r)
		}
	}
}

func TestWPSlug_TheKindComesFromAnExplicitReferenceBeforeTheCollection(t *testing.T) {
	raw := wpRecord("CVE-2025-26733", "Patchstack", fmt.Sprintf(patchstackEntry, "ShineTheme", "Traveler", "traveler", "https://wordpress.org/plugins"),
		"https://patchstack.com/database/wordpress/theme/traveler/vulnerability/x")
	rows := wpRows(t, raw, "CVE-2025-26733")
	if len(rows) != 1 || rows[0].Vendor != "wordpresstheme" || rows[0].Product != "traveler" {
		t.Fatalf("rows = %+v, want the theme", rows)
	}
	// Patchstack's short form states no kind: the collection's stands
	raw = wpRecord("CVE-2025-26734", "Patchstack", fmt.Sprintf(patchstackEntry, "ShineTheme", "Traveler", "traveler", "https://wordpress.org/plugins"),
		"https://patchstack.com/database/vulnerability/traveler/x")
	if rows = wpRows(t, raw, "CVE-2025-26734"); len(rows) != 1 || rows[0].Vendor != "wordpressplugin" {
		t.Fatalf("rows = %+v, want the plugin", rows)
	}
}

func TestWPSlug_AMarketplaceItemIsNoFolderAndKeepsTodaysReading(t *testing.T) {
	raw := wpRecord("CVE-2024-38795", "Patchstack", fmt.Sprintf(patchstackEntry, "Emraan Cheema", "ListingPro", "listingpro-plugin", "https://themeforest.net"))
	for _, r := range wpRows(t, raw, "CVE-2024-38795") {
		if r.Vendor == "wordpressplugin" || r.Vendor == "wordpresstheme" {
			t.Fatalf("a marketplace item keyed as a folder: %+v", r)
		}
		if r.Generic() {
			t.Fatalf("its changes were read for an entry with no folder: %+v", r)
		}
	}
}

func TestWPSlug_AReferenceNamingAnotherFolderGivesNoSlug(t *testing.T) {
	raw := wpRecord("CVE-2025-90001", "Patchstack", fmt.Sprintf(patchstackEntry, "Acme", "Acme", "acme", "https://wordpress.org/plugins"),
		"https://plugins.trac.wordpress.org/browser/other-plugin/trunk/a.php")
	for _, r := range wpRows(t, raw, "CVE-2025-90001") {
		if r.Vendor == "wordpressplugin" {
			t.Fatalf("keyed to a folder the record's references contradict: %+v", r)
		}
	}
}

const noPackage = `[{"vendor":%q,"product":%q,"versions":[{"version":"0","versionType":"semver","status":"affected","lessThanOrEqual":"2.0.1"}]}]`

func TestWPSlug_AWordfenceEntryWithOneReferencedFolderIsThatFolder(t *testing.T) {
	raw := wpRecord("CVE-2025-90002", "Wordfence", fmt.Sprintf(noPackage, "eemitch", "Simple File List"),
		"https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/simple-file-list/simple-file-list-4-2-2-x")
	rows := wpRows(t, raw, "CVE-2025-90002")
	if len(rows) != 1 || rows[0].Vendor != "wordpressplugin" || rows[0].Product != "simple-file-list" {
		t.Fatalf("rows = %+v", rows)
	}
	// two entries: a reference cannot say which one it is about
	two := `[{"vendor":"a","product":"One","versions":[{"version":"0","versionType":"semver","status":"affected","lessThanOrEqual":"1.0"}]},
{"vendor":"a","product":"One Pro","versions":[{"version":"0","versionType":"semver","status":"affected","lessThanOrEqual":"1.0"}]}]`
	raw = wpRecord("CVE-2025-90003", "Wordfence", two, "https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/one/x")
	for _, r := range wpRows(t, raw, "CVE-2025-90003") {
		if r.Vendor == "wordpressplugin" {
			t.Fatalf("a reference was read for one of two entries: %+v", r)
		}
	}
	// a reference whose address states no kind
	raw = wpRecord("CVE-2025-90004", "Wordfence", fmt.Sprintf(noPackage, "a", "One"), "https://patchstack.com/database/vulnerability/one/x")
	if rows = wpRows(t, raw, "CVE-2025-90004"); len(rows) == 1 && rows[0].Vendor == "wordpressplugin" {
		t.Fatalf("a guessed kind was taken: %+v", rows)
	}
}

func TestWPSlug_TheNameTableIsStrict(t *testing.T) {
	withWPNames(t, wpName{CNA: "wpscan", Vendor: "QantumThemes", Product: "QT KenthaRadio", Kind: "theme", Slug: "kentharadio"})
	entry := fmt.Sprintf(noPackage, " qantumthemes ", "qt  kentharadio")
	rows := wpRows(t, wpRecord("CVE-2025-90005", "WPScan", entry), "CVE-2025-90005")
	if len(rows) != 1 || rows[0].Vendor != "wordpresstheme" || rows[0].Product != "kentharadio" {
		t.Fatalf("rows = %+v, want the learned theme (case and blanks only differ)", rows)
	}
	for name, c := range map[string]struct {
		cve string
		raw []byte
	}{
		"another CNA":           {"CVE-2025-90006", wpRecord("CVE-2025-90006", "Wordfence", entry)},
		"another vendor":        {"CVE-2025-90007", wpRecord("CVE-2025-90007", "WPScan", fmt.Sprintf(noPackage, "other", "QT KenthaRadio"))},
		"a reference elsewhere": {"CVE-2025-90008", wpRecord("CVE-2025-90008", "WPScan", entry, "https://plugins.trac.wordpress.org/browser/another-folder/trunk/x.php", "https://wordpress.org/themes/kentharadio/")},
		"another kind named":    {"CVE-2025-90009", wpRecord("CVE-2025-90009", "WPScan", entry, "https://wordpress.org/plugins/kentharadio/", "https://wordpress.org/themes/kentharadio/")},
	} {
		for _, r := range wpRows(t, c.raw, c.cve) {
			if r.Vendor == "wordpresstheme" || r.Vendor == "wordpressplugin" {
				t.Errorf("%s: keyed as a folder: %+v", name, r)
			}
		}
	}
}

func TestWPSlug_AnUnknownNameKeepsItsWordsAndItsUnreadChanges(t *testing.T) {
	withWPNames(t)
	rows := wpRows(t, wpRecord("CVE-2025-900010", "WPScan", fmt.Sprintf(noPackage, "Acme", "Widget")), "CVE-2025-900010")
	if len(rows) != 1 || rows[0].Part != "" || rows[0].Vendor != "acme" {
		t.Fatalf("rows = %+v, want the vendor's and product's words as before", rows)
	}
}

func TestWPSlug_TheFolderIsNotNormalised(t *testing.T) {
	a := wpRows(t, wpRecord("CVE-2025-900011", "Patchstack", fmt.Sprintf(patchstackEntry, "x", "Bit Form", "bit-form", "https://wordpress.org/plugins")), "CVE-2025-900011")
	b := wpRows(t, wpRecord("CVE-2025-900012", "Patchstack", fmt.Sprintf(patchstackEntry, "x", "Bitform", "bitform", "https://wordpress.org/plugins")), "CVE-2025-900012")
	if len(a) != 1 || len(b) != 1 || a[0].Product != "bit-form" || b[0].Product != "bitform" || a[0].CPE == b[0].CPE {
		t.Fatalf("a = %+v, b = %+v: the two folders must stay two products", a, b)
	}
}

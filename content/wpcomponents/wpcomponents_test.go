package wpcomponents

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

func TestSlugFromRefs(t *testing.T) {
	tests := []struct {
		name     string
		urls     []string
		wantKind string
		wantSlug string
		wantOK   bool
	}{
		{"wordpress.org plugin", []string{"https://wordpress.org/plugins/foogallery/"}, KindPlugin, "foogallery", true},
		{"wordpress.org plugin with www and query", []string{"https://www.wordpress.org/plugins/some-plugin/#developers"}, KindPlugin, "some-plugin", true},
		{"wordpress.org theme", []string{"https://wordpress.org/themes/twentytwenty/"}, KindTheme, "twentytwenty", true},
		{"plugins trac browser", []string{"https://plugins.trac.wordpress.org/browser/wp-file-manager/trunk/x.php"}, KindPlugin, "wp-file-manager", true},
		{"plugins trac changeset", []string{"https://plugins.trac.wordpress.org/changeset/2345678/loginizer"}, KindPlugin, "loginizer", true},
		{"themes trac browser", []string{"https://themes.trac.wordpress.org/browser/some-theme/1.0"}, KindTheme, "some-theme", true},
		{"wordfence plugin", []string{"https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/wpdiscuz/wpdiscuz-7-0-4"}, KindPlugin, "wpdiscuz", true},
		{"wordfence theme", []string{"https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-themes/enfold/enfold-1"}, KindTheme, "enfold", true},
		{"patchstack plugin", []string{"https://patchstack.com/database/wordpress/plugin/popup-builder/vulnerability/x-1"}, KindPlugin, "popup-builder", true},
		{"patchstack theme", []string{"https://patchstack.com/database/wordpress/theme/woodmart/vulnerability/y"}, KindTheme, "woodmart", true},
		{"patchstack short form", []string{"https://patchstack.com/database/some-plugin"}, KindPlugin, "some-plugin", true},
		{"patchstack short form plugin title", []string{"https://patchstack.com/database/vulnerability/brizy/wordpress-brizy-plugin-2-4-1-xss-vulnerability?_s_id=cve"}, KindPlugin, "brizy", true},
		{"patchstack short form theme title", []string{"https://patchstack.com/database/vulnerability/xstore/wordpress-xstore-theme-9-3-5-broken-access-control-vulnerability"}, KindTheme, "xstore", true},
		{"same slug twice", []string{"https://wordpress.org/plugins/a/", "https://plugins.trac.wordpress.org/browser/a/trunk"}, KindPlugin, "a", true},
		{"unknown URL", []string{"https://example.com/plugins/foo", "https://github.com/x/y"}, "", "", false},
		{"not a URL", []string{"::", ""}, "", "", false},
		{"none", nil, "", "", false},
		{"conflicting slugs", []string{"https://wordpress.org/plugins/a/", "https://wordpress.org/plugins/b/"}, "", "", false},
		{"conflicting kinds", []string{"https://wordpress.org/plugins/a/", "https://wordpress.org/themes/a/"}, "", "", false},
		{"forbidden vulnerability", []string{"https://patchstack.com/database/vulnerability/"}, "", "", false},
		{"forbidden wordpress", []string{"https://patchstack.com/database/wordpress"}, "", "", false},
		{"forbidden plugin", []string{"https://wordpress.org/plugins/plugin"}, "", "", false},
		{"forbidden theme", []string{"https://wordpress.org/themes/theme"}, "", "", false},
		{"bad characters", []string{"https://wordpress.org/plugins/A.B"}, "", "", false},
		{"too long", []string{"https://wordpress.org/plugins/" + strings.Repeat("a", 101)}, "", "", false},
		{"unknown then known", []string{"https://example.com/x", "https://wordpress.org/plugins/ok/"}, KindPlugin, "ok", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, slug, ok := SlugFromRefs(tc.urls)
			if kind != tc.wantKind || slug != tc.wantSlug || ok != tc.wantOK {
				t.Fatalf("SlugFromRefs(%v) = %q, %q, %v; want %q, %q, %v", tc.urls, kind, slug, ok, tc.wantKind, tc.wantSlug, tc.wantOK)
			}
		})
	}
}

func TestLookup(t *testing.T) {
	tbl := parse([]byte(`[
	{"cpe_vendor":"v","cpe_product":"plain","kind":"plugin","slug":"plain","source":"https://wordpress.org/plugins/plain/"},
	{"cpe_vendor":"v","cpe_product":"ed","sw_edition":"pro","kind":"plugin","slug":"ed-pro","source":"https://wordpress.org/plugins/ed-pro/"}
	]`))
	for _, tc := range []struct {
		product, edition string
		ok               bool
		slug             string
	}{
		{"plain", "", true, "plain"},
		{"plain", "*", true, "plain"},
		{"plain", "pro", false, ""},
		{"ed", "pro", true, "ed-pro"},
		{"ed", "free", false, ""},
		{"ed", "", true, "ed-pro"},
		{"ed", "*", true, "ed-pro"},
		{"missing", "", false, ""},
	} {
		c, ok := lookupIn(tbl, "v", tc.product, tc.edition)
		if ok != tc.ok || c.Slug != tc.slug {
			t.Errorf("Lookup(v,%s,%q) = %q, %v; want %q, %v", tc.product, tc.edition, c.Slug, ok, tc.slug, tc.ok)
		}
	}
}

func TestComponents_DataIsValid(t *testing.T) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rows []Component
	if err := dec.Decode(&rows); err != nil {
		t.Fatalf("components.json: %v", err)
	}
	seen := map[string]bool{}
	for i, c := range rows {
		id := fmt.Sprintf("row %d (%s|%s|%s)", i, c.Vendor, c.Product, c.SWEdition)
		if c.Vendor == "" || c.Product == "" {
			t.Errorf("%s: empty vendor or product", id)
		}
		if c.SWEdition == "*" {
			t.Errorf("%s: sw_edition must be omitted, not \"*\"", id)
		}
		switch c.Kind {
		case KindPlugin, KindTheme:
			if !slugRE.MatchString(c.Slug) || forbiddenSlug[c.Slug] {
				t.Errorf("%s: bad slug %q", id, c.Slug)
			}
		case KindNone:
			if c.Slug != "" {
				t.Errorf("%s: kind none must have no slug", id)
			}
		default:
			t.Errorf("%s: unknown kind %q", id, c.Kind)
		}
		if !strings.HasPrefix(c.Source, "https://") || len(c.Source) < 12 {
			t.Errorf("%s: source must be an https URL, got %q", id, c.Source)
		}
		k := key(c.Vendor, c.Product, c.SWEdition)
		if seen[k] {
			t.Errorf("%s: duplicate key", id)
		}
		seen[k] = true
	}
}

type fixtureCVE struct {
	CVE  string `json:"cve"`
	CPEs []struct {
		Vendor  string `json:"cpe_vendor"`
		Product string `json:"cpe_product"`
		Edition string `json:"sw_edition"`
		Core    bool   `json:"core"`
	} `json:"cpes"`
	Refs []string `json:"refs"`
}

func TestComponents_CoverExploitedWordPress(t *testing.T) {
	raw, err := os.ReadFile("testdata/exploited-wordpress-20261209.json")
	if err != nil {
		t.Fatal(err)
	}
	var cves []fixtureCVE
	if err := json.Unmarshal(raw, &cves); err != nil {
		t.Fatal(err)
	}
	refs := map[string][]string{} // CPE key -> refs of every CVE that names it
	for _, c := range cves {
		for _, p := range c.CPEs {
			if p.Core {
				continue
			}
			k := key(p.Vendor, p.Product, p.Edition)
			refs[k] = append(refs[k], c.Refs...)
		}
	}
	if len(refs) < 59 {
		t.Fatalf("fixture lost CPEs: %d", len(refs))
	}
	var missing []string
	for k, r := range refs {
		parts := strings.Split(k, "|")
		if _, ok := Lookup(parts[0], parts[1], parts[2]); ok {
			continue
		}
		if _, _, ok := SlugFromRefs(r); ok {
			continue
		}
		missing = append(missing, strings.ReplaceAll(k, "|", " "))
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%d exploited WordPress CPEs have no folder (add a row to components.json):\n%s", len(missing), strings.Join(missing, "\n"))
	}
}

// A reference's address either states the kind of the folder it names (Explicit) or does not (Patchstack's short forms).
func TestRefSlugs(t *testing.T) {
	got := RefSlugs([]string{
		"https://patchstack.com/database/wordpress/theme/traveler/vulnerability/x",
		"https://patchstack.com/database/vulnerability/other/y",
		"https://example.com/nothing",
		"https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/give/give-4-1",
		"https://plugins.trac.wordpress.org/browser/give/tags/4.1/a.php",
	})
	want := []RefSlug{{KindTheme, "traveler", true}, {KindPlugin, "other", false}, {KindPlugin, "give", true}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	if !ValidSlug("wp-file_manager") || ValidSlug("Bad") || ValidSlug("wordpress") || ValidSlug("") {
		t.Fatal("ValidSlug")
	}
}

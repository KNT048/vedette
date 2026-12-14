// Package wpcomponents is the table of the WordPress plugins and themes that exploited-vulnerability lists name: for a product as
// NVD's CPE names it (vendor, product and, where NVD states one, sw_edition), the folder it installs into under /wp-content and
// whether it is a plugin or a theme. The external scan asks a WordPress site for the public file of each folder (a plugin's
// readme.txt, a theme's style.css) to read its version. A product whose CVE references already name the folder (SlugFromRefs) needs
// no row; a product with no public file has a row of kind "none". Every row names a public page that shows the folder (Source).
package wpcomponents

import (
	_ "embed"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed components.json
var data []byte

// Kinds of a row.
const (
	KindPlugin = "plugin"
	KindTheme  = "theme"
	KindNone   = "none" // looked up: the product has no public file to read (a paid plugin or theme sold elsewhere)
)

// Component is one row of the table.
type Component struct {
	Vendor    string `json:"cpe_vendor"`
	Product   string `json:"cpe_product"`
	SWEdition string `json:"sw_edition,omitempty"`
	Kind      string `json:"kind"`
	Slug      string `json:"slug,omitempty"`
	Source    string `json:"source"`
}

var (
	loadOnce sync.Once
	table    map[string]Component
)

func key(vendor, product, edition string) string { return vendor + "|" + product + "|" + edition }

// parse reads a table; an unreadable one is empty (fail closed: nothing resolves).
func parse(raw []byte) map[string]Component {
	m := map[string]Component{}
	var rows []Component
	if json.Unmarshal(raw, &rows) != nil {
		return m
	}
	for _, c := range rows {
		m[key(c.Vendor, c.Product, c.SWEdition)] = c
	}
	return m
}

// Lookup returns the row of a CPE vendor, product and sw_edition ("" or "*" for none). A row with an edition matches only that
// edition; "" or "*" also finds the product's only row when it names an edition and no row without one exists.
func Lookup(vendor, product, swEdition string) (Component, bool) {
	loadOnce.Do(func() { table = parse(data) })
	return lookupIn(table, vendor, product, swEdition)
}

func lookupIn(table map[string]Component, vendor, product, swEdition string) (Component, bool) {
	if swEdition == "*" {
		swEdition = ""
	}
	if c, ok := table[key(vendor, product, swEdition)]; ok {
		return c, true
	}
	if swEdition != "" {
		return Component{}, false
	}
	var found Component
	n := 0
	for _, c := range table {
		if c.Vendor == vendor && c.Product == product {
			found = c
			n++
		}
	}
	return found, n == 1
}

var slugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,99}$`)

var forbiddenSlug = map[string]bool{"vulnerability": true, "wordpress": true, "plugin": true, "theme": true}

type refPattern struct {
	host   string
	prefix *regexp.Regexp // matched against the path; group 1 is the slug
	kind   string
}

var refPatterns = []refPattern{
	{"wordpress.org", regexp.MustCompile(`^/plugins/([^/]+)`), KindPlugin},
	{"wordpress.org", regexp.MustCompile(`^/themes/([^/]+)`), KindTheme},
	{"plugins.trac.wordpress.org", regexp.MustCompile(`^/(?:browser|log)/([^/]+)`), KindPlugin},
	{"plugins.trac.wordpress.org", regexp.MustCompile(`^/changeset/[0-9]+/([^/]+)`), KindPlugin},
	{"themes.trac.wordpress.org", regexp.MustCompile(`^/(?:browser|log)/([^/]+)`), KindTheme},
	{"themes.trac.wordpress.org", regexp.MustCompile(`^/changeset/[0-9]+/([^/]+)`), KindTheme},
	{"wordfence.com", regexp.MustCompile(`^/threat-intel/vulnerabilities/wordpress-plugins/([^/]+)`), KindPlugin},
	{"wordfence.com", regexp.MustCompile(`^/threat-intel/vulnerabilities/wordpress-themes/([^/]+)`), KindTheme},
	{"patchstack.com", regexp.MustCompile(`^/database/wordpress/plugin/(?:vulnerability/)?([^/]+)`), KindPlugin},
	{"patchstack.com", regexp.MustCompile(`^/database/wordpress/theme/(?:vulnerability/)?([^/]+)`), KindTheme},
	{"patchstack.com", regexp.MustCompile(`^/database/(?:vulnerability/)?([^/]+)`), KindPlugin},
}

// SlugFromRefs reads the folder of a plugin or theme from a CVE's reference URLs (wordpress.org, the plugins Trac, Wordfence,
// Patchstack); ok is false when none names one or two name different folders.
func SlugFromRefs(urls []string) (kind, slug string, ok bool) {
	for _, raw := range urls {
		k, s, found, _ := slugOf(raw)
		if !found {
			continue
		}
		if slug != "" && (s != slug || k != kind) {
			return "", "", false
		}
		kind, slug = k, s
	}
	return kind, slug, slug != ""
}

// RefSlug is one folder a reference names: Explicit says the address itself states the kind (a wordpress.org plugins or themes
// page, a Trac, Wordfence's or Patchstack's plugin or theme path), not Patchstack's short forms, where the kind is a guess.
type RefSlug struct {
	Kind, Slug string
	Explicit   bool
}

// RefSlugs is every distinct folder (and kind) the reference URLs name, in order of first appearance.
func RefSlugs(urls []string) []RefSlug {
	var out []RefSlug
	for _, raw := range urls {
		k, s, found, explicit := slugOf(raw)
		if !found {
			continue
		}
		i := slices.IndexFunc(out, func(r RefSlug) bool { return r.Kind == k && r.Slug == s })
		if i < 0 {
			out = append(out, RefSlug{Kind: k, Slug: s, Explicit: explicit})
		} else {
			out[i].Explicit = out[i].Explicit || explicit
		}
	}
	return out
}

// ValidSlug says s is a folder name the scan may ask a site about.
func ValidSlug(s string) bool { return slugRE.MatchString(s) && !forbiddenSlug[s] }

func slugOf(raw string) (kind, slug string, ok, explicit bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", "", false, false
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	for i, p := range refPatterns {
		if p.host != host {
			continue
		}
		m := p.prefix.FindStringSubmatch(u.Path)
		if m == nil {
			continue
		}
		s := strings.ToLower(m[1])
		if forbiddenSlug[s] || !slugRE.MatchString(s) {
			return "", "", false, false
		}
		kind := p.kind
		explicit := i < len(refPatterns)-1 // the last pattern is Patchstack's short form of either kind
		if p.host == "patchstack.com" && strings.HasPrefix(m[0], "/database/vulnerability/") {
			explicit = false
			// the short form names the kind only in the title that follows the folder ("wordpress-xstore-theme-9-3-5-...")
			if strings.Contains(strings.TrimPrefix(u.Path, m[0]), "-theme-") {
				kind = KindTheme
			}
		}
		return kind, s, true, explicit
	}
	return "", "", false, false
}

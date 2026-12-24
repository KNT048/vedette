package feeds

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/knt048/vedette/content/wpcomponents"
)

// The identity of a WordPress plugin or theme in a CVE record: its folder under /wp-content/plugins/ or /themes/ (the slug), which no
// other installed software can share. A record's entry that is a plugin or theme whose slug is known is stored as a CPE-named row of
// part "a", vendor wordpressplugin or wordpresstheme, product the slug as written, target_sw wordpress:
//
//	cpe:2.3:a:wordpressplugin:wp-file-manager:*:*:*:*:*:wordpress:*:*
//
// The slug is never normalised (no company words dropped, "-" and "_" kept), so "bit-form" and "bitform" are two products, and the
// exposure scan, which compares a site's component by CPE, reaches it. An entry with no slug keeps the identity it had (the
// vendor's and product's words), and its status changes stay unread (wordpressEntry).
//
// Where the slug comes from, in order (a name the record gives no folder for is never guessed from other records):
//  1. packageName with a collectionURL of wordpress.org/plugins or /themes (Patchstack writes it). The kind is the collection's,
//     unless a reference names the same folder under another kind in an explicit address (a theme under .../plugins).
//  2. A record with one entry and a reference that names one folder in an address that states the kind (Wordfence's
//     threat-intel pages, the Trac of plugins and themes, wordpress.org, Patchstack's plugin and theme pages).
//
// A one-entry record whose references name another folder than the entry's gives no slug. The marketplaces (themeforest, codecanyon, envato, crocoblock, woocommerce.com) name an item, not the installed folder: no slug.
const (
	wpPluginVendor = "wordpressplugin"
	wpThemeVendor  = "wordpresstheme"
)

// IsWordPressSlugVendor says vendor is the vendor of a slug row (wpPluginVendor, wpThemeVendor).
func IsWordPressSlugVendor(vendor string) bool {
	return vendor == wpPluginVendor || vendor == wpThemeVendor
}

// wpSlugCPE is the CPE of a slug row; "" for a kind that is neither.
func wpSlugCPE(kind, slug string) (vendor, cpe string) {
	switch kind {
	case wpcomponents.KindPlugin:
		vendor = wpPluginVendor
	case wpcomponents.KindTheme:
		vendor = wpThemeVendor
	default:
		return "", ""
	}
	return vendor, "cpe:2.3:a:" + vendor + ":" + slug + ":*:*:*:*:*:wordpress:*:*"
}

// wpHints is what a record's references say about the folders it is about.
type wpHints struct {
	refs []wpcomponents.RefSlug
}

func newWPHints(urls []string) wpHints { return wpHints{refs: wpcomponents.RefSlugs(urls)} }

// other says a reference names a folder other than slug.
func (h wpHints) other(slug string) bool {
	return slices.ContainsFunc(h.refs, func(r wpcomponents.RefSlug) bool { return r.Slug != slug })
}

// explicitKind is the kind an explicit reference gives the folder slug, "" for none.
func (h wpHints) explicitKind(slug string) string {
	for _, r := range h.refs {
		if r.Slug == slug && r.Explicit {
			return r.Kind
		}
	}
	return ""
}

// wpCNA says the CNA writes records of WordPress add-ons (wordpressCNAs).
func wpCNA(assigner string) bool { return wordpressCNAs[strings.ToLower(strings.TrimSpace(assigner))] }

// packageSlug is the folder an entry names by a wordpress.org collection and a package name: ok is false for an entry that names none
// (another collection: a marketplace's item), a package that is not a folder name, or a collection address of another folder.
func packageSlug(a cnaAffected) (kind, slug string, ok bool) {
	name := strings.ToLower(strings.TrimSpace(a.PackageName))
	if name == "" || !wpcomponents.ValidSlug(name) {
		return "", "", false
	}
	u, err := url.Parse(strings.TrimSpace(a.CollectionURL))
	if err != nil || strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") != "wordpress.org" {
		return "", "", false
	}
	segs := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' })
	if len(segs) == 0 || len(segs) > 2 || len(segs) == 2 && !strings.EqualFold(segs[1], name) {
		return "", "", false
	}
	switch strings.ToLower(segs[0]) {
	case "plugins":
		return wpcomponents.KindPlugin, name, true
	case "themes":
		return wpcomponents.KindTheme, name, true
	}
	return "", "", false
}

// ownSlug is the folder the record itself names for entry a (1 and 2 above); entries is how many entries the record's CNA container
// has.
func (h wpHints) ownSlug(a cnaAffected, assigner string, entries int) (kind, slug string, ok bool) {
	if k, s, found := packageSlug(a); found {
		if entries == 1 && h.other(s) {
			return "", "", false // the record's references name another folder
		}
		if ek := h.explicitKind(s); ek != "" {
			k = ek
		}
		return k, s, true
	}
	if !wpCNA(assigner) || !unnamedPackage(a) || entries != 1 {
		return "", "", false
	}
	explicit := slices.IndexFunc(h.refs, func(r wpcomponents.RefSlug) bool { return r.Explicit })
	if len(h.refs) != 1 || explicit < 0 {
		return "", "", false // none, several, or one whose address does not state the kind
	}
	if ck := collectionKind(a); ck != "" && ck != h.refs[0].Kind {
		return "", "", false
	}
	return h.refs[0].Kind, h.refs[0].Slug, true
}

// unnamedPackage says entry a names no package: no packageName, and a collection of none or wordpress.org's (never a marketplace's).
func unnamedPackage(a cnaAffected) bool {
	if strings.TrimSpace(a.PackageName) != "" {
		return false
	}
	c := strings.TrimSpace(a.CollectionURL)
	if c == "" {
		return true
	}
	u, err := url.Parse(c)
	return err == nil && strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") == "wordpress.org"
}

// collectionKind is the kind a wordpress.org collection address states ("https://wordpress.org/plugins"), "" for none.
func collectionKind(a cnaAffected) string {
	u, err := url.Parse(strings.TrimSpace(a.CollectionURL))
	if err != nil {
		return ""
	}
	switch strings.Trim(strings.ToLower(u.Path), "/") {
	case "plugins":
		return wpcomponents.KindPlugin
	case "themes":
		return wpcomponents.KindTheme
	}
	return ""
}

// slugVendorsSQL is the condition of a row that names a plugin or theme by its folder ("+": the rows are looked up by the CVEs of the read,
// never by the vendor, which names more than ten thousand).
const slugVendorsSQL = `r.origin = 'cna' AND r.part = 'a' AND +r.vendor IN ('wordpressplugin', 'wordpresstheme')`

// kevSlugView is, for each exploited-list CVE (the CISA and VulnCheck lists, as kevRecordView reads them), the CNA's rows of the
// plugins and themes its record names by folder, as the matcher's CPE entries, whatever the list's own words for the product are
// (KEVRecordRows reads only the rows of the product the list's entry names). The record is a third party's word on the versions: a
// row never decides "not affected" (VendorList false) and is read as the CVE record's partial list. nvd names the CVEs NVD gives rows
// for: the rows are then read beside NVD's, only ever saying "affected".
func kevSlugView(ctx context.Context, q queryer, only ...string) (aff map[string][]AffectedRow, nvd map[string]bool, err error) {
	listed, args := kevCVEs("r.cve", only)
	got, err := readRanges(ctx, q, `WHERE `+slugVendorsSQL+` AND `+genericRowSQL+` AND `+listed, args...)
	if err != nil {
		return nil, nil, err
	}
	aff, nvd = map[string][]AffectedRow{}, map[string]bool{}
	if len(got) == 0 {
		return aff, nvd, nil
	}
	cves := make([]string, 0, len(got))
	for _, r := range got {
		if len(cves) == 0 || cves[len(cves)-1] != r.CVE {
			cves = append(cves, r.CVE)
		}
	}
	for chunk := range slices.Chunk(cves, 500) {
		b, err := json.Marshal(chunk)
		if err != nil {
			return nil, nil, err
		}
		set, err := stringSet(ctx, q, `SELECT DISTINCT cve FROM feeds_cve_range WHERE origin = 'nvd' AND cve IN (SELECT value FROM json_each(?))`, string(b))
		if err != nil {
			return nil, nil, err
		}
		for c := range set {
			nvd[c] = true
		}
	}
	for _, r := range got {
		row, ok := r.MatchRow()
		if !ok {
			continue
		}
		row.VendorList = false
		row.AffectedOnly = row.AffectedOnly || nvd[r.CVE]
		aff[r.CVE] = append(aff[r.CVE], row)
	}
	return aff, nvd, nil
}

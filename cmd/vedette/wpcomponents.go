package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/knt048/vedette/content/wpcomponents"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/scan/surface"
)

// The WordPress components the external scan asks a WordPress site about (exposure's WordPress invariant): the plugins and themes
// that exploited-vulnerability lists name, each by the folder it installs into, and the CPE names their CVEs give it, so exposure
// compares the version a site shows with the right entries.

// wpCoreKey is the plan's key of WordPress itself, and wpCoreCPE the CPE name its CVEs give it.
const (
	wpCoreKey = "core:"
	wpCoreCPE = "wordpress:wordpress:"
)

// wpUnresolved is an exploited WordPress product whose folder neither the table nor its CVEs' references name: the scan cannot ask
// a site about it, and says so.
type wpUnresolved struct {
	Vendor, Product, Edition string // Edition: the CPE's sw_edition ("pro"), "" when it names none
	CVEs                     []string
}

// wpPlan is what the scan asks WordPress sites about: Asks the plugin and theme folders (sorted), CPEs the "vendor:product:sw_edition"
// names of each "<kind>:<slug>" (one folder can carry several: NVD names a product differently across its CVEs) and of WordPress
// itself ("core:"), Missing the products it cannot ask about, None how many products the table says have no public file to read.
type wpPlan struct {
	Asks    []surface.WPComponent
	CPEs    map[string][]string
	Missing []wpUnresolved
	None    int
}

// wordPressPlan builds the plan from the exploited list: every application CPE of an entry that targets WordPress (target_sw
// "wordpress") is a component, resolved by the table (lookup) first, then by the folder its CVEs' references name (fromRefs, refs by
// CVE), else Missing. WordPress itself is always in CPEs; it is read from the site's pages, never asked about as a folder.
func wordPressPlan(vulns []findings.Vuln, refs map[string][]string, lookup func(vendor, product, edition string) (wpcomponents.Component, bool),
	fromRefs func([]string) (kind, slug string, ok bool)) wpPlan {
	type product struct{ vendor, product, edition string }
	cves := map[product][]string{}
	for _, v := range vulns {
		for _, a := range v.Affected {
			p, ok := wpProduct(a.CPE)
			if !ok {
				continue
			}
			k := product{p[0], p[1], p[2]}
			if !slices.Contains(cves[k], v.CVE) {
				cves[k] = append(cves[k], v.CVE)
			}
		}
	}
	plan := wpPlan{CPEs: map[string][]string{wpCoreKey: {wpCoreCPE}}}
	curatedKeys := map[string]bool{} // folders the table, NVD's names or a CVE's references give (the others only a record names)
	add := func(key, name string) {
		if !slices.Contains(plan.CPEs[key], name) {
			plan.CPEs[key] = append(plan.CPEs[key], name)
		}
	}
	keys := make([]product, 0, len(cves))
	for k := range cves {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b product) int {
		return cmp.Or(cmp.Compare(a.vendor, b.vendor), cmp.Compare(a.product, b.product), cmp.Compare(a.edition, b.edition))
	})
	for _, k := range keys {
		ids := cves[k]
		slices.Sort(ids)
		name := k.vendor + ":" + k.product + ":" + k.edition
		if k.vendor == "wordpress" && k.product == "wordpress" {
			add(wpCoreKey, name)
			continue
		}
		kind, slug, ok := "", "", false
		if feeds.IsWordPressSlugVendor(k.vendor) && k.edition == "" {
			kind, slug, ok = strings.TrimPrefix(k.vendor, "wordpress"), k.product, true
		} else if c, found := lookup(k.vendor, k.product, k.edition); found {
			kind, slug, ok = c.Kind, c.Slug, true
		} else {
			for _, id := range ids {
				if kind, slug, ok = fromRefs(refs[id]); ok {
					break
				}
			}
		}
		switch {
		case ok && kind == wpcomponents.KindNone:
			plan.None++
		case ok && (kind == wpcomponents.KindPlugin || kind == wpcomponents.KindTheme) && slug != "":
			key := kind + ":" + slug
			if !feeds.IsWordPressSlugVendor(k.vendor) {
				curatedKeys[key] = true
			}
			if _, seen := plan.CPEs[key]; !seen {
				plan.Asks = append(plan.Asks, surface.WPComponent{Kind: kind, Slug: slug})
			}
			add(key, name)
		default:
			plan.Missing = append(plan.Missing, wpUnresolved{Vendor: k.vendor, Product: k.product, Edition: k.edition, CVEs: ids})
		}
	}
	for i, a := range plan.Asks { // a folder only a record names is asked about when the site's pages link to it
		plan.Asks[i].OnlyIfLinked = !curatedKeys[a.Kind+":"+a.Slug]
	}
	slices.SortFunc(plan.Asks, func(a, b surface.WPComponent) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Slug, b.Slug))
	})
	return plan
}

// wpProduct is the vendor, product and sw_edition ("" for any, "-" for none) of an application CPE that targets WordPress; false for
// any other CPE, and for one whose names are not plain literals.
func wpProduct(cpe string) ([3]string, bool) {
	c, err := findings.ParseCPE(cpe)
	if err != nil || c.Part.Kind != findings.Value || c.Part.Value != "a" {
		return [3]string{}, false
	}
	if sw, ok := c.TargetSW.Literal(); !ok || sw != "wordpress" {
		return [3]string{}, false
	}
	vendor, okV := c.Vendor.Literal()
	product, okP := c.Product.Literal()
	if !okV || !okP || !wpName(vendor) || !wpName(product) {
		return [3]string{}, false
	}
	edition := ""
	switch c.SWEdition.Kind {
	case findings.NA:
		edition = "-"
	case findings.Value:
		e, ok := c.SWEdition.Literal()
		if !ok || !wpName(e) {
			return [3]string{}, false
		}
		edition = e
	}
	return [3]string{vendor, product, edition}, true
}

// wpName says a CPE name part is plain: lower-case letters, digits, '.', '_' and '-', at most 100 bytes (exposure compares no other).
func wpName(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// buildWordPressPlan reads the exploited list and the references of its WordPress CVEs and builds the plan with the shipped table.
func buildWordPressPlan(ctx context.Context, vulns func(context.Context) ([]findings.Vuln, error), refURLs func(context.Context, []string) (map[string][]string, error)) (wpPlan, error) {
	list, err := vulns(ctx)
	if err != nil {
		return wpPlan{}, err
	}
	var ids []string
	for _, v := range list {
		if slices.ContainsFunc(v.Affected, func(a findings.Affected) bool {
			p, ok := wpProduct(a.CPE)
			return ok && !feeds.IsWordPressSlugVendor(p[0])
		}) {
			ids = append(ids, v.CVE)
		}
	}
	refs := map[string][]string{}
	if len(ids) > 0 && refURLs != nil {
		if refs, err = refURLs(ctx, ids); err != nil {
			return wpPlan{}, err
		}
	}
	return wordPressPlan(list, refs, wpcomponents.Lookup, wpcomponents.SlugFromRefs), nil
}

// The "Not checked" lines of the WordPress reads that the plan decides (kind "wordpress").
const (
	notWPPlan = "WordPress plugins and themes were not checked: the list of exploited vulnerabilities could not be read, so only the version of WordPress itself was read."
	// notWPMissing names the exploited products the scan could not ask about (%s: how many, %s: their names).
	notWPMissing = "%s on the list of exploited vulnerabilities could not be checked on WordPress sites: Vedette does not know the folder they install into yet (%s)."
)

// wpMissingLine is the line of the products the plan could not ask about, their names clipped to fit a line.
func wpMissingLine(missing []wpUnresolved) string {
	names := make([]string, 0, len(missing))
	for _, m := range missing { // a product's editions are named apart ("burst_statistics", "burst_statistics pro"), never twice alike
		names = append(names, strings.TrimSpace(m.Vendor+" "+m.Product+" "+m.Edition))
	}
	list := strings.Join(names, ", ")
	head := fmt.Sprintf(notWPMissing, wpCount(len(missing), "WordPress product"), "")
	if room := 290 - len(head); len(list) > room {
		cut := strings.LastIndex(list[:max(room-5, 0)], ", ")
		if cut < 0 {
			cut = 0
		}
		list = list[:cut] + ", …"
	}
	return fmt.Sprintf(notWPMissing, wpCount(len(missing), "WordPress product"), list)
}

// wpCount is "1 <noun>" or "<n> <noun>s".
func wpCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// wpContent adds what the surface scan read on WordPress sites to c: one row per component read (WordPress itself included) with the
// CPE names the plan gives it, and one row per site of what its reads covered; and the lines of what the reads could not cover.
func wpContent(c *exposure.Content, r surface.Result, plan wpPlan, planErr error) {
	for _, site := range r.WordPress {
		ip := ""
		if site.IP.IsValid() {
			ip = site.IP.Unmap().String()
		}
		readings := site.Readings
		if site.Core.Outcome != "" || site.Core.Version != "" { // WordPress itself, read from the page or its OPML file
			core := site.Core
			core.Kind, core.Slug = "core", ""
			if core.Outcome == "" {
				core.Outcome = "installed"
			}
			readings = append([]surface.WPReading{core}, readings...)
		}
		for _, rd := range readings {
			key := rd.Kind + ":" + rd.Slug
			version := rd.Version
			if rd.Kind == wpcomponents.KindPlugin {
				version = higherVersion(rd.Stable, rd.Changelog)
			}
			c.WebComponents = append(c.WebComponents, exposure.WebComponentRow{Site: site.URL, Host: site.Host, IP: ip, Port: site.Port,
				Kind: rd.Kind, Slug: rd.Slug, Version: version, From: rd.From, URL: rd.URL, CPEs: slices.Clone(plan.CPEs[key]), Outcome: rd.Outcome, Ver: rd.Ver})
		}
		c.WordPressSites = append(c.WordPressSites, exposure.WPSiteRow{Site: site.URL, Finished: site.Stopped == "", Asked: slices.Clone(site.Asked),
			Stopped: site.Stopped, SkippedByPath: site.SkippedByPath})
	}
	if len(r.WordPress) == 0 {
		return
	}
	if planErr != nil {
		c.NotChecked = append(c.NotChecked, exposure.NotCheckedRow{Kind: "wordpress", Text: notWPPlan})
	} else if len(plan.Missing) > 0 {
		c.NotChecked = append(c.NotChecked, exposure.NotCheckedRow{Kind: "wordpress", Text: wpMissingLine(plan.Missing)})
	}
	if r.WordPressCut > 0 { // the scan read as many sites as it reads (surface's cap): the sites of r.WordPress it started to read
		were := "sites were"
		if r.WordPressCut == 1 {
			were = "site was"
		}
		read := 0
		for _, site := range r.WordPress {
			if !site.NotStarted() { // a site sent nothing takes no place
				read++
			}
		}
		c.NotChecked = append(c.NotChecked, exposure.NotCheckedRow{Kind: "wordpress", Text: fmt.Sprintf(
			"%d more WordPress %s found and not read: a scan reads the plugins and themes of at most %s.", r.WordPressCut, were, wpCount(read, "site"))})
	}
}

// higherVersion is the higher of a plugin readme's Stable tag and its first changelog version by findings' comparison (a readme's
// Stable tag often lags the release); either alone when the other is empty or the two cannot be compared (the Stable tag then).
func higherVersion(stable, changelog string) string {
	switch {
	case stable == "":
		return changelog
	case changelog == "":
		return stable
	}
	if order, ok := findings.CompareVersions(changelog, stable); ok && order > 0 {
		return changelog
	}
	return stable
}

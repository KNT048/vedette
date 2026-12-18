package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/findings"
)

// exposureMatcher is exposure's Matcher (S-EXP-2, exposure INV-20): the services nmap -sV identified on the box's own public
// IP, compared with the same catalogue the devices are (findings' Feeds.MatchSet: the exploited lists and every other CVE naming the
// product, with the ranges the catalogue's precedence gives), so a service gets the CVEs and the fix (findings.FixOf) a device
// running that software gets. Only what findings announces is shown (findings.Announced): a catalogue CVE on no exploited list stays
// silent here as it does in the alerts. Nothing is stored: exposure calls it each time a snapshot is read, so a new KEV entry shows
// without a rescan. A service counts as
// compared only when the list has exploited CVEs under its CPE's vendor and product; otherwise it is Unlisted (nginx is
// "igor_sysoev:nginx" to nmap and "f5:nginx" to NVD today). Each port is an asset of its own to findings, so a CVE on two ports of
// one IP is a row on each (INV-20), and every outcome is that port's own: an exploited CVE about what a port runs that the comparison
// neither matched nor proved not to apply is held there (Matches.Held, INV-53), with why.
//
// A service is looked up by the CPE nmap printed. Its KEV keys come from the NVD configurations of the KEV entries themselves (a
// KEV entry whose NVD data names cpe:2.3:a:apache:http_server gives that CPE the key "apache|http server"), plus catalog when it
// is set: inventory's curated CPE to KEV keys (inventory.Service.KevKeysByCPE). Catalog keys count only when some entry of the list carries them, so a service is never "compared" against a product the list does not have (INV-20).
type exposureMatcher struct {
	vulns func(ctx context.Context) ([]findings.Vuln, error)
	// catalogue is findings' Feeds.MatchSet: what the services are compared with, read at every Match (the entries are kept per
	// feeds state by findingsFeeds, what the clock changes is read for each set). nil: the exploited list (vulns) alone.
	catalogue func(ctx context.Context, scope findings.MatchScope) ([]findings.Vuln, error)
	catalog   func(ctx context.Context) func(cpe string) []string // inventory.Service.KevKeysByCPE, read once per Match; nil: the list's own CPEs only
	now       func() time.Time
}

// exposureFeeds reads the exploited list (exposureMatcher.vulns) and the catalogue (exposureMatcher.catalogue) through the cached
// reader findings uses (findingsFeeds). The feeds module off is a reason the page shows; nothing is then read.
func exposureFeeds(d deps) (vulns func(context.Context) ([]findings.Vuln, error), catalogue func(context.Context, findings.MatchScope) ([]findings.Vuln, error)) {
	cache := vulnCacheOf(d.DB) // findings' own: one kept list and one set of kept entries per box
	feedsOf := func() (findingsFeeds, error) {
		if d.Reg != nil && !d.Reg.Enabled("feeds") {
			return findingsFeeds{}, &exposure.NotNeeded{Reason: "the Feeds module is off, so the list of exploited vulnerabilities is not kept. An admin can turn it on in Settings, Modules."}
		}
		svc, err := feedsService(d)
		if err != nil {
			return findingsFeeds{}, err
		}
		return findingsFeeds{st: svc.Store(), cache: cache}, nil
	}
	vulns = func(ctx context.Context) ([]findings.Vuln, error) {
		f, err := feedsOf()
		if err != nil {
			return nil, err
		}
		return f.Vulns(ctx)
	}
	catalogue = func(ctx context.Context, scope findings.MatchScope) ([]findings.Vuln, error) {
		f, err := feedsOf()
		if err != nil {
			return nil, err
		}
		return f.MatchSet(ctx, scope)
	}
	return vulns, catalogue
}

func (m exposureMatcher) Match(ctx context.Context, svcs []exposure.ServiceRow) (exposure.Matches, error) {
	out, _, err := m.match(ctx, svcs)
	return out, err
}

// announced says findings tells people about v: the urgency a finding of v starts with (findings' Vuln.StartUrgency) through the one
// rule, findings.Announced.
func announced(v findings.Vuln) bool {
	return findings.Announced(findings.Finding{Urgency: v.StartUrgency()})
}

// fixOf is the fix findings.FixOf gives a CVE shown on a service, asked for only by the one that shows it (exposure's rows carry no
// fix yet): nothing is computed for the reads that do not.
type fixOf func(s exposure.ServiceRow, cve string) findings.Fix

// match is Match and the fix of each CVE it shows.
func (m exposureMatcher) match(ctx context.Context, svcs []exposure.ServiceRow) (exposure.Matches, fixOf, error) {
	vulns, err := m.vulns(ctx)
	if err != nil {
		return exposure.Matches{}, nil, err
	}
	byCPE := kevKeysByCPE(vulns)
	var lookup func(cpe string) []string
	var listed map[string]bool // the vendor|product keys the list carries
	if m.catalog != nil {
		lookup, listed = m.catalog(ctx), map[string]bool{}
		for _, v := range vulns {
			listed[productid.Key(v.Vendor, v.Product)] = true
		}
	}
	out := exposure.Matches{Vulns: []exposure.VulnRow{}, Gaps: []exposure.GapRow{}, Listed: len(vulns)}
	// One asset per port, named by its IP (the sentence says "<ip> runs Apache httpd 2.4.49"): every outcome is that port's own, so
	// a CVE on two ports is a row on each, and a port's proof of "not affected" is never another port's.
	assets := map[string]*findings.Asset{} // software id ("ip:port") -> its asset
	var order []string
	where := map[string]exposure.ServiceRow{} // software id -> its service
	sw := map[string]findings.Software{}      // software id -> its line
	bases := map[string][]string{}            // software id -> the CPE bases its line is named by (nmap's, and NVD's name for it)
	for _, s := range svcs {
		cpe := cpe23(s.CPE)
		if cpe == "" {
			continue
		}
		base := cpeBase(cpe)
		names := []string{base}
		keys := byCPE[base]
		for _, alt := range productid.NmapAliases(base) { // nmap's old vendor name (igor_sysoev:nginx) for the product NVD lists (f5:nginx)
			if len(keys) > 0 {
				break
			}
			if keys = byCPE[alt]; len(keys) > 0 {
				base, cpe = alt, "cpe:2.3:"+alt+cpe[len("cpe:2.3:")+len(cpeBase(cpe)):] // the version compares against the ranges NVD keeps under alt
				names = append(names, alt)
			}
		}
		if lookup != nil {
			extra := slices.DeleteFunc(slices.Clone(lookup(s.CPE)), func(k string) bool { return !listed[k] }) // a new slice: byCPE's lists are shared
			keys = slices.Concat(keys, extra)
		}
		display := s.Product
		if display == "" {
			display = s.Name
		}
		if len(keys) == 0 { // no exploited CVE is listed under this name: nothing was compared, and the page says so
			out.Unlisted = append(out.Unlisted, fmt.Sprintf("%s (%s)", display, strings.SplitN(base, ":", 2)[1]))
			continue
		}
		id := fmt.Sprintf("%s:%d", s.IP, s.Port)
		if _, dup := where[id]; dup { // one service per port (the scan's rows are), the first one read
			continue
		}
		out.Compared++
		out.ComparedPorts = append(out.ComparedPorts, exposure.PortRef{IP: s.IP, Port: s.Port})
		line := findings.Software{ID: id, Display: display, Version: s.Version, Banner: s.Extra, CPE: cpe, KevKeys: keys, Source: "scan"}
		assets[id] = &findings.Asset{ID: exposure.ScanIDPrefix + id, Name: s.IP, Software: []findings.Software{line}}
		order = append(order, id)
		where[id], sw[id], bases[id] = s, line, names
	}
	none := func(exposure.ServiceRow, string) findings.Fix { return findings.Fix{Kind: findings.FixUnknown} }
	if len(order) == 0 {
		return out, none, nil
	}
	list := vulns
	if m.catalogue != nil {
		all := make([]findings.Asset, 0, len(order))
		for _, id := range order {
			all = append(all, *assets[id])
		}
		if list, err = m.catalogue(ctx, findings.NewMatchScope(all, nil)); err != nil {
			return exposure.Matches{}, nil, err
		}
		// a CVE outside the reporting window is set aside here: findings' matcher reads one on a line that holds no finding of it for a
		// sure finding only (a trusted version inside a bounded range), which a banner of a service on the public IP never is
		list = slices.DeleteFunc(slices.Clone(list), func(v findings.Vuln) bool { return v.OutsideWindow })
	}
	byCVE := make(map[string]*findings.Vuln, len(list))
	every := make(map[string]bool, len(list))     // MatchAsset's "have": every CVE, so that a proof of "not affected" is returned too
	named := make(map[string][]string, len(list)) // CVE -> the "vendor:product" its NVD and CVE-record rows name (relatedTo)
	for i := range list {
		byCVE[list[i].CVE] = &list[i]
		every[list[i].CVE] = true
		named[list[i].CVE] = productsNamed(list[i])
	}
	shown := func(cve string) *findings.Vuln { // a CVE findings announces; the others of the catalogue are not this page's
		if v := byCVE[cve]; v != nil && announced(*v) {
			return v
		}
		return nil
	}
	now := m.now()
	for _, id := range order {
		a, s, l := *assets[id], where[id], sw[id]
		res := findings.MatchAsset(a, list, every, now)
		decided := map[string]bool{} // the CVEs this port's comparison decided: found, proved not affected, or needing a version
		why := map[string]string{}   // the CVEs it could not decide, with what findings says of them
		for _, x := range slices.Concat(res.New, res.Existing) {
			decided[x.CVE] = true
			v := shown(x.CVE)
			if v == nil {
				continue
			}
			row := exposure.VulnRow{IP: s.IP, Port: s.Port, CVE: x.CVE, Basis: string(x.Basis), Summary: x.Evidence.Summary}
			kevRow(&row, *v)
			row.Product, row.Version = l.Display, l.Version // what Home's headline names: update <product> to <fixed_in> on <address:port>
			f := findings.FixOf(a, l, *v)
			if f.Kind == findings.FixUpdate || f.Kind == findings.FixFeatureUpdate {
				row.FixedIn = f.Version
			}
			// kept with the issue so that findings keys its fix as a LAN line of the same product is (public targets in findings)
			row.CPE, row.Fix = cpeBase(l.CPE), &exposure.IssueFix{Kind: string(f.Kind), Version: f.Version, Channel: string(f.Chan())}
			out.Vulns = append(out.Vulns, row)
		}
		for _, x := range res.NotAffected { // a proof for this port: its open issue of the CVE closes
			decided[x.CVE] = true
		}
		for _, x := range res.OtherPlatform { // The banner names another platform than the one the CVE affects
			decided[x.CVE] = true
			if shown(x.CVE) == nil {
				continue
			}
			out.RuledOut = append(out.RuledOut, exposure.RuledOutRow{IP: s.IP, Port: s.Port, CVE: x.CVE, Reason: x.Evidence.Summary})
		}
		for _, x := range res.Aged { // An exploited CVE published over 12 months ago needs a version compared or a scan hit
			v := shown(x.CVE)
			if v == nil {
				continue
			}
			reason := fmt.Sprintf("Published on %s, more than 12 months ago, and only the product name matches: the banner gives no version Vedette can compare. For an old CVE Vedette needs a version or a hit of this page's scans.", orgtime.CalendarDay(v.Published))
			out.RuledOut = append(out.RuledOut, exposure.RuledOutRow{IP: s.IP, Port: s.Port, CVE: x.CVE, Reason: reason})
			why[x.CVE] = cmp.Or(x.Gap(), "only the product name matches and the CVE is more than 12 months old")
		}
		for _, x := range res.NameOnly { // Only the product name matches, whatever the CVE's age
			if shown(x.CVE) == nil {
				continue
			}
			out.RuledOut = append(out.RuledOut, exposure.RuledOutRow{IP: s.IP, Port: s.Port, CVE: x.CVE,
				Reason: fmt.Sprintf("Only the product name matches: %s. Vedette lists an exploited CVE when it can compare a version or this page's scans find it.", x.Gap())})
			why[x.CVE] = x.Gap()
		}
		for _, x := range res.Asked { // A platform-limited CVE whose platform the banner does not name is not listed, with why
			if shown(x.CVE) == nil {
				continue
			}
			out.RuledOut = append(out.RuledOut, exposure.RuledOutRow{IP: s.IP, Port: s.Port, CVE: x.CVE,
				Reason: x.AskedWhy() + ". This page cannot tell; if the port is a device you watch, answer the question in its Could not be checked list."})
			why[x.CVE] = x.AskedWhy()
		}
		for _, u := range res.Unchecked {
			if why[u.CVE] == "" {
				if v := byCVE[u.CVE]; v != nil {
					why[u.CVE] = uncheckedWhy(u, *v, l, bases[id])
				}
			}
		}
		for _, n := range res.NeedVersion {
			for _, c := range n.CVEs {
				decided[c] = true // the gap line holds it (GapRow)
			}
			cves := slices.DeleteFunc(slices.Clone(n.CVEs), func(c string) bool { return shown(c) == nil })
			if len(cves) == 0 {
				continue
			}
			out.Gaps = append(out.Gaps, exposure.GapRow{IP: s.IP, Port: s.Port, Software: n.Software, CVEs: cves})
		}
		// Held: an exploited CVE about what the port runs that the comparison neither found nor proved not affected. Whatever kind
		// of "could not tell" it was, an open issue of it stays open (INV-53): only a proof or another product closes one.
		for i := range list {
			v := &list[i]
			if decided[v.CVE] || shown(v.CVE) == nil || !relatedTo(*v, l, bases[id], named[v.CVE]) {
				continue
			}
			out.Held = append(out.Held, exposure.HeldRow{IP: s.IP, Port: s.Port, CVE: v.CVE,
				Reason: cmp.Or(why[v.CVE], "nothing in the CVE's data decides whether "+readAs(l)+" is affected")})
		}
	}
	return out, func(s exposure.ServiceRow, cve string) findings.Fix {
		id := fmt.Sprintf("%s:%d", s.IP, s.Port)
		v, a := byCVE[cve], assets[id]
		if v == nil || a == nil {
			return findings.Fix{Kind: findings.FixUnknown}
		}
		return findings.FixOf(*a, sw[id], *v)
	}, nil
}

// relatedTo says CVE entry v is about what line l runs: its key is one of the line's (the exploited list's NVD names of the product,
// and the catalogue's; a vendor's "Multiple Products" entry is about each product of the vendor, as findings keys it), or one of its
// rows names the vendor and product of the line's CPE names (bases; named is productsNamed(v)). Only such a pair can be held open.
func relatedTo(v findings.Vuln, l findings.Software, bases, named []string) bool {
	key, multi := productid.Key(v.Vendor, v.Product), strings.EqualFold(strings.TrimSpace(v.Product), "multiple products")
	if multi {
		key = productid.Key(v.Vendor, "")
	}
	for _, k := range l.KevKeys {
		if k = productid.NormalizeKey(k); k == key || multi && strings.HasPrefix(k, key) {
			return true
		}
	}
	for _, b := range bases {
		if _, vp, ok := strings.Cut(b, ":"); ok && slices.Contains(named, vp) {
			return true
		}
	}
	return false
}

// namesLine says row af names the vendor and product of one of a line's CPE names (bases, "part:vendor:product").
func namesLine(af findings.Affected, bases []string) bool {
	named := productsNamed(findings.Vuln{Affected: []findings.Affected{af}})
	return slices.ContainsFunc(bases, func(b string) bool {
		_, vp, _ := strings.Cut(b, ":")
		return slices.Contains(named, vp)
	})
}

// productsNamed is the "vendor:product" of every row of CVE entry v, NVD's and the CVE record's alike (a record's row names no part:
// "cpe:2.3:*:apache:http_server"), in lower case.
func productsNamed(v findings.Vuln) []string {
	var out []string
	for _, af := range v.Affected {
		f := strings.SplitN(strings.ToLower(af.CPE), ":", 6)
		if len(f) < 5 || f[0] != "cpe" || f[3] == "" || f[3] == "*" || f[4] == "" || f[4] == "*" {
			continue
		}
		if vp := f[3] + ":" + f[4]; !slices.Contains(out, vp) {
			out = append(out, vp)
		}
	}
	return out
}

// readAs is how a held line names what nmap read: "Apache httpd 2.4.38", or the product alone when no version was read.
func readAs(l findings.Software) string {
	return strings.TrimSpace(l.Display + " " + l.Version)
}

// uncheckedWhy is why findings could not decide CVE entry v on line l (an Unchecked row u), in the words of the held line: what was
// read, and what NVD's data on the CVE gives. A list of exact releases names them, so a person sees why "patched" is theirs to say.
func uncheckedWhy(u findings.Unchecked, v findings.Vuln, l findings.Software, bases []string) string {
	read := readAs(l)
	switch u.Reason {
	case findings.UncheckedNoNVDData:
		if u.NVDPending {
			return "NVD has not published its data on it yet, so " + read + " cannot be compared with it"
		}
		return "NVD gives no affected products or versions for it, so " + read + " cannot be compared with it"
	case findings.UncheckedNoNVDVersions:
		var exact []string
		ranges := false
		for _, af := range v.Affected {
			if !namesLine(af, bases) {
				continue
			}
			if !af.Range.IsZero() {
				ranges = true
				continue
			}
			if f := strings.Split(af.CPE, ":"); len(f) > 5 && f[5] != "*" && f[5] != "-" && f[5] != "" && !slices.Contains(exact, f[5]) {
				exact = append(exact, f[5])
			}
		}
		if len(exact) > 0 && !ranges {
			what := "the exact release " + exact[0]
			if len(exact) > 1 {
				if len(exact) > 6 {
					exact = append(exact[:6], "…")
				}
				what = "the exact releases " + strings.Join(exact, ", ")
			}
			return "NVD lists only " + what + " as affected and no release with the fix, so " + read + " is neither listed nor proved safe"
		}
		return "NVD names the product without versions that decide " + read
	case findings.UncheckedNotNamed:
		return "NVD's list for it names other products than " + l.Display
	case findings.UncheckedNotComparable:
		return read + " does not compare with the versions NVD lists for it"
	case findings.UncheckedPlatformUnknown:
		return "it affects some platforms or builds only, and nothing read on the port says which this is"
	case findings.UncheckedPackageUnknown:
		return "the distribution's package release decides it, and the port does not show it"
	case findings.UncheckedNoVersion:
		return "no version of " + l.Display + " was read"
	}
	return "nothing in the CVE's data decides whether " + read + " is affected"
}

// Exploited is exposure's ExploitedLookup: the CVE ids among cves that today's list carries, with their name, date and
// ransomware flag (the CVEs Retire.js names for a JavaScript library ZAP saw on a page, and those Greenbone names).
func (m exposureMatcher) Exploited(ctx context.Context, cves []string) (map[string]exposure.KEVEntry, error) {
	vulns, err := m.vulns(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]exposure.KEVEntry{}
	for _, v := range vulns {
		if slices.Contains(cves, v.CVE) {
			row := exposure.VulnRow{CVE: v.CVE}
			kevRow(&row, v)
			out[v.CVE] = exposure.KEVEntry{Name: row.Name, DateAdded: row.DateAdded, Ransomware: row.Ransomware}
		}
	}
	return out, nil
}

// kevRow fills the name, ransomware flag and date CISA listed it of a row from its list entry.
func kevRow(row *exposure.VulnRow, v findings.Vuln) {
	row.Name, row.Ransomware = v.Name, v.Ransomware
	if !v.DateAdded.IsZero() {
		d := v.DateAdded.Format(time.DateOnly)
		row.DateAdded = &d
	}
}

// kevKeysByCPE maps "part:vendor:product" of every CPE an NVD configuration of a KEV entry names to the KEV keys of those entries.
func kevKeysByCPE(vulns []findings.Vuln) map[string][]string {
	out := map[string][]string{}
	for _, v := range vulns {
		key := productid.Key(v.Vendor, v.Product)
		for _, a := range v.Affected {
			base := cpeBase(a.CPE)
			if base == "" {
				continue
			}
			if l := out[base]; len(l) == 0 || l[len(l)-1] != key {
				out[base] = append(l, key)
			}
		}
	}
	return out
}

// cpeBase is "part:vendor:product" of a CPE 2.3 string ("cpe:2.3:a:apache:http_server:2.4.49:…" -> "a:apache:http_server").
func cpeBase(cpe string) string {
	f := strings.SplitN(cpe, ":", 6)
	if len(f) < 5 || f[0] != "cpe" || f[1] != "2.3" {
		return ""
	}
	return f[2] + ":" + f[3] + ":" + f[4]
}

// cpe23 turns the CPE 2.2 URI nmap prints ("cpe:/a:apache:http_server:2.4.49") into a CPE 2.3 string with the other attributes
// "*". Only plain URIs are taken (letters, digits, '.', '_', '-'); a percent-encoded or packed one gives "" (not compared). A full
// CPE 2.3 string (exposure's WordPress components: "cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:<sw_edition>:wordpress:*:*") is
// taken as it is under the same rule: its 11 attributes each "*" or plain, never quoted characters or wildcards inside a value.
func cpe23(uri string) string {
	plain := func(v string) bool {
		for _, r := range v {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
				return false
			}
		}
		return true
	}
	attrs := []string{"*", "*", "*", "*", "*", "*", "*", "*", "*", "*", "*"}
	if rest, ok := strings.CutPrefix(strings.ToLower(uri), "cpe:2.3:"); ok {
		f := strings.Split(rest, ":")
		if len(f) != len(attrs) {
			return ""
		}
		for i, v := range f {
			if v == "" || v != "*" && !plain(v) {
				return ""
			}
			attrs[i] = v
		}
		if attrs[1] == "-" || attrs[2] == "-" {
			return ""
		}
	} else {
		rest, ok := strings.CutPrefix(strings.ToLower(uri), "cpe:/")
		if !ok {
			return ""
		}
		f := strings.Split(rest, ":")
		if len(f) < 3 || len(f) > 7 {
			return ""
		}
		for i, v := range f {
			if !plain(v) {
				return ""
			}
			if v != "" {
				attrs[i] = v
			}
		}
	}
	if (attrs[0] != "a" && attrs[0] != "o" && attrs[0] != "h") || attrs[1] == "*" || attrs[2] == "*" {
		return ""
	}
	return "cpe:2.3:" + strings.Join(attrs, ":")
}

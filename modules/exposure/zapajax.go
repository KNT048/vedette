package exposure

import (
	"fmt"
	"net/netip"
)

// ZAP's AJAX spider in the active web scan (INV-24a): the scanner asks for it on an active page whose spider posts forms (the
// disruptive rules with the data-change checks) and that is not gentle (ScanTarget.WebAjax); the host runs it right after the regular
// spider when the box has the memory, so the links and requests a page's scripts build (a single-page application) are attacked too.
// What became of it is WebScan.Ajax, the values below.
const (
	AjaxRan    = "ran"     // it ran: the page's reports include the pages it found
	AjaxMemory = "memory"  // not run: the box had too little memory available right before the run
	AjaxNoURLs = "no_urls" // it found nothing: its browser did not load the page
)

// WebForms says the active web scan's spider posts forms on a page of t: the disruptive rules with the data-change checks, as the
// host's own rule (its no_change setting off).
func (m ScanMode) WebForms() bool { m = m.norm(); return m.WebActive && m.Change }

// WebAjax says an active page of t asks for ZAP's AJAX spider: only when its spider posts forms (the browser clicks buttons and types
// into fields, which only the data-change checks cover; with links only it found nothing more to attack, while a link's script can
// still change data) and never at the gentle speed (a browser's burst of requests is not gentle).
func (t ScanTarget) WebAjax() bool { return t.Mode.WebForms() && !t.Gentle }

// The lines of the AJAX spider and of the pages the active scan leaves alone.
const (
	// notAjaxMemory is a page attacked without the AJAX spider because the box lacked the memory, with what the host read and the
	// least it runs the AJAX spider with: what only it reaches was not looked at, so an alert it found earlier stays open.
	notAjaxMemory = "%s: the active web scan ran without ZAP's AJAX spider: %d of %d MiB of memory free; it needs %d MiB free on a box of at least " +
		"%d MiB. Alerts only the AJAX spider can reach stay open until a scan runs it."
	notAjaxMemoryUnread = "%s: the active web scan ran without ZAP's AJAX spider: the box's memory could not be read. Alerts only the AJAX spider " +
		"can reach stay open until a scan runs it."
	notAjaxNoURLs = "%s: the active web scan ran without ZAP's AJAX spider: its browser did not load the site. Alerts only the AJAX spider " +
		"can reach stay open until a scan runs it."
	// notActiveConsole is a page that is the admin console of a product at the root of its port (content/adminpages, admin and
	// danger): an attack request there acts on what the console manages (a database, a firewall, a server), so only its passive
	// scan runs.
	notActiveConsole = "%s: Active web scan (ZAP) is not run on an admin console (%s): an attack request there acts on what the console " +
		"manages. Its passive web scan still runs."
	// notActiveRootUnread is a page whose root this scan did not read (no page request answered on its port, and no title, Server header
	// or redirect read there): whether it is an admin console is not known, so only its passive scan runs.
	notActiveRootUnread = "%s: Active web scan (ZAP) did not run: this scan did not read the page's root (/), so whether it is an admin console " +
		"is not known. Its passive web scan still runs."
)

// ajaxLine is the "Not checked" line of a page whose active scan ran without the AJAX spider, "" when it ran or was not asked.
func ajaxLine(page string, res WebScan) string {
	switch {
	case res.Ajax == AjaxMemory && res.AjaxMinAvailableMB > 0:
		return clipText(fmt.Sprintf(notAjaxMemory, page, res.MemAvailableMB, res.MemTotalMB, res.AjaxMinAvailableMB, res.AjaxMinTotalMB), maxLineText)
	case res.Ajax == AjaxMemory:
		return clipText(fmt.Sprintf(notAjaxMemoryUnread, page), maxLineText)
	case res.Ajax == AjaxNoURLs:
		return clipText(fmt.Sprintf(notAjaxNoURLs, page), maxLineText)
	}
	return ""
}

// activeBlock is the "Not checked" line of a page the active web scan never attacks, "" for one it may: an admin console at the
// root of its port, or a page whose root this scan did not read, so that is not known (webConsole). The page's passive scan runs.
func activeBlock(c Content, page WebPage) string {
	product, read := webConsole(c, page)
	switch {
	case product != "":
		return clipText(fmt.Sprintf(notActiveConsole, page.URL, product), maxLineText)
	case !read:
		return clipText(fmt.Sprintf(notActiveRootUnread, page.URL), maxLineText)
	}
	return ""
}

// webConsole is the product whose admin console page answers at the root of the page's site (an admin page that is dangerous to
// expose, content/adminpages: a database or server console, a firewall, a router, a NAS), "" when none, and whether this scan read
// that root at all.
//
//   - The surface scan's admin rows of risk danger (its GET of /): for a page by name only the row of that same site (another name
//     behind the same address and port, a reverse proxy's other site, is another page); for a page by address, every row of that
//     address and port.
//   - What this scan read on the port (its title, Server header, redirect, certificate, the product service identification named),
//     which is read by address: only when the address and port serve one name, this page's (an IP target's page; a name no other
//     name of the scan shares the address with), since it says nothing of the other sites behind it.
//
// read is false when no page request of this scan answered on the port and nothing of its root was read there (a port only service
// identification named http, or one kept from an earlier scan).
func webConsole(c Content, page WebPage) (product string, read bool) {
	ip := page.IP.Unmap()
	byName := page.Host != ip.String()
	for _, a := range c.AdminPanels {
		if a.Risk != "danger" {
			continue
		}
		if byName && siteOf(a.URL) == siteOf(page.URL) || !byName && a.Port == page.Port && ipKey(a.IP) == ip.String() {
			return a.Product, true
		}
	}
	svc := servicesByPort(c.Services)
	for _, p := range c.Ports {
		if p.Port != page.Port || ipKey(p.IP) != ip.String() || p.LastSeen != "" { // a port kept from an earlier scan: its root was not read now
			continue
		}
		read = read || rootRead(p)
		if !byName || namesOn(c, ip) <= 1 {
			if a := applianceOf(p, svc[portKey(p.IP, p.Port)]); a != nil && a.fp.Admin && a.fp.Danger {
				return a.fp.Product, true
			}
		}
	}
	return "", read
}

// rootRead says this scan read the root of port p: the surface scan's page request answered, or a title, Server header, redirect or
// product of the page was read there (answeredHTTP without the port that only service identification named).
func rootRead(p PortRow) bool {
	return p.HTTP || p.Title != "" || p.Server != "" || p.Location != "" || p.Product != "" && serviceFamily(p.Service) == "http"
}

// namesOn is how many names of the scan point at address ip.
func namesOn(c Content, ip netip.Addr) int {
	n := 0
	for _, h := range c.Hosts {
		for _, a := range hostIPs(h) {
			if ipKey(a) == ip.String() {
				n++
				break
			}
		}
	}
	return n
}

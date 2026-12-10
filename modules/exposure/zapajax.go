package exposure

import "fmt"

// ZAP's AJAX spider in the active web scan (INV-24a): the scanner asks for it on every active page; the host runs it right after the
// regular spider when the box has the memory, so the links and requests a page's scripts build (a single-page application) are
// attacked too. What became of it is WebScan.Ajax, the values below.
const (
	AjaxRan    = "ran"     // it ran: the page's reports include the pages it found
	AjaxMemory = "memory"  // not run: the box had too little memory available right before the run
	AjaxNoURLs = "no_urls" // it found nothing: its browser did not load the page
)

// The lines of the AJAX spider and of the consoles the active scan leaves alone.
const (
	// notAjaxMemory is a page attacked without the AJAX spider because the box lacked the memory: what it alone can reach was not
	// looked at, so an alert it found earlier stays open.
	notAjaxMemory = "%s: the active web scan ran without ZAP's AJAX spider: the box had %d MiB of memory available, and it needs 3.5 GiB " +
		"on a box of at least 6.5 GiB. Alerts only the AJAX spider can reach stay open until a scan runs it."
	notAjaxNoURLs = "%s: the active web scan ran without ZAP's AJAX spider: its browser did not load the site. Alerts only the AJAX spider " +
		"can reach stay open until a scan runs it."
	// notActiveConsole is a page that is the admin console of a product at the root of its port (content/adminpages, admin and
	// danger): an attack request there acts on what the console manages (a database, a firewall, a server), so only its passive
	// scan runs.
	notActiveConsole = "%s: Active web scan (ZAP) is not run on an admin console (%s): an attack request there acts on what the console " +
		"manages. Its passive web scan still runs."
)

// ajaxLine is the "Not checked" line of a page whose active scan ran without the AJAX spider, "" when it ran or was not asked.
func ajaxLine(page string, res WebScan) string {
	switch res.Ajax {
	case AjaxMemory:
		return clipText(fmt.Sprintf(notAjaxMemory, page, res.MemAvailableMB), maxLineText)
	case AjaxNoURLs:
		return clipText(fmt.Sprintf(notAjaxNoURLs, page), maxLineText)
	}
	return ""
}

// webConsole is the product whose admin console page answers at the root of the page's port (an admin page that is dangerous to
// expose, content/adminpages: a database or server console, a firewall, a router, a NAS), "" when none: what the surface scan's
// GET of / named, or what the deep scan's scripts read on the port (its title, Server header, redirect, certificate, product). The
// port's every name counts: a console on one name of a shared address and port keeps the active scan off the others too.
func webConsole(c Content, page WebPage) string {
	ip := page.IP.Unmap().String()
	for _, a := range c.AdminPanels {
		if a.Risk == "danger" && a.Port == page.Port && ipKey(a.IP) == ip {
			return a.Product
		}
	}
	svc := servicesByPort(c.Services)
	for _, p := range c.Ports {
		if p.Port != page.Port || ipKey(p.IP) != ip || p.LastSeen != "" { // a port kept from an earlier scan: its page was not read now
			continue
		}
		if a := applianceOf(p, svc[portKey(p.IP, p.Port)]); a != nil && a.fp.Admin && a.fp.Danger {
			return a.fp.Product
		}
	}
	return ""
}

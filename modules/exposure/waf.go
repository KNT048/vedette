package exposure

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// A web application firewall or bot protection in front of a site can answer the box itself with a block or challenge page instead
// of dropping it (INV-48). The runner's check by name already read GET / of each page and says which answers were such a page
// (Content.Blocked, from modules/scan/surface's markers): the web engines would scan that page, not the site, so they skip those
// pages (ZAP) or do not take what they found nothing of there as fixed (the templates), their steps end partly done, and the scan says
// once what to allow. Nothing more is sent to find out.

// BlockedPage is one page whose GET / got a firewall's block or challenge page: its URL, the name (or IP) and address asked, the status
// and the firewall's name.
type BlockedPage struct {
	URL    string
	Host   string
	IP     string
	Port   int
	Status int
	WAF    string
}

// maxBlocked bounds the blocked pages one scan keeps (the runner reads at most 2 pages a name).
const maxBlocked = 600

// PageRead is a page the surface scan read (Content.PagesRead): its URL as the runner asked it and the address it asked it at.
type PageRead struct {
	URL string
	IP  string
}

// sanitizePagesRead keeps the reads of a web URL at an address, at most maxBlocked (as many as the runner can read), keyed as
// scanCoverage compares them: pageKey of the URL and the address.
func sanitizePagesRead(in []PageRead) []PageRead {
	var out []PageRead
	for _, r := range in {
		k, ok := pageKey(r.URL)
		ip, err := netip.ParseAddr(r.IP)
		if !ok || err != nil || len(r.URL) > maxWebURL || len(out) >= maxBlocked {
			continue
		}
		out = append(out, PageRead{URL: k, IP: ip.Unmap().String()})
	}
	return out
}

// sanitizeBlocked keeps the blocked pages that are well formed (INV-10): an address that parses, a TCP port, a URL and a firewall name
// of bounded plain text.
func sanitizeBlocked(in []BlockedPage) []BlockedPage {
	var out []BlockedPage
	for _, b := range in {
		ip, err := netip.ParseAddr(b.IP)
		if err != nil || b.Port < 1 || b.Port > 65535 || len(out) >= maxBlocked || b.URL == "" || len(b.URL) > maxWebURL ||
			b.WAF == "" || len(b.WAF) > 40 || strings.ContainsAny(b.URL+b.WAF+b.Host, "<>\"\n\r") {
			continue
		}
		b.IP = ip.Unmap().String()
		out = append(out, b)
	}
	return out
}

// pageBlocked says a firewall answered the box with its block page on page's name (or IP) and port, at whichever address of the name
// the check by name went to: the firewall in front of a name fronts each of its addresses.
func pageBlocked(c Content, p WebPage) bool {
	return slices.ContainsFunc(c.Blocked, func(b BlockedPage) bool { return strings.EqualFold(b.Host, p.Host) && b.Port == p.Port })
}

// blockedAt says a firewall answered the box with its block page on ip:port, under any name.
// A blocked page of a name counts for every address the name resolves to (its host row): the check by name reads one address of a
// name, and the same firewall answers on the others, so their templates would read its page too.
func blockedAt(c Content, ip string, port int) bool {
	ip = ipKey(ip)
	return slices.ContainsFunc(c.Blocked, func(b BlockedPage) bool {
		if b.Port != port {
			return false
		}
		if b.IP == ip {
			return true
		}
		return b.Host != "" && slices.ContainsFunc(c.Hosts, func(h HostRow) bool {
			return h.Name == b.Host && (ipKey(h.IP) == ip || slices.ContainsFunc(h.IPs, func(a HostIP) bool { return ipKey(a.IP) == ip }))
		})
	})
}

// wafLine is the one "Not checked" line (kind web) of the pages a firewall answered with its block or challenge page: which, which
// firewall, and what to allow; "" when there is none.
func wafLine(blocked []BlockedPage, boxIP string) string {
	if len(blocked) == 0 {
		return ""
	}
	var urls, wafs []string
	for _, b := range blocked {
		if !slices.Contains(urls, b.URL) {
			urls = append(urls, b.URL)
		}
		if !slices.Contains(wafs, b.WAF) {
			wafs = append(wafs, b.WAF)
		}
	}
	them := "them"
	if len(urls) == 1 {
		them = "it"
	}
	ip := "this box's public IP"
	if boxIP != "" {
		ip += " " + boxIP
	}
	when := "during deep scans"
	return fmt.Sprintf("Web checks: %s answered this box with a block or challenge page of %s (HTTP %d), not the site, so the web checks did not test %s. Allow %s in %s %s.",
		joinAnd(urls, 2), joinAnd(wafs, 2), blocked[0].Status, them, ip, joinAnd(wafs, 2), when)
}

// noteBlocked says once, right after the runner, which pages a firewall answered with its block page (Content.wafWhy): the web steps
// and the templates read it.
func (s *Service) noteBlocked(ctx context.Context, c Content) Content {
	c.Blocked = sanitizeBlocked(c.Blocked)
	if len(c.Blocked) == 0 {
		return c
	}
	c.wafWhy = clipText(wafLine(c.Blocked, s.boxPublicIP(ctx)), maxLineText)
	c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: c.wafWhy})
	return c
}

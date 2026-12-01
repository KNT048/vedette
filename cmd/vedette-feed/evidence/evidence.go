// Package evidence holds the checks the shared research feed applies to a cited page before it accepts what the page is quoted
// for: reading the page with the box's own guarded page reader, finding the quote on it with the box's own quote check, whether
// the page names the CVE, whether a receiving box can re-read it, whether it is on the vendor's own domain, and the CVE record
// those rules read (fetched from the CVE Program's public repository and kept as a digest).
//
// The feed's aggregator (cmd/vedette-feed) uses it, and so can a maintainer's tool that prepares items for the feed: an item
// checked with these functions passes the aggregator's checks the same way. Every input is untrusted text from the Internet.
package evidence

import (
	"cmp"
	"context"
	"regexp"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/modules/ai"
)

// Page is one page as it was read: OK with its text, or a note saying why it was not read.
type Page struct {
	OK   bool
	Text string
	Note string
}

// ReadFunc reads one page. A test replaces the network with its own function.
type ReadFunc func(ctx context.Context, url string) Page

// NewReader is the box's own page reader: HTTPS on port 443 to public addresses only (checked when the name is resolved and again
// on every connection and redirect), at most 3 redirects, 2 MiB and 20 s a page, the text as a box reads it. It keeps no cache.
func NewReader() ReadFunc { return ReaderOn(ai.PageNetwork{}) }

// ReaderOn is the box's page reader on the network n (a test points it at a local server; the address guard still runs).
func ReaderOn(n ai.PageNetwork) ReadFunc {
	r := ai.NewPageReader(n)
	return func(ctx context.Context, url string) Page {
		p := r.Read(ctx, url)
		return Page{OK: p.Status == "ok", Text: p.Text, Note: cmp.Or(p.Note, "the page could not be read")}
	}
}

// QuoteOnPage says whether quote is on a page's text as a box's live quote check finds it: folded the same way (markup, entities,
// typographic quotes, spaces and letter case), whole and inside one line of the text, never a quote under 12 characters once folded.
func QuoteOnPage(quote, text string) bool { return ai.QuoteOnPage(quote, text) }

// NamesCVE says whether a page's text names cve as a whole id (not as the start of a longer one).
func NamesCVE(text, cve string) bool {
	return regexp.MustCompile(`(?i)(?:^|[^0-9A-Za-z-])` + regexp.QuoteMeta(cve) + `(?:$|[^0-9])`).MatchString(text)
}

// QuoteInRecord says whether quote is in the record's text (CNA or ADP containers), and whether it is in the CNA's own text.
func (r *Record) QuoteInRecord(quote string) (found, inCNA bool) {
	if r == nil {
		return false, false
	}
	inCNA = QuoteOnPage(quote, r.cnaText)
	return inCNA || QuoteOnPage(quote, r.adpText), inCNA
}

// CNA is the short name of the record's CNA.
func (r *Record) CNA() string { return r.cna }

// CNAText is the text of the CNA container: each description, solution and workaround one line.
func (r *Record) CNAText() string { return r.cnaText }

// ADPText is the text of the ADP containers, as CNAText.
func (r *Record) ADPText() string { return r.adpText }

// References is the CNA's references (at most 500).
func (r *Record) References() []string { return append([]string(nil), r.refs...) }

// VendorNamed says the page u is on the registrable domain (ICANN suffixes) named like the CPE vendor.
func VendorNamed(u, cpe string) bool {
	dom := ICANNDomain(HostOf(u))
	v := productid.Norm(cpeVendor(cpe))
	return dom != "" && v != "" && productid.Norm(domainName(dom)) == v
}

// Slot is the registrable domain of an address under the ICANN suffixes (so every subdomain of a hosting service, and every
// subdomain of one sender's domain, shares one slot), else its host: the unit a polite reader spaces its requests by.
func Slot(u string) string {
	h := HostOf(u)
	return cmp.Or(ICANNDomain(h), h)
}

package ai

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"

	"github.com/knt048/vedette/core/outproxy"
)

// PageReader is the box's reader of public pages (refFetcher: HTTPS on port 443 to public addresses only, checked when the name is
// resolved and again on every connection and redirect, at most 3 redirects, 2 MiB and 20 s a page, the page's text as core/pagetext
// reads it) for a program outside the box's services: the shared research feed's aggregator (cmd/vedette-feed) reads a cited page
// exactly as a box reads it, so a quote it checks is checked on the same text.
type PageReader struct{ f *refFetcher }

// PageNetwork is how a PageReader reaches the network. The zero value is the box's own: the system resolver, the guarded dialer and
// the system's trust roots. A test points it at a local server: the address guard still runs on every address Resolve returns.
type PageNetwork struct {
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Connect func(ctx context.Context, network, addr string) (net.Conn, error)
	RootCAs *x509.CertPool
}

// NewPageReader is a page reader on n. It keeps no cache: the caller keeps what it needs.
func NewPageReader(n PageNetwork) *PageReader {
	resolve := n.Resolve
	if resolve == nil {
		resolve = systemResolve
	}
	var connect dialFunc
	if n.Connect != nil {
		connect = n.Connect
	}
	f := newRefFetcher(resolve, connect, nil)
	if n.RootCAs != nil {
		f.client.Transport.(*outproxy.Transport).Direct().TLSClientConfig = &tls.Config{RootCAs: n.RootCAs, MinVersion: tls.VersionTLS12}
	}
	return &PageReader{f: f}
}

// Read fetches one page. Status "ok" with Text when it was read; otherwise Note says why not (an address the guard refuses, a
// redirect it does not follow, a status, a page over 2 MiB, a page with no advisory text).
func (r *PageReader) Read(ctx context.Context, url string) RefPage { return r.f.one(ctx, url) }

// QuoteOnPage says whether quote is on a page's text as the box's live quote check finds it (checkQuote on its own fetch of the
// cited page): folded the same way (markup, entities, typographic quotes, Markdown marks, spaces and letter case), whole, inside one
// line of the text, a quote with something like a markup tag only where the text has that tag too, and never a quote under 12
// characters once folded.
func QuoteOnPage(quote, text string) bool {
	q, ok := foldedQuote(quote)
	if !ok {
		return false
	}
	_, found := quoteIn(q, []string{text}, true)
	return found
}

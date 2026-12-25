package logs

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Every announcement carries a link to the lines it is about: the Logs page with its view, source, range and search in the URL.
const (
	logsPage = "/logs"
	badView  = logsPage + "?view=bad"
	// maxLink is the longest link; maxLinkSearch the most characters a search of the page takes (GET /logs/events cuts there);
	// minSearchPiece the shortest piece of a signature worth searching for.
	maxLink        = 300
	maxLinkSearch  = 200
	minSearchPiece = 6
)

// withSearch adds the search to the parameters of a link. The text comes from a log: it is only ever a value of the query. A link
// that would be too long goes without the search.
func withSearch(params url.Values, key, text string) string {
	bare := logsPage + "?" + params.Encode()
	if r := []rune(text); len(r) > maxLinkSearch {
		text = string(r[:maxLinkSearch]) // the search is a substring: the beginning still finds the lines
	}
	if text != "" {
		params.Set(key, text)
		if full := logsPage + "?" + params.Encode(); len(full) <= maxLink {
			return full
		}
	}
	if len(bare) <= maxLink {
		return bare
	}
	return logsPage
}

// badLink opens the connections to listed destinations, searched for one of them.
func badLink(dest string) string { return withSearch(url.Values{"view": {"bad"}}, "bad.q", dest) }

// sourceLink opens the stored lines of a source over the longest range the page takes (an incident is often read a day later), searched
// for text. A source that does not save its lines has none to open: the link is the Logs page.
func (s *Service) sourceLink(ctx context.Context, source, text string) string {
	pol, err := s.policies(ctx)
	if err != nil || !pol[source].SaveLines {
		return logsPage
	}
	return withSearch(url.Values{"view": {"events"}, "events.source": {source}, "events.window": {"7d"}}, "events.q", text)
}

// placeholders are what the miner puts for the parts of a line that vary (<n>, <ip>, <name>, …).
var placeholders = regexp.MustCompile(`<[a-z]+>`)

// searchPiece is the longest piece of a signature between placeholders that the sample line holds as it is, "" when there is none worth
// searching for.
func searchPiece(signature, sample string) string {
	best := ""
	for _, p := range placeholders.Split(signature, -1) {
		p = strings.TrimSpace(p)
		if n := utf8.RuneCountInString(p); n >= minSearchPiece && n > utf8.RuneCountInString(best) && strings.Contains(sample, p) {
			best = p
		}
	}
	return best
}

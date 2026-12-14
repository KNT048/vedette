package exposure

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What a ZAP run's link guard did (WebScan.Guard; the host's api.ZapGuard*). Every web pass runs it: on each HTML page the spiders
// read, it keeps ZAP from requesting the links and forms whose label or address says they delete, reset or sign out, and any URL
// with an address word (GuardURLWords). Until it has passed its own test the run requests nothing past the page (armed); an error in
// it, ZAP stopping it, or more such links than it keeps, ends it (error, overflow); a guard that never armed left the run to the
// page's first requests (failed); armed, but some URLs it left out could not be named (incomplete). On a page whose guard is not
// armed the run closes nothing. "" is a host older than the guard.
const (
	GuardArmed      = "armed"
	GuardFailed     = "failed"
	GuardError      = "error"
	GuardOverflow   = "overflow"
	GuardIncomplete = "incomplete"
)

// GuardURLWords are the host's address words (api.ZapGuardURLWords, compared by test): a run whose guard ran requested no URL whose
// path has one, so an issue seen at such a path was not looked at again.
var GuardURLWords = []string{
	"delete", "remove", "reset", "drop", "destroy", "purge", "erase", "wipe", "truncate", "uninstall", "reboot", "shutdown",
	"logout", "logoff", "signout",
}

// WebGuardSkip is a URL of the page's origin that a run's link guard kept ZAP from requesting (WebScan.GuardSkipped): Path is its
// escaped path with "?" and its query when it has one, Word the guard's word its label or address has. Partial: the root or the
// scanned page, still scanned; only a destructive form's submission to it was blocked, so only what an attack found there stays.
type WebGuardSkip struct {
	Path    string
	Word    string
	Partial bool
}

// The limits of what core keeps of a run's guard (the host's own).
const (
	maxGuardSkips   = 200
	maxGuardPathLen = 300
)

var guardPathRE = regexp.MustCompile(`^/[A-Za-z0-9\-._~%!&',;=:@/?+]*$`)

// sanitizeGuardSkips keeps the skips a host may name (GuardSkipped is the host's, read from a file the ZAP container wrote): a path of
// the allowed characters within the limit, a word of letters and spaces, each path once, at most maxGuardSkips.
func sanitizeGuardSkips(in []WebGuardSkip) []WebGuardSkip {
	var out []WebGuardSkip
	for _, s := range in {
		if len(out) >= maxGuardSkips {
			break
		}
		if len(s.Path) > maxGuardPathLen || !guardPathRE.MatchString(s.Path) || !guardWordRE.MatchString(s.Word) ||
			slices.ContainsFunc(out, func(o WebGuardSkip) bool { return o.Path == s.Path }) {
			continue
		}
		out = append(out, s)
	}
	return out
}

var guardWordRE = regexp.MustCompile(`^[\p{L} ]{1,20}$`)

// addGuard records what the link guard of a pass on page did: the site's run had the guard ("<site>"), the URLs it left out
// ("<site>\t<path>\t<word>", and "\tform" for a partial skip, each once), and a page whose guard did not keep working ("<site>"), where the run closes nothing and its
// line says why.
func (c *Content) addGuard(page string, guard string, skipped []WebGuardSkip) {
	if guard == "" {
		return // a host older than the guard
	}
	site := siteOf(page)
	if !slices.Contains(c.WebGuardSites, site) {
		c.WebGuardSites = append(c.WebGuardSites, site)
	}
	for _, s := range sanitizeGuardSkips(skipped) {
		k := site + "\t" + s.Path + "\t" + s.Word
		if s.Partial {
			k += "\tform"
		}
		if !slices.Contains(c.WebGuardSkips, k) {
			c.WebGuardSkips = append(c.WebGuardSkips, k)
		}
	}
	if guard != GuardArmed && !slices.Contains(c.WebGuardFailed, site) {
		c.WebGuardFailed = append(c.WebGuardFailed, site)
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page+": "+notGuard(guard), maxLineText)})
	}
}

// notGuard is the line of a page whose link guard did not keep working.
func notGuard(guard string) string {
	switch guard {
	case GuardOverflow:
		return "The web scan stopped on this page: more of its links look like they delete, reset or sign out than it can leave out. " +
			"Nothing found there before was closed."
	case GuardError:
		return "The web scan's check of links that delete, reset or sign out failed on this page, so it was stopped. " +
			"Nothing found there before was closed."
	case GuardIncomplete:
		return "The web scan left out links on this page that look like they delete, reset or sign out, more than it can list. " +
			"Nothing found there before was closed."
	default:
		return "The web scan did not run on this page: its check of links that delete, reset or sign out did not start, so it sent " +
			"nothing past the page itself. Nothing found there before was closed."
	}
}

// guardSkipsBySite are the guard's skips of a run by site.
func guardSkipsBySite(list []string) map[string][]WebGuardSkip {
	out := map[string][]WebGuardSkip{}
	for _, k := range list {
		f := strings.Split(k, "\t")
		if len(f) == 3 || len(f) == 4 && f[3] == "form" {
			out[f[0]] = append(out[f[0]], WebGuardSkip{Path: f[1], Word: f[2], Partial: len(f) == 4})
		}
	}
	return out
}

// underGuardSkip says one of urls (an issue's evidence: scheme, host and path, the path cut at its first ';') is at a URL the guard
// left out: its path is the skip's path in any case (a skip with a query too: the host drops one whose path ZAP requested all the
// same, so this one's path was never requested). A partial skip counts only for an issue an attack found (attack): the page itself
// was read again.
func underGuardSkip(urls []string, skips []WebGuardSkip, attack bool) bool {
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		path := guardPath(u.EscapedPath())
		if slices.ContainsFunc(skips, func(s WebGuardSkip) bool {
			if s.Partial && !attack {
				return false
			}
			sp, _, _ := strings.Cut(s.Path, "?")
			return strings.EqualFold(path, guardPath(sp))
		}) {
			return true
		}
	}
	return false
}

// guardPath is an escaped path as an issue keeps it: up to its first ';', "/" when empty.
func guardPath(p string) string {
	p, _, _ = strings.Cut(p, ";")
	if p == "" {
		return "/"
	}
	return p
}

// underGuardWord says one of urls has an address word of the guard in its path (as the host's plan and guard read it: a whole word
// in any case, the two-word spellings joined), a path no pass with the guard requested.
func underGuardWord(urls []string) bool {
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		p, err := url.PathUnescape(u.EscapedPath())
		if err != nil {
			p = u.EscapedPath()
		}
		n := " " + strings.Join(strings.FieldsFunc(strings.ToLower(p), func(r rune) bool { return r < 'a' || r > 'z' }), " ") + " "
		n = strings.NewReplacer(" log out ", " logout ", " log off ", " logoff ", " sign out ", " signout ", " shut down ", " shutdown ").Replace(n)
		if slices.ContainsFunc(GuardURLWords, func(w string) bool { return strings.Contains(n, " "+w+" ") }) {
			return true
		}
	}
	return false
}

// opaqueSegment is a path segment that may be a token (a long run of letters, digits, - and _): the line never shows one.
var opaqueSegment = regexp.MustCompile(`^[A-Za-z0-9_\-]{24,}$|^[A-Fa-f0-9]{16,}$`)

// guardLine is the run's one line of the links its web scan left out: how many, and at most three of their paths (no query, no
// segment that may be a token), after every other line.
func guardLine(c Content) Content {
	var paths []string
	for _, k := range c.WebGuardSkips {
		f := strings.Split(k, "\t")
		if len(f) != 3 { // a partial skip: the page was scanned, no link of it left out
			continue
		}
		p, _, hasQuery := strings.Cut(f[1], "?")
		segs := strings.Split(p, "/")
		for i, s := range segs {
			if opaqueSegment.MatchString(s) {
				segs[i] = "…"
			}
		}
		p = strings.Join(segs, "/")
		if hasQuery {
			p += "?…"
		}
		if !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return c
	}
	n := strconv.Itoa(len(paths))
	text := "The web scan left out " + n + " links that look like they delete, reset or sign out"
	if len(paths) == 1 {
		text = "The web scan left out a link that looks like it deletes, resets or signs out"
	}
	text += ", e.g. " + strings.Join(paths[:min(3, len(paths))], ", ") + "; issues found there before stay open."
	c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(text, maxLineText)})
	return c
}

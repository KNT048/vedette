package main

// bulletins-read: every saved bulletin page (bulletins_store.go) that names a CVE and has no reading of its current text by the
// current reader is read by code, with no network and no model, and the statements it states per CVE are saved as
// <id>.reading.json. A page whose text and reader are unchanged is not read again. The aggregate step still checks every statement
// on the page itself before it becomes a fact.
//
// The reader knows the shapes vendors write fixes in, not any one vendor. When it cannot tell which release fixes which CVE it
// states no fix: the CVE is then listed in the reading's note, which the release review shows, and a person reads the page.
//   - A notice (any source but a changelog): a fix phrase followed by a list of releases ("fixed in 7.24.2, 7.23.4 and 6.49.21",
//     "upgrade to RouterOS 6.49.18, 7.18, or a newer version", "v7 long-term - fixed, since 7.23.8", "The fix is included in:"
//     with one release per following line, "7.22.2 (stable)"); a label in brackets after a release is skipped, and so is a bracket
//     that names other releases. A phrase with a negation before it ("not fixed in", "no fix", "until"), a sentence that says there
//     is no fix yet, a list followed by "when available" or "will be", and a clause that names another component or product before
//     the phrase ("The Winbox app is fixed in 3.41", "Firmware upgrade to 7.9") or after the list ("7.9 of the mobile agent", "3.1
//     for macOS") give no fix. A release a sentence says did not fix ("the fix in 7.24.2 was incomplete", "7.5 does not fix it",
//     bypassed, regressed) is no fix of that sentence's CVEs, whatever else says so. An affected bound ("Who is affected:
//     versions before 7.21") is the fix only when the CVE has no fix phrase and the same sentence says the versions under it are
//     affected, with no negation and nothing such as "added" or "feature" between them; otherwise it is only the affected text
//     of the statement whose fixed release it names.
//   - Which CVE a release belongs to: in a sentence that names one CVE, that CVE; in a sentence that names several, the CVEs
//     between the previous fix phrase and this one ("CVE-A is fixed in 7.5 and CVE-B is fixed in 7.6"), and none for
//     "respectively"; in a sentence that names none, the line's CVE, else the page's, when the line or the page names exactly one.
//     Several CVEs with several releases and no pairing give no fix.
//   - A changelog (a release-changelog source): a bullet line that names CVEs is fixed in the release of the heading above it
//     ("What's new in 7.25.3 (2026-12-07):", "Release 7.18", "6.49.16 (2025-Jan-10)"), and in the page's own release when the page
//     has neither a heading nor a section; a section title ("Credits", or a line that is no bullet and ends with ":", such as
//     "Known issues in 7.18:") ends a heading's scope; a line that says "not", "revert", "incomplete", "affected", "open",
//     "known", "already" or "still" gives no fix.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// crReader is the reader a reading names: a change to what the reader reads changes it, so every page is read again once.
	crReader        = "vedette-feed code reader 3"
	brMaxStatements = 300
	crQuoteRunes    = 200
	crMaxNoted      = 10 // CVEs named in a note; the rest counted
)

// The statuses a reading's statement may have.
const (
	stAffected    = "affected"
	stFixed       = "fixed"
	stNotAffected = "not_affected"
	stNoFix       = "no_fix"
)

// pageReading is <id>.reading.json: the reader's statements for the page text whose SHA-256 it names. Tokens and usd are only in
// readings a model made before the reader was code; they are read and ignored.
type pageReading struct {
	SHA256     string          `json:"sha256"`
	Model      string          `json:"model"` // the reader (crReader)
	ReadAt     string          `json:"read_at"`
	Tokens     *readingTokens  `json:"tokens,omitempty"`
	USD        float64         `json:"usd,omitempty"`
	Note       string          `json:"note,omitempty"` // the CVEs the page names that the reader found no fixed release for
	Statements []readStatement `json:"statements"`
}

type readingTokens struct {
	Input  int64 `json:"input"`
	Output int64 `json:"output"`
}

// readStatement is one statement of a page: every field as the page writes it.
type readStatement struct {
	CVE      string `json:"cve"`
	Product  string `json:"product"`
	Affected string `json:"affected"`
	Fixed    string `json:"fixed"`
	Status   string `json:"status"`
	Quote    string `json:"quote"`
}

type readRun struct {
	dir string
	out io.Writer
	now func() time.Time
}

func runBulletinsRead(_ context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("bulletins-read", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sources := fs.String("sources", "", "a bulletin sources file (default: the copy built into the tool, content/catalog/bulletin-sources.json)")
	dir := fs.String("dir", "", "the directory of the saved pages")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *dir == "" {
		return errUsage
	}
	srcs, err := loadBulletinSources(*sources)
	if err != nil {
		return err
	}
	return (&readRun{dir: *dir, out: stdout, now: time.Now}).run(srcs)
}

// pageNamesCVE says a page's text names a CVE id at all: a page that names none has nothing to read.
var cveTokenRE = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,7}\b`)

func pageNamesCVE(text string) bool { return cveTokenRE.MatchString(text) }

func (r *readRun) run(srcs []bulletinSource) error {
	read, done, empty, statements, noted := 0, 0, 0, 0, 0
	var errs []string
	for _, s := range srcs {
		pages, perrs := savedPages(r.dir, s.ID)
		errs = append(errs, perrs...)
		for _, p := range pages {
			if !pageNamesCVE(p.text) {
				empty++
				continue
			}
			if rd, err := readReading(r.dir, p); err == nil && rd.SHA256 == p.meta.SHA256 && rd.Model == crReader {
				done++
				continue
			}
			rd := readPage(s, p)
			rd.SHA256 = p.meta.SHA256
			rd.ReadAt = r.now().UTC().Format(time.RFC3339)
			if err := saveReading(r.dir, p, rd); err != nil {
				return fmt.Errorf("bulletins-read: %s/%s: %w", s.ID, p.id, err)
			}
			read++
			statements += len(rd.Statements)
			if rd.Note != "" {
				noted++
				_, _ = fmt.Fprintf(r.out, "vedette-feed: bulletins-read: %s/%s: %s\n", s.ID, p.id, rd.Note)
			}
		}
	}
	for _, e := range errs {
		_, _ = fmt.Fprintln(r.out, "vedette-feed: bulletins-read: not read:", e)
	}
	_, _ = fmt.Fprintf(r.out, "vedette-feed: bulletins-read: %d pages read (%d statements, %d with a CVE it found no fix for); %d unchanged since their reading; %d name no CVE\n",
		read, statements, noted, done, empty)
	if len(errs) > 0 {
		return errors.New("bulletins-read: some saved pages do not read")
	}
	return nil
}

var (
	// crFixRE is a phrase a list of fixed releases follows.
	crFixRE = regexp.MustCompile(`(?i)\b(?:fixed,?\s+(?:in|since)|fix(?:es)?\s+(?:is|are)\s+(?:included|available)\s+in|patched\s+in|resolved\s+in|` +
		`addressed\s+in|upgrad(?:e|ing)\s+to|updat(?:e|ing)\s+to)\b`)
	// crBeforeRE is a phrase a list of first unaffected releases follows.
	crBeforeRE = regexp.MustCompile(`(?i)\b(?:before|prior\s+to|below|earlier\s+than|older\s+than)\b`)
	// crReleaseRE is a release at the start of a string: two or more dotted numbers, a pre-release written on to it ("7.21beta2").
	crReleaseRE = regexp.MustCompile(`^[vV]?([0-9]{1,6}(?:\.[0-9]{1,6}){1,3}(?:(?:alpha|beta|rc)[0-9]{1,3})?)`)
	crSepRE     = regexp.MustCompile(`(?i)^(?:,\s*(?:and|or)\b|,|/|&|and\b|or\b)`)
	crFillerRE  = regexp.MustCompile(`(?i)^(?:versions?|releases?|builds?)\b`)
	// crNegBeforeRE, in the words just before a fix phrase or bound, says the phrase does not state a fix ("not fixed in", "no
	// fix ... until").
	crNegBeforeRE = regexp.MustCompile(`(?i)\b(?:not|no|never|until|unless|yet|remains?|still|cannot|without)\b|n['’]t\b`)
	// crNoFixRE, anywhere in a sentence, says it states no fix.
	crNoFixRE = regexp.MustCompile(`(?i)\bnot\s+(?:yet\s+)?(?:been\s+)?(?:fixed|patched|resolved|addressed)\b|\bno\s+(?:fix|patch|fixed\s+release)\b|` +
		`\bunfixed\b|\bnot\s+yet\b|\b(?:when|once)\s+(?:a\s+fix\s+is\s+|it\s+is\s+|they\s+are\s+)?(?:available|released|ready)\b|\brespectively\b`)
	// crLaterRE, after a list of releases, says they are not out yet.
	crLaterRE = regexp.MustCompile(`(?i)\b(?:when|once)\s+(?:\w+\s+){0,3}(?:available|released|ready)\b|\bwill\s+be\b|\bplanned\b|\bupcoming\b|\bexpected\b|\bnot\s+yet\b`)
	// crAffectedRE before a bound says the versions under it are affected; crNegRE anywhere in its sentence says otherwise.
	crAffectedRE = regexp.MustCompile(`(?i)\b(?:affected|vulnerable|impacted|affecting|affects)\b`)
	crNegRE      = regexp.MustCompile(`(?i)\b(?:not|no|never|unaffected)\b|n['’]t\b`)
	// crBoundOffRE between "affected" and a bound says the bound is of something else ("the feature added in versions before 7.30").
	crBoundOffRE = regexp.MustCompile(`(?i)\b(?:added|introduced|since|features?|supports?|support|available)\b`)
	// crPartialRE says a fix did not fix: its releases are no fix ("the fix in 7.24.2 was incomplete", "7.5 does not fix it").
	crPartialRE = regexp.MustCompile(`(?i)\b(?:incomplete|insufficient|partial(?:ly)?|bypass(?:ed|es)?|regress(?:ed|ion|es)?|reintroduc\w*)\b|` +
		`\b(?:does|did|do)(?:\s+not|n['’]t)\s+(?:fully\s+|completely\s+)?(?:fix|address|resolve|mitigate|correct)\b`)
	// crAfterRE starts the words after a list of releases that may name what they are releases of ("of the mobile agent", "for macOS").
	crAfterRE = regexp.MustCompile(`(?i)^\s*(?:of|for|on|in)\s+([^.,;:()]{0,60})`)
	// crHeadingRE is a changelog's release heading: "What's new in", "Changes in", "Changelog for", "Release (notes for)", "Version"
	// and the release, or the release and a bracket that holds a date; an optional bracket and colon after it.
	crHeadingRE = regexp.MustCompile(`(?i)^(?:(?:what['’]?s\s+new\s+in|changes\s+in|changelog(?:\s+for)?|release(?:\s+notes)?(?:\s+for)?|version)\s+)?` +
		`v?([0-9]{1,6}(?:\.[0-9]{1,6}){1,3}(?:(?:alpha|beta|rc)[0-9]{1,3})?)\s*(\([^()]{0,60}\))?\s*:?$`)
	crHeadingBadRE = regexp.MustCompile(`(?i)\b(?:affected|vulnerable|impacted|not|from|through|up\s+to|fixed|before|prior)\b`)
	// crSectionRE is a changelog's section title that is no release heading ("Credits", "Known issues:").
	crSectionRE = regexp.MustCompile(`^[A-Za-z][A-Za-z '’&/-]{0,38}:?$`)
	crBulletRE  = regexp.MustCompile(`^(?:[*!+•-]\)?|[0-9]{1,3}[.)])\s`)
	// crLineNegRE on a changelog line says it does not fix the CVEs it names.
	crLineNegRE = regexp.MustCompile(`(?i)\b(?:not|revert(?:ed|s)?|incomplete|partial(?:ly)?|unfixed|affected|vulnerable|open|known|already|earlier|` +
		`still|pending|unresolved)\b|n['’]t\b`)
	crWordRE = regexp.MustCompile(`[A-Za-z][A-Za-z0-9'’]*`)
)

// crComponents are words that name a part other than the product itself: a release after them in the same clause is not the
// product's.
var crComponents = []string{"app", "apps", "application", "applications", "agent", "client", "clients", "plugin", "plugins", "plug-in",
	"extension", "package", "packages", "module", "modules", "tool", "tools", "utility", "driver", "drivers", "library", "libraries",
	"firmware", "bootloader", "bios", "uefi", "sdk", "modem", "controller", "appliance", "browser", "mobile", "windows", "macos", "mac",
	"linux", "android", "ios", "ipados", "iphone", "ipad", "desktop"}

// crCommon are capitalised words a sentence about the product itself starts with; any other capitalised word in the clause before
// a fix phrase (a name the source does not give its product) is taken as another product's name.
var crCommon = []string{"the", "this", "these", "that", "those", "it", "its", "a", "an", "all", "who", "if", "please", "we", "our",
	"users", "user", "customers", "devices", "device", "note", "current", "recommended", "update", "updates", "updating", "upgrade",
	"upgrading", "fixed", "fix", "fixes", "affected", "version", "versions", "release", "releases", "vulnerable", "impacted", "issue",
	"patch", "in", "for", "to", "since", "and", "or", "status", "solution", "remediation", "resolution", "action", "actions",
	"workaround", "important", "summary", "stable", "long-term", "development", "testing", "beta", "lts", "you", "your", "customer",
	"administrators", "admins", "vendor", "fully", "completely", "now", "also", "finally", "first"}

// crReleaseAt is the release at the start of s (a "v" before it is not part of it) and its length; false when s does not start with
// one that is a token of its own ("7.25" of "7.25.x" is not one).
func crReleaseAt(s string) (string, int, bool) {
	m := crReleaseRE.FindStringSubmatchIndex(s)
	if m == nil || !tokenAt(s, 0, m[1]) {
		return "", 0, false
	}
	return s[m[2]:m[3]], m[1], true
}

// listItem reads one release of a list at the start of s: the product's names (names) and words such as "version" may stand
// before it, a bracket after it ("(stable)", "(the fix in 7.24.2 was incomplete)") is skipped. rest is what follows.
func listItem(s string, names []string) (rel, rest string, ok bool) {
	t := strings.TrimLeft(s, " \t")
	for changed := true; changed; {
		changed = false
		if m := crFillerRE.FindString(t); m != "" {
			t, changed = strings.TrimLeft(t[len(m):], " \t"), true
		}
		for _, n := range names {
			if len(t) > len(n) && strings.EqualFold(t[:len(n)], n) && !isWordByte(t[len(n)]) {
				t, changed = strings.TrimLeft(t[len(n):], " \t"), true
			}
		}
	}
	rel, n, ok := crReleaseAt(t)
	if !ok {
		return "", s, false
	}
	t = strings.TrimLeft(t[n:], " \t")
	if strings.HasPrefix(t, "(") {
		if end := strings.IndexByte(t, ')'); end > 0 && end <= 120 {
			t = strings.TrimLeft(t[end+1:], " \t")
		}
	}
	return rel, t, true
}

// releaseList reads the releases a list at the start of s names, joined by ",", "and", "or", "/" or "&": "6.49.13, 7.14, or any
// later version" gives 6.49.13 and 7.14. The list ends at anything else; rest is what follows it.
func releaseList(s string, names []string) (rels []string, rest string) {
	rel, t, ok := listItem(s, names)
	for ok {
		rels = append(rels, rel)
		sep := crSepRE.FindString(t)
		if sep == "" {
			return rels, t
		}
		var next string
		if rel, next, ok = listItem(t[len(sep):], names); !ok {
			return rels, t
		}
		t = next
	}
	return rels, s
}

// lineSentences is a line cut into sentences as sentences cuts a page: at ".", "!" or "?" followed by a space and a capital letter.
func lineSentences(line string) []string {
	var out []string
	start := 0
	for i := 0; i+2 < len(line); i++ {
		if (line[i] == '.' || line[i] == '!' || line[i] == '?') && line[i+1] == ' ' && line[i+2] >= 'A' && line[i+2] <= 'Z' {
			out = append(out, line[start:i+1])
			start = i + 2
		}
	}
	return append(out, line[start:])
}

// headingRelease is the release a changelog's heading line names ("What's new in 7.25.3 (2026-12-07):", "Version 7.18",
// "6.49.16 (2025-Jan-10)"): one of the heading forms, or the release alone with a bracket that holds a date; never a line whose
// bracket says affected, not, from or fixed.
func headingRelease(line string) (string, bool) {
	t := strings.TrimSpace(line)
	m := crHeadingRE.FindStringSubmatch(t)
	if m == nil || crHeadingBadRE.MatchString(m[2]) {
		return "", false
	}
	if !strings.HasPrefix(strings.TrimLeft(t, "vV"), m[1]) || m[2] != "" && strings.ContainsAny(m[2], "0123456789") {
		return m[1], true // a heading form, or the release with a dated bracket
	}
	return "", false
}

func cvesIn(s string) []string {
	var out []string
	for _, c := range cveTokenRE.FindAllString(s, -1) {
		if c = strings.ToUpper(c); !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// crFind is one release the page states for some CVEs.
type crFind struct {
	cves   []string
	rel    string
	before bool   // a first unaffected release ("before 7.21"), not a fix phrase's
	bad    bool   // a release the page says did not fix the CVEs (all of the page's when cves is empty)
	status string // stAffected for a fix phrase or a bound, stFixed for a changelog line
	phrase string // for a bound, the page's words ("before 7.21")
	quote  string
	line   string
}

// readPage reads one page's statements.
func readPage(s bulletinSource, p savedPage) pageReading {
	pageCVEs := cvesIn(p.text)
	lines := strings.Split(p.text, "\n")
	if s.Index.Kind == kindChangelog {
		return statementsOf(s, readChangelog(p, lines), pageCVEs)
	}
	return statementsOf(s, readNotice(s, lines, pageCVEs), pageCVEs)
}

// readChangelog: each bullet line that names CVEs is fixed in the release of the heading above it.
func readChangelog(p savedPage, lines []string) []crFind {
	var finds []crFind
	heading, seen, sectioned := "", false, false
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if rel, ok := headingRelease(t); ok {
			heading, seen = rel, true
			continue
		}
		// a section that is no release's ("Credits", "Known issues in 7.18:"): its lines fix nothing
		if !crBulletRE.MatchString(t) && (crSectionRE.MatchString(t) && len(strings.Fields(t)) <= 4 && len(cvesIn(t)) == 0 ||
			strings.HasSuffix(t, ":") && line != "" && line[0] != ' ' && line[0] != '\t') {
			heading, sectioned = "", true
			continue
		}
		cves := cvesIn(t)
		if len(cves) == 0 {
			continue
		}
		rel := heading
		if !seen && !sectioned {
			rel = p.id // a changelog without a heading or a section is its own release's
		}
		if rel == "" || !crBulletRE.MatchString(t) || crLineNegRE.MatchString(t) {
			continue
		}
		finds = append(finds, crFind{cves: cves, rel: rel, status: stFixed, quote: t, line: t})
	}
	return finds
}

// crNames is a source's names: those a list may hold before a release (no digit), and every word that names the product or the
// vendor.
type crNames struct {
	list  []string
	words map[string]bool
}

func namesOf(s bulletinSource) crNames {
	n := crNames{words: map[string]bool{}}
	for _, w := range crWordRE.FindAllString(s.Vendor, -1) {
		n.words[strings.ToLower(w)] = true
	}
	for _, pr := range s.Products {
		for _, name := range append(slices.Clone(pr.Names), pr.PageNames...) {
			if !strings.ContainsAny(name, "0123456789") && !slices.Contains(n.list, name) {
				n.list = append(n.list, name)
			}
			for _, w := range crWordRE.FindAllString(name, -1) {
				n.words[strings.ToLower(w)] = true
			}
		}
	}
	slices.SortFunc(n.list, func(a, b string) int { return len(b) - len(a) }) // the longest first: "MikroTik RouterOS" before "RouterOS"
	return n
}

// otherProduct says the clause of sent before at names a component or a product other than the source's.
func otherProduct(sent string, at int, names crNames) bool {
	start := max(strings.LastIndexAny(sent[:at], ",;:()"), strings.LastIndex(sent[:at], " - ")) + 1
	return namesOther(sent[start:at], names)
}

// otherAfter says the words after a list of releases name what they are releases of, and it is not the product ("of the mobile
// agent", "for macOS").
func otherAfter(rest string, names crNames) bool {
	m := crAfterRE.FindStringSubmatch(rest)
	return m != nil && namesOther(m[1], names)
}

// namesOther says text holds a component word or a capitalised word that is not the source's product or vendor name.
func namesOther(text string, names crNames) bool {
	for _, w := range crWordRE.FindAllString(text, -1) {
		lw := strings.ToLower(w)
		switch {
		case names.words[lw] || cveTokenRE.MatchString(w) || lw == "cve":
		case slices.Contains(crComponents, lw):
			return true
		case w[0] >= 'A' && w[0] <= 'Z' && strings.ToUpper(w) != w && !slices.Contains(crCommon, lw):
			return true
		}
	}
	return false
}

// readNotice reads the fix phrases and affected bounds of a page that is not a changelog.
func readNotice(s bulletinSource, lines, pageCVEs []string) []crFind {
	names := namesOf(s)
	var finds []crFind
	for li, line := range lines {
		lineCVEs := cvesIn(line)
		for _, sent := range clauses(line) {
			if crNoFixRE.MatchString(sent) {
				continue
			}
			// a fix that did not fix: its releases are no fix of the sentence's CVEs (of every CVE when it names no owner)
			for _, m := range crPartialRE.FindAllStringIndex(sent, -1) {
				scope := sent
				if open := strings.LastIndexByte(sent[:m[0]], '('); open >= 0 && !strings.Contains(sent[open:m[0]], ")") {
					scope = sent[open:]
					if end := strings.IndexByte(scope, ')'); end >= 0 {
						scope = scope[:end]
					}
				}
				cves := owners(sent, 0, len(sent), lineCVEs, pageCVEs, 1)
				for _, rel := range bVersionTokenRE.FindAllString(scope, -1) {
					finds = append(finds, crFind{cves: cves, rel: rel, bad: true})
				}
			}
			last := 0 // where the previous fix phrase's list ended
			for _, m := range crFixRE.FindAllStringIndex(sent, -1) {
				if m[0] < last {
					continue
				}
				after := strings.TrimLeft(sent[m[1]:], " \t:")
				rels, rest := releaseList(after, names.list)
				end := len(sent) - len(rest)
				cves := owners(sent, last, m[0], lineCVEs, pageCVEs, len(rels))
				last = max(end, m[1])
				if crNegBeforeRE.MatchString(sent[max(0, m[0]-40):m[0]]) || otherProduct(sent, m[0], names) || crLaterRE.MatchString(rest) ||
					otherAfter(rest, names) {
					continue
				}
				for _, rel := range rels {
					finds = append(finds, crFind{cves: cves, rel: rel, status: stAffected, quote: sent, line: line})
				}
				// "fixed in:" at the end of a line: the releases are listed one per following line
				if len(rels) == 0 && strings.TrimSpace(strings.Trim(strings.TrimSpace(sent[m[1]:]), ":")) == "" && strings.HasSuffix(strings.TrimSpace(line), strings.TrimSpace(sent)) {
					var more []string
					var quotes []string
					for lj := li + 1; lj < len(lines); lj++ {
						got, tail := releaseList(strings.TrimSpace(lines[lj]), names.list)
						if len(got) == 0 || strings.Trim(strings.TrimSpace(tail), ".;,") != "" {
							break
						}
						for _, rel := range got {
							more, quotes = append(more, rel), append(quotes, strings.TrimSpace(lines[lj]))
						}
					}
					cves := owners(sent, 0, m[0], lineCVEs, pageCVEs, len(more))
					for k, rel := range more {
						finds = append(finds, crFind{cves: cves, rel: rel, status: stAffected, quote: quotes[k], line: quotes[k]})
					}
				}
			}
			for _, m := range crBeforeRE.FindAllStringIndex(sent, -1) {
				rels, rest := releaseList(sent[m[1]:], names.list)
				aff := crAffectedRE.FindAllStringIndex(sent[:m[0]], -1)
				if len(rels) == 0 || len(aff) == 0 || crBoundOffRE.MatchString(sent[aff[len(aff)-1][1]:m[0]]) || crNegRE.MatchString(sent) ||
					otherProduct(sent, m[0], names) || otherAfter(rest, names) {
					continue
				}
				phrase := sent[m[0] : len(sent)-len(rest)]
				phrase = phrase[:strings.LastIndex(phrase, rels[len(rels)-1])+len(rels[len(rels)-1])]
				cves := owners(sent, 0, m[0], lineCVEs, pageCVEs, len(rels))
				for _, rel := range rels {
					finds = append(finds, crFind{cves: cves, rel: rel, before: true, status: stAffected, phrase: phrase, quote: sent, line: line})
				}
			}
		}
	}
	return finds
}

// owners is the CVEs the releases of a phrase at at of sent belong to (from is where the previous phrase's list ended): see the
// file's comment. Several CVEs with several releases give none.
func owners(sent string, from, at int, lineCVEs, pageCVEs []string, releases int) []string {
	var group []string
	switch all := cvesIn(sent); {
	case len(all) == 1:
		group = all
	case len(all) > 1:
		group = cvesIn(sent[from:at])
	case len(lineCVEs) == 1:
		group = lineCVEs
	case len(lineCVEs) == 0 && len(pageCVEs) == 1:
		group = pageCVEs
	}
	if len(group) > 1 && releases > 1 {
		return nil
	}
	return group
}

// clauses is a line's sentences (lineSentences), each cut again at ";".
func clauses(line string) []string {
	var out []string
	for _, s := range lineSentences(line) {
		out = append(out, strings.Split(s, ";")...)
	}
	return out
}

// statementsOf makes the finds statements: a CVE's fix phrases first; its bounds only when it has none. One statement per CVE,
// product and release.
func statementsOf(s bulletinSource, finds []crFind, pageCVEs []string) pageReading {
	hasFix := map[string]bool{}
	bad := map[string]bool{} // CVE + " " + release; "* " + release for every CVE
	for _, f := range finds {
		if f.bad {
			if len(f.cves) == 0 {
				bad["* "+f.rel] = true
			}
			for _, c := range f.cves {
				bad[c+" "+f.rel] = true
			}
			continue
		}
		if !f.before {
			for _, c := range f.cves {
				hasFix[c] = true
			}
		}
	}
	rd := pageReading{Model: crReader, Statements: []readStatement{}}
	type key struct{ cve, product, rel string }
	seen := map[key]bool{}
	stated := map[string]bool{}
	for _, f := range finds {
		for _, cve := range f.cves {
			if f.bad || f.before && hasFix[cve] || bad[cve+" "+f.rel] || bad["* "+f.rel] {
				continue
			}
			prod, ok := productFor(s, f.rel, f.line)
			if !ok {
				continue
			}
			k := key{cve, prod, f.rel}
			if seen[k] || len(rd.Statements) == brMaxStatements {
				continue
			}
			seen[k] = true
			stated[cve] = true
			rd.Statements = append(rd.Statements, readStatement{CVE: cve, Product: prod, Affected: boundFor(finds, cve, f.rel), Fixed: f.rel,
				Status: f.status, Quote: quoteAround(strings.TrimSpace(f.quote), f.rel)})
		}
	}
	var missed []string
	for _, c := range pageCVEs {
		if !stated[c] {
			missed = append(missed, c)
		}
	}
	if len(missed) > 0 {
		more := ""
		if len(missed) > crMaxNoted {
			more = fmt.Sprintf(" and %d more", len(missed)-crMaxNoted)
			missed = missed[:crMaxNoted]
		}
		rd.Note = "no fixed release read for " + strings.Join(missed, ", ") + more
	}
	return rd
}

// boundFor is the page's affected bound of cve that names rel ("before 7.24"), "" when it gives none.
func boundFor(finds []crFind, cve, rel string) string {
	for _, f := range finds {
		if f.before && f.rel == rel && slices.Contains(f.cves, cve) && len(f.phrase) <= 300 {
			return f.phrase
		}
	}
	return ""
}

// productFor is the name of the source's product a release on line is of: the only product, or the one product whose majors hold
// the release's major (and, among several, whose name the line writes).
func productFor(s bulletinSource, rel, line string) (string, bool) {
	if len(s.Products) == 1 {
		return s.Products[0].Names[0], true
	}
	major := bMajorRE.FindString(rel)
	var byMajor, byName []bulletinProduct
	for _, pr := range s.Products {
		if !slices.Contains(pr.Majors, major) {
			continue
		}
		byMajor = append(byMajor, pr)
		if slices.ContainsFunc(append(slices.Clone(pr.Names), pr.PageNames...), func(n string) bool { return lineHasToken(line, n) }) {
			byName = append(byName, pr)
		}
	}
	switch {
	case len(byName) == 1:
		return byName[0].Names[0], true
	case len(byMajor) == 1:
		return byMajor[0].Names[0], true
	}
	return "", false
}

// quoteAround is s, or when longer than crQuoteRunes runes, the part of it around rel: always words of the page as they stand.
func quoteAround(s, rel string) string {
	rs := []rune(s)
	if len(rs) <= crQuoteRunes {
		return s
	}
	at := utf8.RuneCountInString(s[:max(strings.Index(s, rel), 0)])
	start := max(0, min(at-60, len(rs)-crQuoteRunes))
	return strings.TrimSpace(string(rs[start : start+crQuoteRunes]))
}

func (s readStatement) valid() bool {
	switch s.Status {
	case stAffected, stFixed, stNotAffected, stNoFix:
	default:
		return false
	}
	return len(s.CVE) <= 40 && len(s.Product) <= 120 && len(s.Affected) <= 300 && len(s.Fixed) <= 80 && len(s.Quote) <= 600 &&
		utf8.ValidString(s.CVE+s.Product+s.Affected+s.Fixed+s.Quote)
}

func (r pageReading) check() error {
	switch {
	case len(r.SHA256) != 64 || r.Model == "":
		return errors.New("its sha256 or model")
	case len(r.Statements) > brMaxStatements:
		return errors.New("too many statements")
	}
	for _, s := range r.Statements {
		if !s.valid() {
			return errors.New("a statement that does not read")
		}
	}
	return nil
}

func readingPath(dir string, p savedPage) string {
	return filepath.Join(dir, p.source, p.id+".reading.json")
}

// readReading reads a page's reading; a missing file is fs.ErrNotExist.
func readReading(dir string, p savedPage) (pageReading, error) {
	data, err := ojReadFile(readingPath(dir, p), bsMaxReadingBytes)
	if err != nil {
		return pageReading{}, err
	}
	var rd pageReading
	if err := decodeWhole(data, &rd); err != nil {
		return pageReading{}, fmt.Errorf("does not read: %w", err)
	}
	if err := rd.check(); err != nil {
		return pageReading{}, fmt.Errorf("does not read: %w", err)
	}
	return rd, nil
}

func saveReading(dir string, p savedPage, rd pageReading) error {
	b, err := json.MarshalIndent(rd, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(readingPath(dir, p), append(b, '\n'))
}

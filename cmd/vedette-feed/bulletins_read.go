package main

// bulletins-read: every saved bulletin page (bulletins_store.go) that names a CVE and has no reading of its current text by the
// current reader is read by code, with no network and no model, and the statements it states per CVE are saved as
// <id>.reading.json. A page whose text and reader are unchanged is not read again. The aggregate step still checks every statement
// on the page itself before it becomes a fact.
//
// The reader knows the shapes vendors write fixes in, not any one vendor:
//   - a fix phrase followed by a list of releases: "fixed in 7.24.2, 7.23.4 and 6.49.21", "upgrade to RouterOS 6.49.18, 7.18, or a
//     newer version", "v7 long-term - fixed, since 7.23.8", "The fix is included in:" with one release per following line
//     ("7.22.2 (stable)"); a label in brackets after a release is skipped, and so is a bracket that names other releases;
//   - an affected bound: "versions before 7.21", "prior to 6.49.18 and 7.18", "below 7.19.2"; the bound is the CVE's fixed release
//     only when the page gives the CVE no fix phrase, and it is the statement's affected text when it names the fixed release;
//   - a release heading ("What's new in 7.25.3 (2026-12-07):", "6.49.16 (2025-Jan-10)") over lines that name CVEs with no fix
//     phrase: a changelog's line fixes its CVEs in the heading's release (in a release-changelog source with no heading, the page's
//     own release).
//
// A release found by a fix phrase belongs to the CVEs its sentence names, else to those its line names, else to the CVE of the
// heading line above it (a line that is only CVE ids), else to the page's one CVE when the page names one only; a release that
// belongs to none is not used. A CVE the page names that gets no statement is listed in the reading's note, which the review shows.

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
	crReader        = "vedette-feed code reader 1"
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
	crCVEOnlyRE = regexp.MustCompile(`(?i)^[\s,;:/]*(?:CVE-[0-9]{4}-[0-9]{4,7}[\s,;:/]*)+$`)
	crHeadingRE = regexp.MustCompile(`(?i)^(?:([^0-9]{0,60}?)\s+)?v?([0-9]{1,6}(?:\.[0-9]{1,6}){1,3}(?:(?:alpha|beta|rc)[0-9]{1,3})?)\s*(\([^()]{0,60}\))?\s*:?$`)
)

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

// headingRelease is the release a heading line names ("What's new in 7.25.3 (2026-12-07):", "6.49.16 (2025-Jan-10)"): at most five
// words with no digit and no fix phrase, the release, a bracket; the words or a bracket holding a date must be there, so a list line
// such as "7.22.2 (stable)" is no heading, and neither is "Fixed in 7.24.2".
func headingRelease(line string) (string, bool) {
	m := crHeadingRE.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil || crFixRE.MatchString(m[1]) || crBeforeRE.MatchString(m[1]) || len(strings.Fields(m[1])) > 5 || m[1] == "" && !strings.ContainsAny(m[3], "0123456789") {
		return "", false
	}
	return m[2], true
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
	status string // stAffected for a fix phrase or a bound, stFixed for a changelog line
	phrase string // for a bound, the page's words ("before 7.21")
	quote  string
	line   string
}

// readPage reads one page's statements.
func readPage(s bulletinSource, p savedPage) pageReading {
	var names []string
	for _, pr := range s.Products {
		for _, n := range pr.Names {
			if !strings.ContainsAny(n, "0123456789") {
				names = append(names, n)
			}
		}
	}
	slices.SortFunc(names, func(a, b string) int { return len(b) - len(a) }) // the longest first: "MikroTik RouterOS" before "RouterOS"
	pageCVEs := cvesIn(p.text)
	lines := strings.Split(p.text, "\n")
	var finds []crFind
	heading, headCVEs := "", []string(nil)
	for li := 0; li < len(lines); li++ {
		line := lines[li]
		if rel, ok := headingRelease(line); ok {
			heading = rel
			continue
		}
		lineCVEs := cvesIn(line)
		if len(lineCVEs) > 0 && crCVEOnlyRE.MatchString(line) {
			headCVEs = lineCVEs
			continue
		}
		owners := func(sent string) []string {
			switch {
			case len(cvesIn(sent)) > 0:
				return cvesIn(sent)
			case len(lineCVEs) > 0:
				return lineCVEs
			case len(headCVEs) > 0:
				return headCVEs
			case len(pageCVEs) == 1:
				return pageCVEs
			}
			return nil
		}
		fixes := 0
		sents := lineSentences(line)
		for si, sent := range sents {
			cves := owners(sent)
			for _, m := range crFixRE.FindAllStringIndex(sent, -1) {
				after := strings.TrimLeft(sent[m[1]:], " \t:")
				rels, _ := releaseList(after, names)
				for _, rel := range rels {
					finds = append(finds, crFind{cves: cves, rel: rel, status: stAffected, quote: sent, line: line})
					fixes++
				}
				// "fixed in:" at the end of a line: the releases are listed one per following line
				if len(rels) == 0 && si == len(sents)-1 && strings.TrimSpace(strings.Trim(strings.TrimSpace(sent[m[1]:]), ":")) == "" {
					for lj := li + 1; lj < len(lines); lj++ {
						more, rest := releaseList(strings.TrimSpace(lines[lj]), names)
						if len(more) == 0 || strings.Trim(strings.TrimSpace(rest), ".;,") != "" {
							break
						}
						for _, rel := range more {
							finds = append(finds, crFind{cves: cves, rel: rel, status: stAffected, quote: lines[lj], line: lines[lj]})
							fixes++
						}
					}
				}
			}
			for _, m := range crBeforeRE.FindAllStringIndex(sent, -1) {
				rels, rest := releaseList(sent[m[1]:], names)
				if len(rels) == 0 {
					continue
				}
				phrase := sent[m[0] : len(sent)-len(rest)]
				phrase = phrase[:strings.LastIndex(phrase, rels[len(rels)-1])+len(rels[len(rels)-1])]
				for _, rel := range rels {
					finds = append(finds, crFind{cves: cves, rel: rel, before: true, status: stAffected, phrase: phrase, quote: sent, line: line})
				}
			}
		}
		// a line that names CVEs and states no fix: a changelog's line, fixed in the release of the heading above it
		if fixes == 0 && len(lineCVEs) > 0 {
			rel := heading
			if rel == "" && s.Index.Kind == kindChangelog {
				rel = p.id
			}
			if rel != "" {
				finds = append(finds, crFind{cves: lineCVEs, rel: rel, status: stFixed, quote: strings.TrimSpace(line), line: line})
			}
		}
	}
	return statementsOf(s, finds, pageCVEs)
}

// statementsOf makes the finds statements: a CVE's fix phrases first; its bounds only when it has none. One statement per CVE,
// product and release.
func statementsOf(s bulletinSource, finds []crFind, pageCVEs []string) pageReading {
	hasFix := map[string]bool{}
	for _, f := range finds {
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
			if f.before && hasFix[cve] {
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

package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/communityfeed"
)

// The public directory of unresolved CVEs (--unresolved, unresolved/ on the feed repository's main branch), rewritten on every run
// from the open questions (QuestionsFile), for anyone to read and answer:
//
//	unresolved/README.md                  the index: every unresolved CVE, known exploited and most asked first (at most maxIndexRows)
//	unresolved/unresolved.json            the same questions as feed/questions.json, for programs
//	unresolved/YYYY/README.md             the index of one year of CVE ids, every CVE of it
//	unresolved/YYYY/CVE-YYYY-NNNN.md      one CVE: what boxes asked, why it is unresolved, and the answer's template
//
// The CVE pages sit in a folder per year (as the CVE Program's own list does) so that no folder holds more files than GitHub lists.
// Everything written is the questions' validated fields (CVE ids, product ids, release lines, causes, dates and counts): nothing
// identifies a box. A page of a CVE no longer unresolved is deleted; other files in the directory are left alone.

// maxIndexRows is the CVEs the top index lists; the year indexes list every CVE.
const maxIndexRows = 1000

// unresolvedFile is the machine-readable file of the directory.
const unresolvedFile = "unresolved.json"

var (
	cvePageRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}\.md$`)
	yearDirRE = regexp.MustCompile(`^[0-9]{4}$`)
)

// unresolvedCVE is one CVE of the directory with the questions boxes asked about it.
type unresolvedCVE struct {
	cve       string
	exploited bool
	boxes     int
	lastAsked string
	questions []OpenQuestion
}

func (u unresolvedCVE) year() string { return u.cve[4:8] }

func (u unresolvedCVE) page() string { return u.year() + "/" + u.cve + ".md" }

// unresolvedCVEs groups the open questions by CVE: known exploited first, then the most boxes, the latest asked, then by CVE id.
func unresolvedCVEs(q questionsReport) []unresolvedCVE {
	byCVE := map[string]*unresolvedCVE{}
	var out []*unresolvedCVE
	for _, x := range q.file.Questions {
		u := byCVE[x.CVE]
		if u == nil {
			u = &unresolvedCVE{cve: x.CVE}
			byCVE[x.CVE] = u
			out = append(out, u)
		}
		u.exploited = u.exploited || x.Exploited
		u.boxes = max(u.boxes, x.Contributors, q.boxes[x.CVE])
		u.lastAsked = max(u.lastAsked, x.LastAsked)
		u.questions = append(u.questions, x)
	}
	list := make([]unresolvedCVE, 0, len(out))
	for _, u := range out {
		list = append(list, *u)
	}
	slices.SortFunc(list, func(a, b unresolvedCVE) int {
		return cmp.Or(compareBool(b.exploited, a.exploited), cmp.Compare(b.boxes, a.boxes), cmp.Compare(b.lastAsked, a.lastAsked),
			cmp.Compare(a.cve, b.cve))
	})
	return list
}

// writeUnresolved writes the directory of unresolved CVEs at dir.
func writeUnresolved(dir string, q questionsReport) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: a public directory of the feed repository
		return fmt.Errorf("writing %s: %w", dir, err)
	}
	data, err := encodeQuestions(q.file)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, unresolvedFile), data); err != nil {
		return err
	}
	cves := unresolvedCVEs(q)
	if err := writeFile(filepath.Join(dir, "README.md"), []byte(unresolvedIndex(cves, q))); err != nil {
		return err
	}
	keep := map[string]bool{}
	byYear := map[string][]unresolvedCVE{}
	for _, u := range cves {
		byYear[u.year()] = append(byYear[u.year()], u)
	}
	for _, year := range slices.Sorted(maps.Keys(byYear)) {
		if err := os.MkdirAll(filepath.Join(dir, year), 0o755); err != nil { //nolint:gosec // G301: as above
			return fmt.Errorf("writing %s: %w", dir, err)
		}
		if err := writeFile(filepath.Join(dir, year, "README.md"), []byte(yearIndex(year, byYear[year]))); err != nil {
			return err
		}
		keep[year+"/README.md"] = true
		for _, u := range byYear[year] {
			if err := writeFile(filepath.Join(dir, filepath.FromSlash(u.page())), []byte(cvePage(u))); err != nil {
				return err
			}
			keep[u.page()] = true
		}
	}
	return removeStale(dir, keep)
}

// removeStale deletes the pages of the directory's year folders that keep does not hold (a CVE no longer unresolved, a year with
// none left) and a year folder left empty. Only files this command writes are deleted.
func removeStale(dir string, keep map[string]bool) error {
	years, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	for _, y := range years {
		if !y.IsDir() || !yearDirRE.MatchString(y.Name()) {
			continue
		}
		files, err := os.ReadDir(filepath.Join(dir, y.Name()))
		if err != nil {
			return fmt.Errorf("reading %s: %w", dir, err)
		}
		for _, f := range files {
			name := y.Name() + "/" + f.Name()
			if f.Type().IsRegular() && (cvePageRE.MatchString(f.Name()) || f.Name() == "README.md") && !keep[name] {
				if err := os.Remove(filepath.Join(dir, y.Name(), f.Name())); err != nil {
					return fmt.Errorf("removing %s: %w", name, err)
				}
			}
		}
		if left, err := os.ReadDir(filepath.Join(dir, y.Name())); err == nil && len(left) == 0 {
			if err := os.Remove(filepath.Join(dir, y.Name())); err != nil {
				return fmt.Errorf("removing %s: %w", y.Name(), err)
			}
		}
	}
	return nil
}

// causeLabel is a cause as the directory's tables show it; causeAbout says what it means.
var (
	causeLabel = map[string]string{
		communityfeed.CauseVendorSilent:   "no vendor statement",
		communityfeed.CausePageUnreadable: "vendor page unreadable",
		communityfeed.CauseAIUnsure:       "pages unclear",
		communityfeed.CausePendingNVD:     "awaiting NVD",
	}
	causeAbout = map[string]string{
		communityfeed.CauseVendorSilent:   "no vendor page the boxes found states more than the CVE record",
		communityfeed.CausePageUnreadable: "the vendor's page cannot be read by a program (a page built by scripts, a login, a refusal)",
		communityfeed.CauseAIUnsure:       "the research read the pages and could not tell which versions are affected",
		communityfeed.CausePendingNVD:     "NVD has not listed the affected versions yet",
	}
	causeOrder = []string{communityfeed.CauseVendorSilent, communityfeed.CausePageUnreadable, communityfeed.CauseAIUnsure,
		communityfeed.CausePendingNVD}
)

// causesOf is the causes of questions as "label (count)", in causeOrder.
func causesOf(qs []OpenQuestion) string {
	n := map[string]int{}
	for _, q := range qs {
		for c, k := range q.Causes {
			n[c] += k
		}
	}
	var out []string
	for _, c := range causeOrder {
		if n[c] > 0 {
			out = append(out, fmt.Sprintf("%s (%d)", causeLabel[c], n[c]))
		}
	}
	return strings.Join(out, ", ")
}

// code is a validated identifier (a product id, a release line) as Markdown code; anything a code span cannot hold as it is goes
// through md.
func code(s string) string {
	if s == "" || strings.ContainsAny(s, "`|\\<>\n\r") {
		return md(s, 200)
	}
	return "`" + s + "`"
}

func productIDs(p communityfeed.Product) string {
	var ids []string
	for _, id := range []string{p.CPE, p.Purl} {
		if id != "" {
			ids = append(ids, code(id))
		}
	}
	return strings.Join(ids, " ")
}

// products is the distinct products of questions, in their order.
func products(qs []OpenQuestion) []communityfeed.Product {
	var out []communityfeed.Product
	for _, q := range qs {
		if !slices.Contains(out, q.Product) {
			out = append(out, q.Product)
		}
	}
	return out
}

func recordLink(cve string) string { return communityfeed.RecordURL(cve) }

func nvdLink(cve string) string { return "https://nvd.nist.gov/vuln/detail/" + cve }

func kevLink(cve string) string {
	return "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + cve
}

// indexTable is the index rows of cves, linking each CVE's page from base ("" or "../").
func indexTable(b *strings.Builder, cves []unresolvedCVE, rel func(unresolvedCVE) string) {
	b.WriteString("| CVE | Known exploited | Products | Boxes | Why unresolved | Records |\n|---|---|---|---|---|---|\n")
	for _, u := range cves {
		ps := products(u.questions)
		var names []string
		for _, p := range first(ps, 3) {
			names = append(names, productIDs(p))
		}
		cell := strings.Join(names, "<br>")
		if len(ps) > 3 {
			cell += fmt.Sprintf("<br>and %d more", len(ps)-3)
		}
		exploited := ""
		if u.exploited {
			exploited = "**yes**"
		}
		fmt.Fprintf(b, "| [%s](%s) | %s | %s | %d | %s | [cve.org](%s) · [NVD](%s) |\n", u.cve, rel(u), exploited, cell, u.boxes,
			causesOf(u.questions), recordLink(u.cve), nvdLink(u.cve))
	}
}

const directoryAbout = "Vedette boxes match the vulnerabilities being exploited in the wild to the software and devices they find, then research which versions each CVE affects from public evidence: the CVE record and the vendor's advisory, with a quote checked on the page. These are the CVEs the boxes could not settle. Each page lists what the boxes asked (only the CVE, the product's standard id and its release line: nothing about any box or network) and has a template for the answer. Answer one with a pull request: see [CONTRIBUTING.md](%s). An accepted answer reaches every box through the signed research feed."

// unresolvedIndex is unresolved/README.md.
func unresolvedIndex(cves []unresolvedCVE, q questionsReport) string {
	var b strings.Builder
	b.WriteString("# Unresolved CVEs\n\n")
	fmt.Fprintf(&b, directoryAbout+"\n\n", "../CONTRIBUTING.md")
	exploited := 0
	for _, u := range cves {
		if u.exploited {
			exploited++
		}
	}
	fmt.Fprintf(&b, "%d CVEs, %d of them known exploited, from %d questions. ", len(cves), exploited, len(q.file.Questions))
	if q.file.KEVVersion != "" {
		fmt.Fprintf(&b, "Known exploited: in CISA's Known Exploited Vulnerabilities catalog, version %s. ", md(q.file.KEVVersion, 40))
	} else {
		b.WriteString("The KEV catalog could not be read on this run, so no CVE is marked known exploited. ")
	}
	b.WriteString("Boxes: how many distinct Vedette boxes asked. The same list for programs: [unresolved.json](unresolved.json).\n\n")
	if len(cves) == 0 {
		b.WriteString("None at the moment.\n")
		return b.String()
	}
	if len(cves) > maxIndexRows {
		fmt.Fprintf(&b, "The first %d are listed here; every CVE is in the folder of its year:", maxIndexRows)
	} else {
		b.WriteString("By year of the CVE id:")
	}
	var years []string
	for _, u := range cves {
		if !slices.Contains(years, u.year()) {
			years = append(years, u.year())
		}
	}
	slices.Sort(years)
	slices.Reverse(years)
	for i, y := range years {
		sep := ","
		if i == 0 {
			sep = ""
		}
		fmt.Fprintf(&b, "%s [%s](%s/README.md)", sep, y, y)
	}
	b.WriteString(".\n\n")
	indexTable(&b, first(cves, maxIndexRows), func(u unresolvedCVE) string { return u.page() })
	return b.String()
}

// yearIndex is unresolved/YYYY/README.md.
func yearIndex(year string, cves []unresolvedCVE) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Unresolved CVEs of %s\n\n", year)
	fmt.Fprintf(&b, "%d CVEs with an id of %s, known exploited and most asked first. All years: [the index](../README.md).\n\n", len(cves), year)
	indexTable(&b, cves, func(u unresolvedCVE) string { return u.cve + ".md" })
	return b.String()
}

// Placeholders of the answer's template: none of them validates, so a template sent unchanged is refused.
const (
	fillURL   = "REPLACE: the https address of the page that states the versions"
	fillQuote = "REPLACE: the sentence of that page that states them, copied exactly (at most 300 characters)"
	fillDay   = "REPLACE: YYYY-MM-DD"
	fillFixed = "REPLACE: the first fixed release"
)

// answerTemplate is a community file that answers u: one item per product, affected by ranges, to fill in.
func answerTemplate(u unresolvedCVE) string {
	type file struct {
		Schema string               `json:"schema"`
		Items  []communityfeed.Item `json:"items"`
	}
	f := file{Schema: CommunitySchema}
	for _, p := range products(u.questions) {
		modified := ""
		for _, q := range u.questions {
			if q.Product == p {
				modified = max(modified, q.RecordModified)
			}
		}
		f.Items = append(f.Items, communityfeed.Item{
			CVE: u.cve, Product: p, Verdict: communityfeed.VerdictAffected, Basis: communityfeed.BasisStated,
			URL: fillURL, Quote: fillQuote, QuoteCheck: communityfeed.QuoteLive, Model: "none", ResearchedAt: fillDay,
			Ranges: []communityfeed.Range{{Introduced: "0", Fixed: fillFixed}}, AppliesTo: communityfeed.AppliesRanges,
			Reason: communityfeed.ReasonStatedRange, RecordModified: modified, PageFetched: fillDay, LineRule: communityfeed.LineRule,
			Scheme: communityfeed.SchemeDotted,
		})
	}
	data, _ := json.MarshalIndent(f, "", "  ") // plain fields: it cannot fail
	return string(data)
}

// cvePage is unresolved/YYYY/CVE-YYYY-NNNN.md.
func cvePage(u unresolvedCVE) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", u.cve)
	if u.exploited {
		fmt.Fprintf(&b, "**Known exploited**: in CISA's [Known Exploited Vulnerabilities catalog](%s).\n\n", kevLink(u.cve))
	}
	fmt.Fprintf(&b, "Vedette boxes could not settle from public evidence which versions of these products this CVE affects: %d %s asked, last on %s.\n\n",
		u.boxes, plural(u.boxes, "box", "boxes"), u.lastAsked)
	fmt.Fprintf(&b, "- CVE record: [%s](%s)\n- NVD: [%s](%s)\n- All unresolved CVEs: [the index](../README.md)\n\n", u.cve, recordLink(u.cve),
		u.cve, nvdLink(u.cve))

	b.WriteString("## What the boxes asked\n\n")
	b.WriteString("| Product | Release line | Boxes | Why unresolved | CVE record read | Last asked |\n|---|---|---|---|---|---|\n")
	causes := map[string]bool{}
	for _, q := range u.questions {
		line := code(q.Line)
		if q.Line == "" {
			line = "any"
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %s |\n", productIDs(q.Product), line, q.Contributors, causesOf([]OpenQuestion{q}),
			q.RecordModified, q.LastAsked) // validated: a record time and a day
		for c := range q.Causes {
			causes[c] = true
		}
	}
	b.WriteString("\n")
	for _, c := range causeOrder {
		if causes[c] {
			fmt.Fprintf(&b, "- *%s*: %s.\n", causeLabel[c], causeAbout[c])
		}
	}
	b.WriteString("- *CVE record read*: the record's last change the boxes read. If the record changed since, the boxes research it again.\n\n")

	b.WriteString("## Answer it\n\n")
	fmt.Fprintf(&b, "1. Find the page that states which versions of each product are affected: best the vendor's own advisory that names %s, or the CVE record's own text.\n", u.cve)
	fmt.Fprintf(&b, "2. Save the template below as `community/%s/NAME.json` (NAME: a short name of your choice, letters, digits, `.`, `_` or `-`) and fill it in: one item per product, its `ranges` (`introduced` `\"0\"` for every release before the fix, `fixed` the first fixed release, or `last_affected` the last affected one; one range per release train), the page's `url`, a `quote` copied exactly from that page, and the days. Leave out a product you found nothing for.\n", u.cve)
	b.WriteString("3. Open a pull request. [CONTRIBUTING.md](../../CONTRIBUTING.md) explains every field and how answers are checked.\n\n")
	fmt.Fprintf(&b, "Versions are written in `dotted/1` (plain dotted releases) unless the product has its own scheme: %s.\n\n", schemesList())
	b.WriteString("An answer is checked like research from a box: the page is read again and the quote must be on it. An answer that makes some versions not affected (ranges with an end do) is accepted from a quote on the vendor's own site on a page that names the CVE, or in the CVE record's own text; on another page it waits until a Vedette box sends the same reading.\n\n")
	b.WriteString("```json\n")
	b.WriteString(answerTemplate(u))
	b.WriteString("\n```\n")
	return b.String()
}

func schemesList() string {
	var out []string
	for _, s := range communityfeed.Schemes() {
		if s != communityfeed.SchemeDotted {
			out = append(out, "`"+s+"`")
		}
	}
	return strings.Join(out, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

package main

// The affected-list reader of the advisories step: a bulletin page that names its CVEs and lists each affected product with the
// release that fixes it, one product a line, as HPE's security bulletins do:
//
//	References: CVE-2022-0778
//	HPE Integrated Lights-Out 5 (iLO 5) for HPE Gen10 Servers - Prior to v2.72
//	HPE Integrated Lights-Out 4 (iLO 4) - Prior to v2.81
//	HPE ProLiant DL580 Gen10 Server -Prior to iLO 5 v2.72
//
// A line "<product> - Prior to [version] [v]<release>" (the dash may be left out: "... ROM firmware prior to v1.26") states every release of the product below <release> affected; "<product> -
// <release> and earlier" (or "or earlier", "and prior") every release up to it. A line whose release is preceded by any other word
// ("Prior to iLO 5 v2.72": a server's iLO, not the server's own release) or that names no release ("Varies, based on server
// platform") states nothing a fact holds. Each such line holds for every CVE the page names: a bulletin lists its products for all of
// its CVEs, and a fact only ever opens a finding. The page is saved by hand as <id>.html; its address is the source's page.url with
// {id}, its date the first date its page.date_labels give ("Last Updated: 2022-11-15").

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"

	"github.com/knt048/vedette/core/advisoryfacts"
)

var (
	listPriorRE  = regexp.MustCompile(`(?i)^(.{2,200}?)(?:\s*[-–—:]\s*|\s+)(?:all\s+versions\s+)?prior\s+to\s+(?:version\s+|release\s+)?[vV]?([0-9]+(?:\.[0-9A-Za-z]+)+)\s*\.?$`)
	listEarlyRE  = regexp.MustCompile(`(?i)^(.{2,200}?)\s*[-–—:]\s*(?:version\s+)?[vV]?([0-9]+(?:\.[0-9A-Za-z]+)+)\s+(?:and|or)\s+(?:earlier|prior|below|older)\s*\.?$`)
	listCVERE    = regexp.MustCompile(`\bCVE-[0-9]{4}-[0-9]{4,7}\b`)
	listMaxLines = 5000
)

// listFacts reads one saved bulletin page (id: its file name without .html) into facts for the CVEs in kev (nil: every CVE it names).
func listFacts(data []byte, s advisorySource, id string, kev map[string]bool, st *aStat) (facts []advisoryfacts.Fact, kevSeen bool, err error) {
	if !pageIDRE.MatchString(id) {
		return nil, false, errors.New("the file's name is not a page id")
	}
	lines := htmlLines(data)
	var cves []string
	for _, l := range lines {
		for _, c := range listCVERE.FindAllString(l, -1) {
			if (kev == nil || kev[c]) && !slices.Contains(cves, c) {
				cves = append(cves, c)
			}
		}
	}
	if len(cves) == 0 {
		return nil, false, nil
	}
	day := listDay(lines, s.Page.DateLabels)
	page := strings.Replace(s.Page.URL, "{id}", id, 1)
	if day == "" || !advisoryfacts.PageURL(page) {
		return nil, true, errors.New("no date under the source's date labels, or no https address")
	}
	for _, l := range lines {
		var f advisoryfacts.Fact
		var product string
		if m := listPriorRE.FindStringSubmatch(l); m != nil {
			product, f.Fixed = m[1], m[2]
		} else if m := listEarlyRE.FindStringSubmatch(l); m != nil {
			product, f.LastAffected = m[1], m[2]
		} else {
			continue
		}
		key, ok := advisoryfacts.FactProduct(s.Vendor, withoutPlatform(product))
		if !ok {
			st.noVersion++
			continue
		}
		for _, c := range cves {
			x := f
			x.Source, x.URL, x.Date, x.CVE, x.Product = s.ID, page, day, c, key
			if x.Check() == nil {
				facts = append(facts, x)
			} else {
				st.noVersion++
			}
		}
	}
	return facts, true, nil
}

// listPlatformRE is the platform a listed product is named for ("... (iLO 5) for HPE Gen10 Servers").
var listPlatformRE = regexp.MustCompile(`(?i)\s+for\s+\S.*$`)

// withoutPlatform is a listed product's name without the platform it is named for, when two words or more stay: a device names the
// product ("Integrated Lights-Out 5"), not the servers it is in.
func withoutPlatform(name string) string {
	n := listPlatformRE.ReplaceAllString(name, "")
	if len(strings.Fields(dropParens(n))) < 2 {
		return name
	}
	return n
}

// dropParens is s without its parts in round brackets.
func dropParens(s string) string {
	for {
		i := strings.IndexByte(s, '(')
		j := strings.IndexByte(s, ')')
		if i < 0 || j < i {
			return s
		}
		s = s[:i] + s[j+1:]
	}
}

// listDay is the first date (YYYY-MM-DD) a line gives after one of the labels, in the labels' order.
func listDay(lines []string, labels []string) string {
	for _, label := range labels {
		re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(label) + `\s*:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})`) // inline fields run together
		for _, l := range lines {
			if m := re.FindStringSubmatch(l); m != nil && validDayText(m[1]) {
				return m[1]
			}
		}
	}
	return ""
}

// listBreaks are the elements that end a line of a page's text: a list item, a paragraph, a cell, a heading, a line break. A
// bulletin laid out in one table (HPE's) keeps each listed product on its own line.
var listBreaks = map[string]bool{"li": true, "p": true, "div": true, "br": true, "tr": true, "td": true, "th": true, "ul": true, "ol": true,
	"table": true, "h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true, "dt": true, "dd": true}

// htmlLines is a page's text, one line per block element (listBreaks), spaces folded, empty lines dropped, at most listMaxLines;
// script and style text is not read.
func htmlLines(data []byte) []string {
	z := html.NewTokenizer(bytes.NewReader(data))
	var lines []string
	var cur strings.Builder
	skip := 0
	flush := func() {
		if l := strings.Join(strings.Fields(cur.String()), " "); l != "" && len(lines) < listMaxLines {
			lines = append(lines, l)
		}
		cur.Reset()
	}
	for {
		switch z.Next() {
		case html.ErrorToken:
			if !errors.Is(z.Err(), io.EOF) {
				return lines
			}
			flush()
			return lines
		case html.TextToken:
			if skip == 0 {
				cur.Write(z.Text())
				cur.WriteByte(' ')
			}
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name, _ := z.TagName()
			tag := string(name)
			if tag == "script" || tag == "style" {
				if t := z.Token(); t.Type == html.StartTagToken {
					skip++
				} else if t.Type == html.EndTagToken && skip > 0 {
					skip--
				}
				continue
			}
			if listBreaks[tag] {
				flush()
			}
		}
	}
}

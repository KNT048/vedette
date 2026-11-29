package main

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/knt048/vedette/core/communityfeed"
)

// maxRows is the rows of one table in the summary; the rest are counted. The workflow keeps the first 60,000 bytes of the summary.
const maxRows = 100

// md writes text from submissions or fetched pages into Markdown as plain text: letters, digits, spaces and a few harmless
// punctuation marks as they are, every other character as an HTML character reference, so nothing in it becomes markup, a link, an
// HTML tag, a table cell break or a mention. "@" and "#" are followed by a word joiner so GitHub links no user, team or issue. At
// most n characters, on one line.
func md(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n-1]) + "…"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == ' ', r == '.', r == ',', r == '-', r == '/',
			r == '=', r == '%', r == '+', r == '?', r == '…':
			b.WriteRune(r)
		case r == '@' || r == '#':
			fmt.Fprintf(&b, "&#%d;&#8288;", r)
		default:
			fmt.Fprintf(&b, "&#%d;", r)
		}
	}
	return b.String()
}

// pageRef is a cited page as the summary shows it: host and path, without the scheme, so it is never a link.
func pageRef(u string) string {
	return md(strings.TrimPrefix(u, "https://"), 160)
}

func summaryMarkdown(r *report) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# Research feed: proposed update\n\n")
	if len(r.added) == 0 && len(r.updated) == 0 {
		w("The feed is unchanged (version %s).\n\n", md(orNone(r.oldVersion), 64))
	} else {
		w("Version %s, after %s: %d new and %d changed items, %d in all.\n\n", md(r.newVersion, 64), md(orNone(r.oldVersion), 64),
			len(r.added), len(r.updated), r.feedItems+len(r.added))
	}
	w("A reviewed item is never removed or replaced by this run: an item no submission repeats stays as it is, a repeated one can only gain contributors or the evidence of a newer CVE record. Remove an item by hand in review.\n\n")

	w("## Counts\n\n| What | Count |\n|---|---|\n")
	rows := [][2]string{
		{"Submission files read", strconv.Itoa(r.subs.files)},
		{"Files rejected", strconv.Itoa(r.subs.badFiles)},
		{"Valid items", strconv.Itoa(len(r.subs.items))},
		{"Items rejected", strconv.Itoa(rejectedItems(r.subs.rejected))},
		{"Pages read", strconv.Itoa(r.pagesRead)},
		{"Pages that failed", strconv.Itoa(len(r.failed))},
		{"Quotes already in the reviewed feed (not fetched again)", strconv.Itoa(r.alreadyChecked)},
		{"Quotes not found", strconv.Itoa(len(r.notFound))},
		{"Distinct facts with a checked quote", strconv.Itoa(r.groups)},
		{"New items", strconv.Itoa(len(r.added))},
		{"Changed items", strconv.Itoa(len(r.updated))},
		{"Held back: not affected without agreement", strconv.Itoa(len(r.held))},
		{"Held back: conflicts", strconv.Itoa(len(r.conflicts))},
		{"CVE records that could not be read", strconv.Itoa(len(r.recordsFailed))},
	}
	for _, row := range rows {
		w("| %s | %s |\n", row[0], row[1])
	}
	w("\n")

	itemHeader := "| CVE | Product | Line | Verdict | Applies to | Contributors | Page | Names the CVE | Accepted by | Quote |\n|---|---|---|---|---|---|---|---|---|---|\n"
	itemRow := func(e entry) {
		names := map[string]string{"yes": "yes", "no": "**no**", "": "not read now"}[e.namesCVE]
		page := pageRef(e.item.URL)
		if e.item.URL == communityfeed.RecordURL(e.item.CVE) {
			page, names = "the CVE record", "yes"
		}
		w("| %s | %s | %s | %s | %s | %d | %s | %s | %s | %s |\n", md(e.item.CVE, 20), md(productName(e.item.Product), 120),
			md(orNone(e.item.Line), 64), md(e.item.Verdict, 20), md(appliesTo(e.item.Item), 120), e.item.Contributors, page, names,
			md(e.why, 120), md(e.item.Quote, 300))
	}

	w("## New items\n\n")
	if len(r.added) == 0 {
		w("None.\n\n")
	} else {
		w("Open a sample of the pages, and every page on a domain you do not recognise: the quote must be there and say what the item says.\n\n")
		w("%s", itemHeader)
		for i, e := range r.added {
			if i == maxRows {
				w("\nAnd %d more.\n", len(r.added)-maxRows)
				break
			}
			itemRow(e)
		}
		w("\n")
	}

	w("## Changed items\n\n")
	if len(r.updated) == 0 {
		w("None.\n\n")
	} else {
		w("| CVE | Product | Line | Verdict | Change | Page before | Page now |\n|---|---|---|---|---|---|---|\n")
		for i, c := range r.updated {
			if i == maxRows {
				w("\nAnd %d more.\n", len(r.updated)-maxRows)
				break
			}
			w("| %s | %s | %s | %s | %s | %s | %s |\n", md(c.new.CVE, 20), md(productName(c.new.Product), 120), md(orNone(c.new.Line), 64),
				md(c.new.Verdict, 20), md(c.what, 120), pageRef(c.old.URL), pageRef(c.new.URL))
		}
		w("\n")
	}

	w("## Removed items\n\nNone: this run never removes a reviewed item.\n\n")

	w("## Held back: conflicts\n\n")
	if len(r.conflicts) == 0 {
		w("None.\n\n")
	} else {
		w("The same release line with opposite verdicts. Nothing on these lines changes until the conflict is settled by hand.\n\n")
		w("| CVE | Product | Line | Verdict | Contributors | Where | Page | Quote |\n|---|---|---|---|---|---|---|---|\n")
		n := 0
		for _, c := range r.conflicts {
			for _, e := range c.sides {
				if n == maxRows {
					break
				}
				n++
				w("| %s | %s | %s | %s | %d | %s | %s | %s |\n", md(c.cve, 20), md(c.product, 120), md(c.line, 64), md(e.item.Verdict, 20),
					e.item.Contributors, md(e.why, 40), pageRef(e.item.URL), md(e.item.Quote, 300))
			}
		}
		w("\n")
	}

	w("## Held back: not affected without agreement\n\n")
	if len(r.held) == 0 {
		w("None.\n\n")
	} else {
		w("One box only, and its page is not on the vendor's own domain: these wait for a second box.\n\n")
		w("%s", itemHeader)
		for i, e := range r.held {
			if i == maxRows {
				w("\nAnd %d more.\n", len(r.held)-maxRows)
				break
			}
			e.why = "held"
			itemRow(e)
		}
		w("\n")
	}

	w("## Quotes not found\n\n")
	if len(r.notFound) == 0 {
		w("None.\n\n")
	} else {
		w("| CVE | Product | Verdict | Page | Result | File |\n|---|---|---|---|---|---|\n")
		for i, n := range r.notFound {
			if i == maxRows {
				w("\nAnd %d more.\n", len(r.notFound)-maxRows)
				break
			}
			w("| %s | %s | %s | %s | %s | %s |\n", md(n.item.CVE, 20), md(productName(n.item.Product), 120), md(n.item.Verdict, 20),
				pageRef(n.item.URL), md(n.where, 60), md(n.item.file, 120))
		}
		w("\n")
	}

	w("## Pages that failed\n\n")
	if len(r.failed) == 0 {
		w("None.\n\n")
	} else {
		w("Their items stay out of this run and are tried again on the next one.\n\n| Page | Items | Why |\n|---|---|---|\n")
		for i, f := range r.failed {
			if i == maxRows {
				w("\nAnd %d more.\n", len(r.failed)-maxRows)
				break
			}
			w("| %s | %d | %s |\n", pageRef(f.url), f.items, md(f.note, 120))
		}
		w("\n")
	}
	if len(r.recordsFailed) > 0 {
		w("CVE records that could not be read: %s.\n\n", md(strings.Join(first(r.recordsFailed, maxRows), ", "), 4000))
	}

	w("## Rejected files and items\n\n")
	if len(r.subs.rejected) == 0 {
		w("None.\n")
	} else {
		w("| File | Item | Reason |\n|---|---|---|\n")
		for i, x := range r.subs.rejected {
			if i == maxRows {
				w("\nAnd %d more.\n", len(r.subs.rejected)-maxRows)
				break
			}
			item := "the whole file"
			if x.index >= 0 {
				item = strconv.Itoa(x.index)
			}
			w("| %s | %s | %s |\n", md(x.file, 120), item, md(x.reason, 120))
		}
	}
	return b.String()
}

func appliesTo(it communityfeed.Item) string {
	if it.AppliesTo != communityfeed.AppliesRanges {
		return "the line"
	}
	var rs []string
	for _, r := range it.Ranges {
		switch {
		case r.Fixed != "":
			rs = append(rs, r.Introduced+" to before "+r.Fixed)
		case r.LastAffected != "":
			rs = append(rs, r.Introduced+" to "+r.LastAffected)
		}
	}
	return strings.Join(rs, "; ")
}

func rejectedItems(rs []rejection) int {
	n := 0
	for _, r := range rs {
		if r.index >= 0 {
			n++
		}
	}
	return n
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func first(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

package main

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/knt048/vedette/core/communityfeed"
)

// maxRows is the rows of one table in the summary; the rest are counted.
const maxRows = 100

// maxSummaryBytes is what the workflow keeps of the summary (its first 60,000 bytes); summaryRoom is left for the headings and notes
// of the sections after a long table, so a long table never pushes a later section out.
const (
	maxSummaryBytes = 60_000
	summaryRoom     = 6_000
)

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
	// table writes n rows, at most maxRows, while they leave summaryRoom of maxSummaryBytes, and counts the others.
	table := func(header string, n int, row func(i int) string) {
		w("%s", header)
		for i := range n {
			line := row(i)
			if i == maxRows || b.Len()+len(line) > maxSummaryBytes-summaryRoom {
				w("\nAnd %d more not shown (the summary keeps under %d bytes; the feed file's diff has every item).\n", n-i, maxSummaryBytes)
				break
			}
			b.WriteString(line)
		}
		w("\n")
	}
	w("# Research feed: proposed update\n\n")
	if len(r.added) == 0 && len(r.updated) == 0 && len(r.withdrawn) == 0 {
		w("The feed is unchanged (version %s).\n\n", md(orNone(r.oldVersion), 64))
	} else {
		w("Version %s, after %s: %d new, %d changed and %d removed items, %d in all.\n\n", md(r.newVersion, 64), md(orNone(r.oldVersion), 64),
			len(r.added), len(r.updated), len(r.withdrawn), r.feedItems+len(r.added)-len(r.withdrawn))
	}
	w("A submission never removes or replaces a reviewed item: an item no submission repeats stays as it is, a repeated one can only gain contributors or the evidence of a newer CVE record. An item leaves the feed only through a withdrawal in the maintainer's own files (maintainer/), which also keeps boxes from adding it back.\n\n")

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
		{"Held back: needs a second box or the vendor's page", strconv.Itoa(len(r.held))},
		{"Held back: conflicts", strconv.Itoa(len(r.conflicts))},
		{"Removed items (withdrawn by the feed's maintainer)", strconv.Itoa(len(r.withdrawn))},
		{"Withdrawals read", strconv.Itoa(len(r.withdrawals))},
		{"Withdrawals rejected", strconv.Itoa(rejectedWithdrawals(r.subs.rejected))},
		{"Boxes held back by a withdrawal", strconv.Itoa(heldByWithdrawals(r.withdrawals))},
		{"CVE records that could not be read", strconv.Itoa(len(r.recordsFailed))},
		{"Valid questions", strconv.Itoa(r.questions.asked)},
		{"Questions rejected", strconv.Itoa(rejectedQuestions(r.subs.rejected))},
		{"Unresolved CVE questions (unresolved/, feed/questions.json)", strconv.Itoa(openCount(r.questions))},
		{"Questions the feed answers", strconv.Itoa(r.questions.answered)},
		{"Questions whose CVE record changed since", strconv.Itoa(r.questions.changed)},
		{"Community items and files (community/)", strconv.Itoa(len(r.community))},
		{"Community items accepted this run", strconv.Itoa(communityAccepted(r.community))},
	}
	for _, row := range rows {
		w("| %s | %s |\n", row[0], row[1])
	}
	w("\n")

	if r.cnasFailed != "" {
		w("No page counted as a vendor's own domain this run (the CVE Program's CNA list: %s).\n\n", md(r.cnasFailed, 120))
	} else if r.cnasDigest != "" {
		w("The CVE Program's CNA list read this run: %d CNAs, sha256 %s.\n\n", r.cnas, md(r.cnasDigest, 64))
	}
	if r.questions.kevFailed != "" {
		w("The open questions are not marked exploited: %s.\n\n", md(r.questions.kevFailed, 120))
	}
	if r.questions.cut > 0 {
		w("%d open questions past the first %d are not listed.\n\n", r.questions.cut, maxOpenQuestions)
	}

	w("## Community answers\n\n")
	if len(r.community) == 0 {
		w("None.\n\n")
	} else {
		w("Files under community/ on main, proposed by anyone with a pull request: checked like a box's submission (the page read again, the quote checked, the same rules to enter the feed), never taken on the maintainer's word. Each counts as one contributor.\n\n")
		table("| File | Item | CVE | Product | Verdict | Applies to | Page | Result |\n|---|---|---|---|---|---|---|---|\n", len(r.community), func(i int) string {
			c := r.community[i]
			item, cve, product, verdict, applies, page := "the whole file", "", "", "", "", ""
			if c.index >= 0 {
				item = strconv.Itoa(c.index)
			}
			if c.item != nil {
				cve, product, verdict, applies, page = c.item.CVE, productName(c.item.Product), c.item.Verdict, appliesTo(*c.item), pageRef(c.item.URL)
			}
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %s |\n", md(c.file, 120), item, md(cve, 20), md(product, 120), md(verdict, 20),
				md(applies, 120), page, md(c.result, 200))
		})
	}

	w("## Held back: conflicts\n\n")
	if len(r.conflicts) == 0 {
		w("None.\n\n")
	} else {
		w("The same release line with opposite verdicts. Nothing on these lines changes until the conflict is settled by hand.\n\n")
		type side struct {
			c *conflict
			e entry
		}
		var sides []side
		for i := range r.conflicts {
			for _, e := range r.conflicts[i].sides {
				sides = append(sides, side{&r.conflicts[i], e})
			}
		}
		table("| CVE | Product | Line | Verdict | Contributors | Where | Page | Quote |\n|---|---|---|---|---|---|---|---|\n", len(sides), func(i int) string {
			c, e := sides[i].c, sides[i].e
			return fmt.Sprintf("| %s | %s | %s | %s | %d | %s | %s | %s |\n", md(c.cve, 20), md(c.product, 120), md(c.line, 64), md(e.item.Verdict, 20),
				e.item.Contributors, md(e.why, 40), pageRef(e.item.URL), md(e.item.Quote, 300))
		})
	}

	itemHeader := "| CVE | Product | Line | Verdict | Applies to | Contributors | Sent | Page | Names the CVE | Accepted by | Quote |\n|---|---|---|---|---|---|---|---|---|---|---|\n"
	itemRow := func(e entry) string {
		names := map[string]string{"yes": "yes", "no": "**no**", "": "not read now"}[e.namesCVE]
		page := pageRef(e.item.URL)
		if e.item.URL == communityfeed.RecordURL(e.item.CVE) {
			page, names = "the CVE record", "yes"
		}
		return fmt.Sprintf("| %s | %s | %s | %s | %s | %d | %s | %s | %s | %s | %s |\n", md(e.item.CVE, 20), md(productName(e.item.Product), 120),
			md(orNone(e.item.Line), 64), md(e.item.Verdict, 20), md(appliesTo(e.item.Item), 120), e.item.Contributors, md(cmp.Or(e.sent, "-"), 120),
			page, names, md(e.why, 120), md(e.item.Quote, 300))
	}

	w("## New items\n\n")
	if len(r.added) == 0 {
		w("None.\n\n")
	} else {
		w("Open a sample of the pages, and every page on a domain you do not recognise: the quote must be there and say what the item says. The not affected items come first, then the other items that make some versions not affected (ranges with an end, a fixed line), then the items whose page does not name the CVE. Sent: the first and last day the copies arrived, and whether two boxes sent identical copies (the same page, quote, model and research day), which may be one sender under two ids.\n\n")
		added := slices.Clone(r.added)
		slices.SortStableFunc(added, func(a, b entry) int { return cmp.Compare(lookRank(a), lookRank(b)) })
		table(itemHeader, len(added), func(i int) string { return itemRow(added[i]) })
	}

	w("## Changed items\n\n")
	if len(r.updated) == 0 {
		w("None.\n\n")
	} else {
		table("| CVE | Product | Line | Verdict | Change | Page before | Page now |\n|---|---|---|---|---|---|---|\n", len(r.updated), func(i int) string {
			c := r.updated[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |\n", md(c.new.CVE, 20), md(productName(c.new.Product), 120), md(orNone(c.new.Line), 64),
				md(c.new.Verdict, 20), md(c.what, 120), pageRef(c.old.URL), pageRef(c.new.URL))
		})
	}

	withdrawnRow := func(it communityfeed.Item, wd *withdrawal, last string) string {
		return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", md(it.CVE, 20), md(productName(it.Product), 120), md(orNone(it.Line), 64),
			md(it.Verdict, 20), md(appliesTo(it), 120), md(wd.at, 10), md(wd.reason, 300), md(last, 120), md(fmt.Sprintf("%s, %d", wd.file, wd.index), 140))
	}
	w("## Removed items\n\n")
	if len(r.withdrawn) == 0 {
		w("None.\n\n")
	} else {
		w("Withdrawn by the feed's maintainer: every item that states the same fact leaves the feed, and a box that sends it again is held back. A receiving box closes a finding that only these items opened.\n\n")
		table("| CVE | Product | Line | Verdict | Applies to | Withdrawn on | Reason | Contributors | Withdrawal |\n|---|---|---|---|---|---|---|---|---|\n",
			len(r.withdrawn), func(i int) string {
				x := r.withdrawn[i]
				return withdrawnRow(x.item.Item, x.w, fmt.Sprint(x.item.Contributors))
			})
	}

	w("## Withdrawals\n\n")
	if len(r.withdrawals) == 0 {
		w("None.\n\n")
	} else {
		w("Every withdrawal in the maintainer's own files and what it did this run. A withdrawal stays in force while its file is there; the maintainer publishes the fact again with their own item researched on a later day, or by deleting the withdrawal.\n\n")
		table("| CVE | Product | Line | Verdict | Applies to | Withdrawn on | Reason | Result | Withdrawal |\n|---|---|---|---|---|---|---|---|---|\n",
			len(r.withdrawals), func(i int) string {
				wd := r.withdrawals[i]
				return withdrawnRow(wd.item, wd, wd.result())
			})
	}

	w("## Held back: needs a second box or the vendor's page\n\n")
	if len(r.held) == 0 {
		w("None.\n\n")
	} else {
		w("Readings that make some versions not affected (not affected, ranges with an end, a fixed line) with fewer than two boxes on pages the CVE record references, and no checked quote on the vendor's own page naming the CVE: these wait for another box.\n\n")
		table(itemHeader, len(r.held), func(i int) string {
			e := r.held[i]
			e.why = "held"
			return itemRow(e)
		})
	}

	w("## Quotes not found\n\n")
	if len(r.notFound) == 0 {
		w("None.\n\n")
	} else {
		table("| CVE | Product | Verdict | Page | Result | File |\n|---|---|---|---|---|---|\n", len(r.notFound), func(i int) string {
			n := r.notFound[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n", md(n.item.CVE, 20), md(productName(n.item.Product), 120), md(n.item.Verdict, 20),
				pageRef(n.item.URL), md(n.where, 60), md(n.item.file, 120))
		})
	}

	w("## Pages that failed\n\n")
	if len(r.failed) == 0 {
		w("None.\n\n")
	} else {
		w("Their items stay out of this run and are tried again on the next one.\n\n")
		table("| Page | Items | Why |\n|---|---|---|\n", len(r.failed), func(i int) string {
			f := r.failed[i]
			return fmt.Sprintf("| %s | %d | %s |\n", pageRef(f.url), f.items, md(f.note, 120))
		})
	}
	if len(r.recordsFailed) > 0 {
		w("CVE records that could not be read: %s.\n\n", md(strings.Join(first(r.recordsFailed, 20), ", "), 600))
	}

	w("## Rejected files, items and questions\n\n")
	if len(r.subs.rejected) == 0 {
		w("None.\n")
	} else {
		table("| File | Item | Reason |\n|---|---|---|\n", len(r.subs.rejected), func(i int) string {
			x := r.subs.rejected[i]
			item := "the whole file"
			if x.index >= 0 {
				item = strconv.Itoa(x.index)
			}
			if x.question {
				item = "question " + item
			}
			if x.withdrawal {
				item = "withdrawal " + item
			}
			return fmt.Sprintf("| %s | %s | %s |\n", md(x.file, 120), item, md(x.reason, 120))
		})
	}
	out := b.String()
	if len(out) > maxSummaryBytes { // only the fixed headings can still exceed it; cut at a line
		out = out[:strings.LastIndexByte(out[:maxSummaryBytes], '\n')+1]
	}
	return out
}

// lookRank orders the new items for the reviewer: not affected first (the verdict a poisoned submission wants), then the other
// readings that make some versions not affected, then those whose page does not name the CVE, then the rest.
func lookRank(e entry) int {
	switch {
	case e.item.Verdict == communityfeed.VerdictNotAffected:
		return 0
	case needsAgreement(e.item.Item):
		return 1
	case e.namesCVE == "no":
		return 2
	}
	return 3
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
		if r.index >= 0 && !r.question && !r.withdrawal {
			n++
		}
	}
	return n
}

func rejectedQuestions(rs []rejection) int {
	n := 0
	for _, r := range rs {
		if r.question {
			n++
		}
	}
	return n
}

func rejectedWithdrawals(rs []rejection) int {
	n := 0
	for _, r := range rs {
		if r.withdrawal {
			n++
		}
	}
	return n
}

func heldByWithdrawals(ws []*withdrawal) int {
	n := 0
	for _, w := range ws {
		n += w.held
	}
	return n
}

func communityAccepted(rs []communityResult) int {
	n := 0
	for _, r := range rs {
		if strings.HasPrefix(r.result, "accepted: ") {
			n++
		}
	}
	return n
}

func openCount(q questionsReport) int {
	if q.file == nil {
		return 0
	}
	return len(q.file.Questions)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func first[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

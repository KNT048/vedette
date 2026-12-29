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
				w("\nAnd %d more not shown (the summary keeps under %d bytes; the feed file's diff has every claim).\n", n-i, maxSummaryBytes)
				break
			}
			b.WriteString(line)
		}
		w("\n")
	}
	w("# Research feed: proposed update\n\n")
	if len(r.added) == 0 && len(r.updated) == 0 && len(r.withdrawn) == 0 && len(r.leftOut) == 0 {
		w("The feed is unchanged (version %s).\n\n", md(orNone(r.oldVersion), 64))
	} else {
		w("Version %s, after %s: %d new, %d changed and %d removed claims, %d in all.\n\n", md(r.newVersion, 64), md(orNone(r.oldVersion), 64),
			len(r.added), len(r.updated), len(r.withdrawn)+len(r.leftOut), r.feedClaims+len(r.added)-len(r.withdrawn))
	}
	w("A submission never removes or replaces a reviewed claim: a claim no submission repeats stays as it is, a repeated one can only gain contributors or the evidence of a newer CVE record. A claim leaves the feed only through a withdrawal in the maintainer's own files (maintainer/), which also keeps boxes from adding it back, or when the rules every claim must pass became stricter and its quote no longer carries its versions. Claims are listed by CVE, then product; a product with both affected and unaffected claims of the CVE is flagged (look at them together: no overlap is computed here, a receiving box judges a product's ranges together).\n\n")

	w("## Counts\n\n| What | Count |\n|---|---|\n")
	rows := [][2]string{
		{"Submission files read", strconv.Itoa(r.subs.files)},
		{"Files rejected", strconv.Itoa(r.subs.badFiles)},
		{"Valid claims", strconv.Itoa(len(r.subs.claims))},
		{"Claims rejected", strconv.Itoa(rejectedClaims(r.subs.rejected))},
		{"Pages read", strconv.Itoa(r.pagesRead)},
		{"Pages that failed", strconv.Itoa(len(r.failed))},
		{"Quotes already in the reviewed feed (not fetched again)", strconv.Itoa(r.alreadyChecked)},
		{"Quotes not found", strconv.Itoa(len(r.notFound))},
		{"Distinct facts with a checked quote", strconv.Itoa(r.groups)},
		{"New claims", strconv.Itoa(len(r.added))},
		{"Changed claims", strconv.Itoa(len(r.updated))},
		{"Held back: needs a second box or the vendor's page", strconv.Itoa(len(r.held))},
		{"Held back: conflicts", strconv.Itoa(len(r.conflicts))},
		{"Removed claims (withdrawn by the feed's maintainer)", strconv.Itoa(len(r.withdrawn))},
		{"Removed claims (the quote does not carry the versions, by today's rules)", strconv.Itoa(len(r.leftOut))},
		{"Withdrawals read", strconv.Itoa(len(r.withdrawals))},
		{"Withdrawals rejected", strconv.Itoa(rejectedWithdrawals(r.subs.rejected))},
		{"Boxes held back by a withdrawal", strconv.Itoa(heldByWithdrawals(r.withdrawals))},
		{"CVE records that could not be read", strconv.Itoa(len(r.recordsFailed))},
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

	w("## Held back: conflicts\n\n")
	if len(r.conflicts) == 0 {
		w("None.\n\n")
	} else {
		w("The same bounds, or one page's default, stated both affected and unaffected. Nothing on these points changes until the conflict is settled by hand.\n\n")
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
		table("| CVE | Product | Claim | Status | Contributors | Where | Page | Quote |\n|---|---|---|---|---|---|---|---|\n", len(sides), func(i int) string {
			c, e := sides[i].c, sides[i].e
			return fmt.Sprintf("| %s | %s | %s | %s | %d | %s | %s | %s |\n", md(c.cve, 20), md(c.product, 120), md(c.what, 200), md(e.claim.Status, 20),
				e.claim.Contributors, md(e.why, 40), pageRef(e.claim.URL), md(e.claim.Quote, 300))
		})
	}

	claimHeader := "| CVE | Product | Both statuses | Scheme | Claim | Contributors | Sent | Page | Names the CVE | Accepted by | Quote |\n|---|---|---|---|---|---|---|---|---|---|---|\n"
	claimRow := func(e entry) string {
		names := map[string]string{"yes": "yes", "no": "**no**", "": "not read now"}[e.namesCVE]
		page := pageRef(e.claim.URL)
		if e.claim.URL == communityfeed.RecordURL(e.claim.CVE) {
			page, names = "the CVE record", "yes"
		}
		both := "-"
		if e.both {
			both = "**yes**"
		}
		return fmt.Sprintf("| %s | %s | %s | %s | %s | %d | %s | %s | %s | %s | %s |\n", md(e.claim.CVE, 20), md(productName(e.claim.Product), 120), both,
			md(e.claim.Scheme, 30), md(claimText(e.claim.Fact), 200), e.claim.Contributors, md(cmp.Or(e.sent, "-"), 120), page, names, md(e.why, 120),
			md(e.claim.Quote, 300))
	}

	w("## New claims\n\n")
	if len(r.added) == 0 {
		w("None.\n\n")
	} else {
		w("Open a sample of the pages, and every page on a domain you do not recognise: the quote must be there and state the claim for the product. By CVE, then product: the unaffected claims and the defaults first within a product, then the claims whose page does not name the CVE. Sent: the first and last day the copies arrived, and whether two boxes sent identical copies (the same page, quote, model and research day), which may be one sender under two ids.\n\n")
		added := slices.Clone(r.added)
		sortEntries(added)
		table(claimHeader, len(added), func(i int) string { return claimRow(added[i]) })
	}

	w("## Changed claims\n\n")
	if len(r.updated) == 0 {
		w("None.\n\n")
	} else {
		table("| CVE | Product | Claim | Change | Page before | Page now |\n|---|---|---|---|---|---|\n", len(r.updated), func(i int) string {
			c := r.updated[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n", md(c.new.CVE, 20), md(productName(c.new.Product), 120), md(claimText(c.new.Fact), 200),
				md(c.what, 120), pageRef(c.old.URL), pageRef(c.new.URL))
		})
	}

	withdrawnRow := func(f communityfeed.Fact, wd *withdrawal, last string) string {
		return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |\n", md(f.CVE, 20), md(productName(f.Product), 120), md(claimText(f), 200),
			md(wd.at, 10), md(wd.reason, 300), md(last, 120), md(fmt.Sprintf("%s, %d", wd.file, wd.index), 140))
	}
	w("## Removed claims\n\n")
	if len(r.withdrawn) == 0 {
		w("None.\n\n")
	} else {
		w("Withdrawn by the feed's maintainer: every claim that states the same fact leaves the feed, and a box that sends it again is held back. A receiving box closes a finding that only these claims opened.\n\n")
		table("| CVE | Product | Claim | Withdrawn on | Reason | Contributors | Withdrawal |\n|---|---|---|---|---|---|---|\n",
			len(r.withdrawn), func(i int) string {
				x := r.withdrawn[i]
				return withdrawnRow(x.claim.Fact, x.w, fmt.Sprint(x.claim.Contributors))
			})
	}

	if len(r.leftOut) > 0 {
		w("## Removed claims: the quote does not carry the versions\n\n")
		table("| CVE | Product | Claim | Quote |\n|---|---|---|---|\n", len(r.leftOut), func(i int) string {
			c := r.leftOut[i]
			return fmt.Sprintf("| %s | %s | %s | %s |\n", md(c.CVE, 20), md(productName(c.Product), 120), md(claimText(c.Fact), 200), md(c.Quote, 300))
		})
	}

	w("## Withdrawals\n\n")
	if len(r.withdrawals) == 0 {
		w("None.\n\n")
	} else {
		w("Every withdrawal in the maintainer's own files and what it did this run. A withdrawal stays in force while its file is there; the maintainer publishes the fact again by deleting the withdrawal.\n\n")
		table("| CVE | Product | Claim | Withdrawn on | Reason | Result | Withdrawal |\n|---|---|---|---|---|---|---|\n",
			len(r.withdrawals), func(i int) string {
				wd := r.withdrawals[i]
				return withdrawnRow(wd.fact, wd, wd.result())
			})
	}

	w("## Held back: needs a second box or the vendor's page\n\n")
	if len(r.held) == 0 {
		w("None.\n\n")
	} else {
		w("Unaffected ranges with fewer than two boxes on pages the CVE record references and no checked quote on the vendor's own page naming the CVE, and defaults with no checked quote on the vendor's own page: these wait for another box or the vendor's page.\n\n")
		held := slices.Clone(r.held)
		sortEntries(held)
		table(claimHeader, len(held), func(i int) string {
			e := held[i]
			e.why = "held"
			return claimRow(e)
		})
	}

	w("## Quotes not found\n\n")
	if len(r.notFound) == 0 {
		w("None.\n\n")
	} else {
		table("| CVE | Product | Claim | Page | Result | File |\n|---|---|---|---|---|---|\n", len(r.notFound), func(i int) string {
			n := r.notFound[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n", md(n.claim.CVE, 20), md(productName(n.claim.Product), 120), md(claimText(n.claim.Fact), 200),
				pageRef(n.claim.URL), md(n.where, 60), md(n.claim.file, 120))
		})
	}

	w("## Pages that failed\n\n")
	if len(r.failed) == 0 {
		w("None.\n\n")
	} else {
		w("Their claims stay out of this run and are tried again on the next one.\n\n")
		table("| Page | Claims | Why |\n|---|---|---|\n", len(r.failed), func(i int) string {
			f := r.failed[i]
			return fmt.Sprintf("| %s | %d | %s |\n", pageRef(f.url), f.claims, md(f.note, 120))
		})
	}
	if len(r.recordsFailed) > 0 {
		w("CVE records that could not be read: %s.\n\n", md(strings.Join(first(r.recordsFailed, 20), ", "), 600))
	}

	w("## Rejected files and claims\n\n")
	if len(r.subs.rejected) == 0 {
		w("None.\n")
	} else {
		table("| File | Claim | Reason |\n|---|---|---|\n", len(r.subs.rejected), func(i int) string {
			x := r.subs.rejected[i]
			which := "the whole file"
			if x.index >= 0 {
				which = strconv.Itoa(x.index)
			}
			if x.withdrawal {
				which = "withdrawal " + which
			}
			return fmt.Sprintf("| %s | %s | %s |\n", md(x.file, 120), which, md(x.reason, 120))
		})
	}
	out := b.String()
	if len(out) > maxSummaryBytes { // only the fixed headings can still exceed it; cut at a line
		out = out[:strings.LastIndexByte(out[:maxSummaryBytes], '\n')+1]
	}
	return out
}

// sortEntries orders claims by CVE, then product; within a product what a reviewer looks at first: an unaffected claim or a default
// (what a poisoned submission wants), then a claim whose page does not name the CVE, then the rest, each by its fact.
func sortEntries(es []entry) {
	look := func(e entry) int {
		switch {
		case needsAgreement(e.claim.Fact):
			return 0
		case e.namesCVE == "no":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(es, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.claim.CVE, b.claim.CVE), cmp.Compare(productName(a.claim.Product), productName(b.claim.Product)),
			cmp.Compare(look(a), look(b)), cmp.Compare(communityfeed.GroupKey(a.claim.Fact), communityfeed.GroupKey(b.claim.Fact)))
	})
}

func rejectedClaims(rs []rejection) int {
	n := 0
	for _, r := range rs {
		if r.index >= 0 && !r.withdrawal {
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

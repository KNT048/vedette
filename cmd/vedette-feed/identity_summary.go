package main

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// identitySummary is the identity step's Markdown summary for the maintainer, who reviews every new mapping before signing the file.
// Text from submissions goes through md (never markup, links or mentions).
func identitySummary(r *idReport) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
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
	w("# Identity feed: proposed update\n\n")
	if len(r.added) == 0 && len(r.removed) == 0 {
		w("The identity feed is unchanged (version %s).\n\n", md(orNone(r.oldVersion), 64))
	} else {
		w("Version %s, after %s: %d new and %d removed mappings, %d in all. Review every new mapping below before signing.\n\n",
			md(r.newVersion, 64), md(orNone(r.oldVersion), 64), len(r.added), len(r.removed), r.feedItems)
	}
	w("An item is published only after its first stored day ended %d hours before the run, and only when a CVE it carries names its product key in the public data (the CISA KEV catalogue, the CVE record, or NVD). A submission never removes or replaces a published mapping; a mapping leaves the feed only through a withdrawal in the maintainer's own identity files. Contributors are informational.\n\n",
		int(identityHold.Hours()))

	w("## Counts\n\n| What | Count |\n|---|---|\n")
	rows := [][2]string{
		{"Files read", strconv.Itoa(r.subs.files)},
		{"Files rejected", strconv.Itoa(r.subs.badFiles)},
		{"Valid items", strconv.Itoa(len(r.subs.items))},
		{"Items rejected", strconv.Itoa(rejectedClaims(r.subs.rejected))},
		{"New mappings", strconv.Itoa(len(r.added))},
		{"Removed mappings (withdrawn)", strconv.Itoa(len(r.removed))},
		{"Conflicts", strconv.Itoa(len(r.conflicts))},
		{"Pending: hold", strconv.Itoa(len(r.pendingHold))},
		{"Pending: public data not read", strconv.Itoa(len(r.pendingFetch))},
		{"Refused: " + reasonNotPublic, strconv.Itoa(len(r.refusedKey))},
		{"Withdrawals read", strconv.Itoa(len(r.withdrawals))},
		{"Withdrawals rejected", strconv.Itoa(rejectedWithdrawals(r.subs.rejected))},
		{"Verdicts from the known-keys file", strconv.Itoa(r.checks.cached)},
		{"New verdicts", strconv.Itoa(r.checks.newVerdict)},
		{"CVE records fetched", strconv.Itoa(r.checks.records)},
		{"NVD requests", strconv.Itoa(r.checks.nvd)},
	}
	for _, row := range rows {
		w("| %s | %s |\n", row[0], row[1])
	}
	w("\n")
	if r.checks.kevRead != "" {
		w("The KEV catalogue: %s.\n\n", md(r.checks.kevRead, 120))
	}

	itemHeader := "| Publisher | Name | Maps to | CVE | Found in | Contributors | First stored | Note |\n|---|---|---|---|---|---|---|---|\n"
	itemRow := func(e idEntry) string {
		it := e.item
		return fmt.Sprintf("| %s | %s | %s | %s | %s | %d | %s | %s |\n", md(orNone(it.Publisher), 200), md(it.Name, 200),
			md(keyText(it.MapsTo), 220), md(it.CVE, 24), md(orNone(e.source), 10), it.Contributors, md(orNone(it.First), 10), md(e.note, 200))
	}
	section := func(title, intro string, es []idEntry) {
		w("## %s\n\n", title)
		if len(es) == 0 {
			w("None.\n\n")
			return
		}
		if intro != "" {
			w("%s\n\n", intro)
		}
		table(itemHeader, len(es), func(i int) string { return itemRow(es[i]) })
	}
	section("New mappings", "Each line is a mapping boxes will use without asking their own model. Note: the mapping of the same name this run removed, if any.", r.added)
	section("Removed mappings (withdrawn)", "Note: the withdrawal's reason.", r.removed)

	w("## Conflicts\n\n")
	if len(r.conflicts) == 0 {
		w("None.\n\n")
	} else {
		w("One publisher and name mapped to more than one product. A published mapping is kept and its challengers are listed; with none published, nothing is published until the maintainer withdraws the wrong sides.\n\n")
		type side struct {
			c    *idConflict
			what string
			e    idEntry
		}
		var sides []side
		for i := range r.conflicts {
			c := &r.conflicts[i]
			for _, k := range c.kept {
				sides = append(sides, side{c, "published, kept", idEntry{item: k}})
			}
			what := "held: no side published"
			if len(c.kept) > 0 {
				what = "challenger, not published"
			}
			for _, e := range c.sides {
				sides = append(sides, side{c, what, e})
			}
		}
		table("| Publisher | Name | Side | Maps to | CVE | Found in | Contributors | First stored |\n|---|---|---|---|---|---|---|---|\n", len(sides), func(i int) string {
			s := sides[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %d | %s |\n", md(orNone(s.c.publisher), 200), md(s.c.name, 200), s.what,
				md(keyText(s.e.item.MapsTo), 220), md(s.e.item.CVE, 24), md(orNone(s.e.source), 10), s.e.item.Contributors, md(orNone(s.e.item.First), 10))
		})
	}

	section("Pending: public data not read", "Checked again on the next run.", r.pendingFetch)
	section("Pending: hold", "", r.pendingHold)
	section("Refused: "+reasonNotPublic, "No CVE the item carries names its product key in the public data.", r.refusedKey)

	w("## Rejected files and items\n\n")
	if len(r.subs.rejected) == 0 {
		w("None.\n\n")
	} else {
		by := map[string]int{}
		for _, x := range r.subs.rejected {
			by[x.reason]++
		}
		reasons := slices.SortedFunc(maps.Keys(by), func(a, b string) int { return cmp.Or(cmp.Compare(by[b], by[a]), strings.Compare(a, b)) })
		table("| Reason | Count |\n|---|---|\n", len(reasons), func(i int) string {
			return fmt.Sprintf("| %s | %d |\n", md(reasons[i], 200), by[reasons[i]])
		})
		rs := slices.Clone(r.subs.rejected)
		slices.SortStableFunc(rs, func(a, b rejection) int { return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.index, b.index)) })
		table("| File | Item | Reason |\n|---|---|---|\n", len(rs), func(i int) string {
			at := "whole file"
			if rs[i].index >= 0 {
				at = strconv.Itoa(rs[i].index)
			}
			return fmt.Sprintf("| %s | %s | %s |\n", md(rs[i].file, 120), at, md(rs[i].reason, 200))
		})
	}

	w("## Withdrawals in force\n\n")
	if len(r.withdrawals) == 0 {
		w("None.\n")
	} else {
		table("| File | Publisher | Name | Maps to | Withdrawn | Reason | Result |\n|---|---|---|---|---|---|---|\n", len(r.withdrawals), func(i int) string {
			x := r.withdrawals[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |\n", md(x.file, 120), md(orNone(x.ref.Publisher), 200), md(x.ref.Name, 200),
				md(keyText(x.ref.MapsTo), 220), md(x.at, 10), md(x.reason, 300), md(x.result(), 120))
		})
	}
	return b.String()
}

// identityLine is the identity step's line on standard output.
func identityLine(r *idReport) string {
	return fmt.Sprintf("vedette-feed identity: %d files, %d valid items, %d rejected; %d new, %d withdrawn, %d conflicts, %d pending, %d refused; version %s\n",
		r.subs.files, len(r.subs.items), len(r.subs.rejected), len(r.added), len(r.removed), len(r.conflicts),
		len(r.pendingHold)+len(r.pendingFetch), len(r.refusedKey), orNone(r.newVersion))
}

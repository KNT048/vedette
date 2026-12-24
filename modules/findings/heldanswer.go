package findings

import (
	"context"
	"regexp"
	"slices"
	"strings"
)

// Held answers: the AI answered "affected" or "not affected" with a quote the box found, and no rule of the box let it decide the
// version (verdictFor is ""). Such an answer is shown to a person as a proposal, with why Vedette did not take it by itself. It is read
// from the stored reading: it opens, holds and closes nothing, it is never applied to another line, and nothing is asked again.

// The starts of the reasons of the guards that keep an answer unsure, never a proposal.
const (
	// notProposed: the box's later-line check refused the "not affected" (releasedAfterFix).
	notProposed = "Not proposed as not affected: "
	// pageNotAboutCVE and pageOfSeveralCVEs: the cited page, or the quote's passage, is about another CVE (readingOfAnswer).
	pageNotAboutCVE   = "The page the AI read names neither "
	pageOfSeveralCVEs = "The page the AI read is about several CVEs"
	// ownRowOfRecord: the record has its own row of the product on the line, so another product's line decides nothing.
	ownRowOfRecord = "The record has a row of this product on line "
)

// heldVerdict is the verdict the reading proposes to a person for id, "" when it stays unsure or a rule decides it.
func (st LineStatement) heldVerdict(id CheckID) string {
	r := st.Research
	switch {
	case r == nil || st.IsCommunity() || st.RejectedBy != "" || st.declinedBy != "" || st.withheld || st.withdrawn():
		return ""
	case !st.QuoteFound || st.Quote == "" || st.Line != id.Line:
		return ""
	case r.Detail.Verdict != StatementAffected && r.Detail.Verdict != StatementNotAffected:
		return ""
	case st.verdictFor(id) != "":
		return ""
	// the quote is the record's, as the box digested it, or on the vendor's own page
	case st.URL == "" && r.QuoteCheck != QuoteDigest || st.URL != "" && !st.VendorPage:
		return ""
	case strings.HasPrefix(st.Reason, notProposed) || strings.HasPrefix(st.Reason, pageNotAboutCVE) || strings.HasPrefix(st.Reason, pageOfSeveralCVEs) ||
		strings.HasPrefix(st.Reason, ownRowOfRecord):
		return ""
	// an unsure reading of a page stored without the guard marks may never have had the page checked
	case st.URL != "" && st.Status == StatementUnsure && !r.Detail.Guarded:
		return ""
	case r.Detail.OwnRow:
		return ""
	case r.Detail.Verdict == StatementAffected && st.quoteSaysNotAffected(id):
		return ""
	case r.Detail.Verdict == StatementNotAffected && st.quoteSaysAffected(id):
		return ""
	}
	return r.Detail.Verdict
}

// heldReason is what a held answer is shown with: that the box could not check it, and the AI's own reason, without the words an
// inference was kept back with (inferredNoLine). It does not say what the quote lacks: whether an answer rests on this product or on
// another one is the AI's own label, and a quote no rule reads ("upgrade to 2.55.1, 2.56.1 or above") may well name the version.
func (st LineStatement) heldReason() string {
	why := st.Reason
	if _, own, ok := strings.Cut(why, inferredNoLine); ok {
		why = own
	}
	return oneLine("Vedette could not check this answer by itself. "+why, 600)
}

// reFixedIn is the words before a release that states the fix ("fixed in Product 4.2").
var reFixedIn = regexp.MustCompile(`(?i)\b(?:fixed|patched|resolved|corrected)\s+in\b[^0-9]*$`)

// quoteSaysNotAffected says the quote, or a bound kept from it, places id's version outside the affected releases: past a "before X" on
// its train, past every release the quote names on its train, before the start of a range, or outside the reading's bounds.
func (st LineStatement) quoteSaysNotAffected(id CheckID) bool {
	if x := st.quotedFix(id); x != "" {
		if before, ok := versionBefore(id, x); ok && !before {
			return true
		}
	}
	if st.pastFix(id) {
		return true
	}
	if end, incl := cmpNonEmpty(st.FixedIn, st.Last), st.FixedIn == ""; end != "" {
		v, _, ok := judgeTextRanges([]textRange{{start: st.Introduced, end: end, endIncl: incl, quote: st.Quote}}, id.Version, id.Build, productScheme(id.Product))
		if ok && v == VerdictNotAffected {
			return true
		}
	} else if st.Introduced != "" {
		if before, ok := versionBefore(id, st.Introduced); ok && before {
			return true
		}
	}
	named, past := 0, 0
	for _, at := range reVersionToken.FindAllStringIndex(st.Quote, -1) {
		tok, head := st.Quote[at[0]:at[1]], st.Quote[:at[0]]
		if !onFixTrain(tok, id.Version) {
			continue
		}
		if m := reLowerBound.FindStringSubmatch(head); m != nil {
			if before, ok := versionBefore(id, tok); ok && before {
				return true
			}
			continue
		}
		named++
		atMost, ok := versionAtMost(id, tok)
		if !ok {
			continue
		}
		if before, _ := versionBefore(id, tok); !atMost || !before && reFixedIn.MatchString(head) {
			past++
		}
	}
	return named > 0 && past == named
}

// quoteSaysAffected says the quote, or a bound kept from it, places id's version inside the affected releases: within the reading's
// bounds, or before a fix or a "before X" the quote states on its train.
func (st LineStatement) quoteSaysAffected(id CheckID) bool {
	if st.insideQuoted(id) {
		return true
	}
	if end, incl := cmpNonEmpty(st.FixedIn, st.Last), st.FixedIn == ""; end != "" && onFixTrain(end, id.Version) {
		v, _, ok := judgeTextRanges([]textRange{{start: st.Introduced, end: end, endIncl: incl, quote: st.Quote}}, id.Version, id.Build, productScheme(id.Product))
		if ok && v == VerdictAffected {
			return true
		}
	}
	for _, at := range reVersionToken.FindAllStringIndex(st.Quote, -1) {
		tok, head := st.Quote[at[0]:at[1]], st.Quote[:at[0]]
		if !onFixTrain(tok, id.Version) || !reUpperBound.MatchString(head) && !reFixedIn.MatchString(head) {
			continue
		}
		if before, ok := versionBefore(id, tok); ok && before {
			return true
		}
	}
	return false
}

// recordSpeaksOfLine says the record's own row of product for a build of edition names a release of line: that row, not an AI answer,
// speaks for the line. A row whose bound is an address ("before https://…") states no release.
func recordSpeaksOfLine(rec CVERecordText, product, line, edition string) bool {
	rec.Rows = slices.DeleteFunc(slices.Clone(rec.Rows), func(r RecordRow) bool { return !r.forEdition(edition) || strings.Contains(r.Text, "://") })
	return ownRowOnLine(rec, product, line)
}

// withholds says a reading stored without the guard marks is kept from a person by the rows the question holds of its own product
// (as heal reads them).
func (q Question) withholds(st *LineStatement) bool {
	return st.Research != nil && !st.Research.Detail.Guarded && slices.ContainsFunc(q.undecidedRows(), func(r string) bool {
		return slices.ContainsFunc(reVersionToken.FindAllString(r, -1), func(tok string) bool { return tok == st.Line || dottedPrefix(st.Line, tok) })
	})
}

// declined is the person's rejection that covers a held answer (nil when none): of a reading that gave the same answer, stored after it
// or read from the same record and page (coverable), so a person is not asked the same thing twice.
func declined(sts []LineStatement, i int) *LineStatement {
	if sts[i].Research == nil {
		return nil
	}
	for j := range sts {
		if coverable(sts, j, i) && sts[j].Research != nil && sts[j].Research.Detail.Verdict == sts[i].Research.Detail.Verdict {
			return &sts[j]
		}
	}
	return nil
}

// researchItems is items as the research worker counts them: a row that was open before its stored answer became a proposal, and that
// an update its line needs covers, is left out as before (checkUnits), so showing held answers to a person asks the AI nothing more.
func (s *Service) researchItems(ctx context.Context, items []PossibleItem) []PossibleItem {
	held := func(it PossibleItem) bool { return it.State == PossibleProposal && it.Check != nil && it.Check.held }
	if !slices.ContainsFunc(items, held) {
		return items
	}
	open := slices.Clone(items)
	for i := range open {
		open[i].Deferred = nil
		if held(open[i]) {
			open[i].State = PossibleOpen
		}
	}
	if err := s.markDeferred(ctx, "", open); err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading what updates cover for the research failed", "error", err)
		return items
	}
	out := slices.Clone(items)
	for i := range out {
		if held(out[i]) {
			out[i].Deferred = open[i].Deferred
		}
	}
	return out
}

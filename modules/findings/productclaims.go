package findings

import (
	"net/url"
	"slices"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// The product's claims of a research (P-14): while the box shares its research, the answer lists what its sources state about the
// product on every release train (ResearchAnswer.Claims) and what a source says of the versions it lists no range for (Default). They
// are page facts, never this box's verdict: findings keeps each one whose quote the box found among what the research read, whose bounds
// it writes in the product's wire scheme (wireBounds) and whose quote names every bound (communityfeed.NamesBound), in the research's
// detail (ResearchDetail.Claims); a claim that fails is dropped alone. The share run sends them with the reading's own claim
// (SharedReadings), whatever the reading's verdict, never a reading another box shared, never a quote that is a row of the CVE record.
// A page's default goes only with its page's ranges: when one of them is dropped, or the page has none, its default is dropped too
// (a default says what the page's list leaves out, which a partial list cannot tell).

// researchClaims are the product claims of a research answer the box keeps (ResearchDetail.Claims), in the answer's order, each fact
// once: none when the product has no standard id (productCPE) or no wire scheme.
func researchClaims(cve, product string, rec CVERecordText, ans ResearchAnswer, now time.Time) []ResearchClaim {
	if len(ans.Claims) == 0 && !defaultStated(ans.Default) {
		return nil
	}
	cpe := productCPE(product, rec)
	scheme, canon := wireBounds(product)
	if cpe == "" || scheme == "" {
		return nil
	}
	base := communityfeed.Claim{Fact: communityfeed.Fact{CVE: cve, Product: communityfeed.Product{CPE: cpe}, Scheme: scheme},
		Model: communityfeed.ModelFamily(ans.Model), ResearchedAt: communityfeed.Day(now), RecordModified: communityfeed.RecordTime(rec.Modified)}
	var ranges, defaults []communityfeed.Claim
	dropped := map[string]bool{} // the pages a range of which was dropped
	for _, a := range ans.Claims {
		c, page, ok := answerRange(base, canon, a, rec.Refs)
		if !ok {
			dropped[page] = true
			continue
		}
		ranges = append(ranges, c)
	}
	if d := ans.Default; defaultStated(d) {
		c := base
		c.Status, c.Scope, c.QuoteCheck, c.Quote = d.Status, communityfeed.ScopeDefault, d.QuoteCheck, communityfeed.ClipQuote(d.Quote)
		if u, ok := claimURL(cve, d.URL, rec.Refs); ok && (d.QuoteCheck == QuoteTool || d.QuoteCheck == QuoteDigest) {
			c.URL = u
			defaults = append(defaults, c)
		}
	}
	var out []ResearchClaim
	seen := map[string]bool{}
	for _, c := range withPageDefaults(ranges, defaults, dropped) {
		if k := communityfeed.GroupKey(c.Fact); !seen[k] {
			seen[k] = true
			out = append(out, ResearchClaim{Status: c.Status, Scope: c.Scope, Scheme: c.Scheme, Introduced: c.Introduced, Fixed: c.Fixed,
				LastAffected: c.LastAffected, URL: c.URL, Quote: c.Quote, QuoteCheck: c.QuoteCheck})
		}
	}
	return out
}

// recordPage is a stored claim's page as claimURL reads it: "" for the CVE record's own page.
func recordPage(cve, u string) string {
	if u == communityfeed.RecordURL(cve) {
		return ""
	}
	return u
}

func defaultStated(d AnswerClaim) bool {
	return d.Status == communityfeed.StatusAffected || d.Status == communityfeed.StatusUnaffected
}

// answerRange is one range of the answer as a claim: its status, its page (the CVE record's page for the digest), its quote as the
// wire cuts it, found by the box among what the research read, and its bounds canonical in the scheme (canon) with the start the quote
// names (rangeStart). page is the claim's page whether or not it is kept; ok false when it fails any of it.
func answerRange(base communityfeed.Claim, canon func(string) string, a AnswerClaim, refs []RefLink) (c communityfeed.Claim, page string, ok bool) {
	c = base
	page, okURL := claimURL(c.CVE, a.URL, refs)
	if !okURL || a.Status != communityfeed.StatusAffected && a.Status != communityfeed.StatusUnaffected ||
		a.QuoteCheck != QuoteTool && a.QuoteCheck != QuoteDigest {
		return c, page, false
	}
	c.Status, c.Scope, c.URL, c.Quote, c.QuoteCheck = a.Status, communityfeed.ScopeRange, page, communityfeed.ClipQuote(a.Quote), a.QuoteCheck
	if a.Fixed != "" && a.LastAffected != "" || a.Introduced == "" && a.Fixed == "" && a.LastAffected == "" {
		return c, page, false // two ends, or no bound at all (that is a default, never a range)
	}
	for _, b := range []struct {
		in  string
		out *string
	}{{a.Fixed, &c.Fixed}, {a.LastAffected, &c.LastAffected}} {
		if b.in != "" {
			if *b.out = canon(b.in); *b.out == "" {
				return c, page, false // a bound the scheme cannot write in its canonical form: never guessed
			}
		}
	}
	intro := ""
	if a.Introduced != "" {
		if intro = canon(a.Introduced); intro == "" {
			return c, page, false
		}
	}
	if !rangeStart(&c, intro) || !communityfeed.Sendable(c) {
		return c, page, false
	}
	return c, page, true
}

// claimURL is the page a claim cites: the CVE record's page for a quote of the record (""), else the page's public address
// (communityfeed.PublicURL), ok false when it has none. An address with a query is cited only when it is itself a reference of the CVE
// record (refs): a page the research's fetch tool opened by an address the model wrote (a vendor's search for the installed release)
// could carry this box's own product and version in its query.
func claimURL(cve, u string, refs []RefLink) (string, bool) {
	if u == "" {
		return communityfeed.RecordURL(cve), true
	}
	out, ok := communityfeed.PublicURL(u)
	if !ok {
		return "", false
	}
	if p, err := url.Parse(out); err != nil || p.RawQuery != "" || p.ForceQuery {
		if err != nil || !slices.ContainsFunc(refs, func(r RefLink) bool { ref, ok := communityfeed.PublicURL(r.URL); return ok && ref == out }) {
			return "", false
		}
	}
	return out, true
}

// rangeStart sets the start of range c, whose end (canonical, "" for an open range), scheme and quote are set: intro (canonical, ""
// when the page states none) when the quote names it; else the branch the quote names that holds the end ("2.x before 2.17.1"); else the line start of the end when the quote names that line ("the 115 line is
// fixed in 115.12"); else "0" (every release before the end) when the quote names no release of another train
// (communityfeed.NamesBound), else the line start of the end (communityfeed.LineStart): a quote that lists the fixes of several trains
// says nothing of the trains before the end's own. An open range starts only where the quote names its start. ok false when no start
// fits.
func rangeStart(c *communityfeed.Claim, intro string) bool {
	named := communityfeed.QuoteReleases(c.Scheme, c.Quote)
	if intro != "" && slices.Contains(named, intro) {
		c.Introduced = intro
		return true
	}
	end := cmpNonEmpty(c.Fixed, c.LastAffected)
	if end == "" {
		return false
	}
	if b := communityfeed.EndBranch(c.Scheme, c.Quote, end); b != "" {
		c.Introduced = b
		return true
	}
	ls, lsOK := communityfeed.LineStart(c.Scheme, end)
	if lsOK && slices.Contains(named, ls) {
		c.Introduced = ls
		return true
	}
	if c.Introduced = "0"; communityfeed.NamesBound(*c) {
		return true
	}
	c.Introduced = ls
	return lsOK
}

// withPageDefaults is the ranges, then each default whose page has a range among them and none dropped (dropped: the pages a range of
// which was dropped).
func withPageDefaults(ranges, defaults []communityfeed.Claim, dropped map[string]bool) []communityfeed.Claim {
	out := slices.Clone(ranges)
	for _, d := range defaults {
		if !dropped[d.URL] && slices.ContainsFunc(ranges, func(r communityfeed.Claim) bool { return r.URL == d.URL }) {
			out = append(out, d)
		}
	}
	return out
}

// productClaims are the product claims a stored reading of the box's own research may share (ResearchDetail.Claims), as communityfeed
// claims of the record as it is now: none for a reading another box shared, a product with no standard id or another wire scheme than
// the one they were kept in; never a claim whose quote is a row of the CVE record or no words of the record it cites (mayLeave), nor one that no longer
// validates; a page's default only with its page's ranges (withPageDefaults).
func productClaims(st LineStatement, rec CVERecordText) []communityfeed.Claim {
	return detailClaims(st, rec, true)
}

// detailClaims is productClaims, with the rule on what the feed takes (mayLeave) only when leaving: a person's "no" covers the facts
// whatever they quote (refusals.facts).
func detailClaims(st LineStatement, rec CVERecordText, leaving bool) []communityfeed.Claim {
	if st.Research == nil || st.IsCommunity() || len(st.Research.Detail.Claims) == 0 {
		return nil
	}
	cpe := productCPE(st.Product, rec)
	scheme, _ := wireBounds(st.Product)
	if cpe == "" || scheme == "" {
		return nil
	}
	var ranges, defaults []communityfeed.Claim
	dropped := map[string]bool{}
	for _, rc := range st.Research.Detail.Claims {
		c := communityfeed.Claim{Fact: communityfeed.Fact{CVE: st.CVE, Product: communityfeed.Product{CPE: cpe}, Scheme: rc.Scheme, Status: rc.Status,
			Scope: rc.Scope, Introduced: rc.Introduced, Fixed: rc.Fixed, LastAffected: rc.LastAffected}, URL: rc.URL, Quote: rc.Quote,
			QuoteCheck: rc.QuoteCheck, Model: communityfeed.ModelFamily(st.Model), ResearchedAt: communityfeed.Day(st.AskedAt),
			RecordModified: communityfeed.RecordTime(rec.Modified)}
		_, okURL := claimURL(st.CVE, recordPage(st.CVE, rc.URL), rec.Refs)
		ok := okURL && rc.Scheme == scheme && (!leaving || mayLeave(rec, rc.URL, rc.Quote)) && communityfeed.Sendable(c)
		switch {
		case rc.Scope == communityfeed.ScopeDefault:
			if ok {
				defaults = append(defaults, c)
			}
		case ok:
			ranges = append(ranges, c)
		default:
			dropped[rc.URL] = true
		}
	}
	return withPageDefaults(ranges, defaults, dropped)
}

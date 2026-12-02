package communityfeed

import (
	"strings"

	"github.com/knt048/vedette/core/versionscheme"
)

// maxQuoteWords is the words of a quote NamesBound reads (a quote has at most maxQuote characters).
const maxQuoteWords = 160

// quoteBreaks end a stretch of a quote inside which two or three words may name one release together ("4.3 patch 30"): a list
// ("6u113, 7u99, and 8u77") or a bracket never joins two releases into one.
const quoteBreaks = ",;()[]{}<>|\"“”‘’«»"

// NamesBound says the claim's quote names every bound of the claim in the claim's scheme: each bound but "0" is the canonical form
// (CanonicalVersion) of a word, or of two or three words in a row, of the quote ("8u77" is java/1 "1.8.0_77", "4.3 patch 30" is
// dotted/1 "4.3p30"); a number right after "CVSS" or "score" never counts (it is a severity, not a release). Introduced may instead be
// the line start of the claim's own end (LineStart: "2.55" of "2.55.3", Java "8" of "1.8.0_77"): a vendor that writes "fixed in
// 2.55.3" among the fixes of other trains names the train by its fix. A default has no bound. A claim whose bounds the quote cannot
// spell in the scheme's canonical form (a build the quote writes another way) is never sent: no bound is guessed.
func NamesBound(c Claim) bool {
	if c.Scope == ScopeDefault {
		return c.Introduced == "" && c.Fixed == "" && c.LastAffected == ""
	}
	named := map[string]bool{}
	for _, r := range QuoteReleases(c.Scheme, c.Quote) {
		named[r] = true
	}
	end := c.Fixed
	if end == "" {
		end = c.LastAffected
	}
	if end != "" && !named[end] {
		return false
	}
	switch {
	case c.Introduced == "":
		return false
	case c.Introduced == "0", named[c.Introduced]:
		return true
	}
	ls, ok := LineStart(c.Scheme, end)
	return ok && ls == c.Introduced
}

// QuoteReleases is every release the quote names in scheme, in its canonical form, each once, in the order the quote names them: a
// word, or two or three words in a row within one stretch of the quote (quoteBreaks), whose canonical form exists; a word right after
// "CVSS" or "score" (or "score of", "score is") never starts one.
func QuoteReleases(scheme, quote string) []string {
	if !KnownScheme(scheme) {
		return nil
	}
	type word struct {
		text    string
		stretch int
	}
	var words []word
	for i, stretch := range strings.FieldsFunc(quote, func(r rune) bool { return strings.ContainsRune(quoteBreaks, r) }) {
		for _, w := range strings.Fields(stretch) {
			if w = strings.Trim(w, ".:!?'`*=^≤≥"); w != "" && len(words) < maxQuoteWords {
				words = append(words, word{w, i})
			}
		}
	}
	score := func(i int) bool { // words[i] is a severity: right after "CVSS" or "score"
		prev := func(k int) string {
			if k < 0 {
				return ""
			}
			return strings.ToLower(words[k].text)
		}
		p := prev(i - 1)
		return strings.HasPrefix(p, "cvss") || p == "score" || (p == "of" || p == "is") && prev(i-2) == "score"
	}
	var out []string
	seen := map[string]bool{}
	for i := range words {
		if score(i) {
			continue
		}
		parts := make([]string, 0, 3)
		for j := i; j < min(i+3, len(words)) && words[j].stretch == words[i].stretch; j++ {
			parts = append(parts, words[j].text)
			if c, ok := CanonicalVersion(scheme, strings.Join(parts, " ")); ok && c != "0" && !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// LineStart is the start of the release line of the bound v in scheme, in its canonical form, ok false when it has none other than
// v itself: in a version scheme the scheme's own line (versionscheme.LineStart: Junos "21.4" of "21.4R3-S7", Java "8" of "1.8.0_77",
// ESXi "8.0" of "ESXi80U3d-24585383"; a line written as its first release where the scheme has no other form: Java "17.0.0" of
// "17.0.10", the kernel's "6.1" of "6.1.149"); in dotted/1 the bound without its last number, as the box tells a release's train ("2.55" of
// "2.55.3", "1.1" of "1.1.1n").
func LineStart(scheme, v string) (string, bool) {
	if v == "" || v == "0" {
		return "", false
	}
	var out string
	if scheme == SchemeDotted {
		i := strings.LastIndexAny(v, ".-_")
		if i <= 0 {
			return "", false
		}
		out = v[:i]
	} else {
		name, ok := strings.CutSuffix(scheme, schemeRule)
		if !ok {
			return "", false
		}
		s, ok := versionscheme.Lookup(name)
		if !ok {
			return "", false
		}
		ver, ok := s.Parse(v)
		if !ok {
			if ver, ok = s.Release(v); !ok {
				return "", false
			}
		}
		if out, ok = writeNamed(s.Name, versionscheme.LineStart(ver)); !ok || !canonicalIn(scheme, out) {
			// a scheme that writes a line as its first release: the kernel's "6.1", Java's "17.0.0"
			out, _ = CanonicalVersion(scheme, joinInts(ver.Line, "."))
		}
	}
	if out == v || !canonicalIn(scheme, out) {
		return "", false
	}
	return out, true
}

// canonicalIn says v is a bound in its canonical form in scheme.
func canonicalIn(scheme, v string) bool {
	c, ok := CanonicalVersion(scheme, v)
	return ok && c == v
}

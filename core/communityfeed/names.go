package communityfeed

import (
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/versionscheme"
)

// maxQuoteWords is the words of a quote NamesBound reads (a quote has at most maxQuote characters).
const maxQuoteWords = 160

// quoteBreaks end a stretch of a quote inside which two or three words may name one release together ("4.3 patch 30"): a list
// ("6u113, 7u99, and 8u77") or a bracket never joins two releases into one.
const quoteBreaks = ",;()[]{}<>|\"“”‘’«»"

// branchRE is a release branch written with a wildcard ("8.14.X", "2.x"); notAffectedRE the words that say releases are not affected;
// affectedRE the words that say they are;
// endWordsRE the words of a range that ends ("before 2.55.4", "through 1.5.2"); clauseRE what parts the clauses of a quote.
var (
	branchRE      = regexp.MustCompile(`(?i)\b([0-9]+(?:\.[0-9]+)*)\.(?:x\b|\*)`)
	notAffectedRE = regexp.MustCompile(`(?i)(\b(not|never|no longer|cannot be)|n['’]t)( be| been| known to be| considered| believed to be)?[ -](affected|vulnerable|impacted)\b|\bunaffected\b`)
	endWordsRE    = regexp.MustCompile(`(?i)\b(before|prior to|earlier than|older than|lower than|less than|below|through|up to|until|and earlier|and prior|and below|or earlier)\b|<`)
	affectedRE    = regexp.MustCompile(`(?i)\b(affected|affects?|vulnerable|impacted|impacts?)\b`)
	clauseRE      = regexp.MustCompile(`[.;,](\s|$)|(?i)\b(but|while|whereas)\b`)
)

// onlyNotAffected says the quote speaks of releases that are not affected and no clause of its own calls a range that ends at end affected.
func onlyNotAffected(scheme, quote, end string) bool {
	if !notAffectedRE.MatchString(quote) {
		return false
	}
	for _, clause := range clauseRE.Split(quote, -1) {
		if !notAffectedRE.MatchString(clause) && affectedRE.MatchString(clause) && endWordsRE.MatchString(clause) && slices.Contains(QuoteReleases(scheme, clause), end) {
			return false
		}
	}
	return true
}

// EndBranch is the start of the widest branch the quote names that holds end ("2" of "2.x before 2.17.1", "8.14" of "8.14.4 in the
// 8.14.X branch"), "" when it names none: what the quote says of end's range starts there, never at every earlier release.
func EndBranch(scheme, quote, end string) string {
	out := ""
	for _, m := range branchRE.FindAllStringSubmatch(quote, -1) {
		b, ok := CanonicalVersion(scheme, m[1])
		if ok && strings.HasPrefix(end, b+".") && (out == "" || len(b) < len(out)) {
			out = b
		}
	}
	return out
}

// NamesBound says the claim's quote names every bound of the claim in the claim's scheme: each bound but "0" is the canonical form
// (CanonicalVersion) of a word, or of two or three words in a row, of the quote ("8u77" is java/1 "1.8.0_77", "4.3 patch 30" is
// dotted/1 "4.3p30"); a number right after "CVSS" or "score" never counts (it is a severity, not a release). Introduced may instead be
// the line start of the claim's own end (LineStart: "2.55" of "2.55.3", Java "8" of "1.8.0_77"): a vendor that writes "fixed in
// 2.55.3" among the fixes of other trains names the train by its fix. Introduced "0" (every release before the end) only when the
// quote names no release of another train than the end's (oneTrain): a quote that lists the fixes of several trains never says that
// every release before one of them is affected. Nor when the quote only says which releases are NOT
// affected (onlyNotAffected) or speaks of a branch that holds the end (EndBranch, which
// introduced may then be): "Not affected versions: curl >= 8.14.4 in the 8.14.X branch"
// says nothing of 7.x. A quote of one branch never carries an open range either, of either status. A default has no bound. A claim whose bounds the quote cannot spell in the scheme's
// canonical form (a build the quote writes another way) is never sent: no bound is guessed.
func NamesBound(c Claim) bool {
	if c.Scope == ScopeDefault {
		return c.Introduced == "" && c.Fixed == "" && c.LastAffected == ""
	}
	releases := QuoteReleases(c.Scheme, c.Quote)
	named := map[string]bool{}
	for _, r := range releases {
		named[r] = true
	}
	end := c.Fixed
	if end == "" {
		end = c.LastAffected
	}
	if end != "" && !named[end] {
		return false
	}
	if end == "" && branchRE.MatchString(c.Quote) {
		return false
	}
	switch {
	case c.Introduced == "":
		return false
	case c.Introduced == "0" && end != "" && (EndBranch(c.Scheme, c.Quote, end) != "" || c.Status == StatusAffected && onlyNotAffected(c.Scheme, c.Quote, end)):
		return false
	case c.Introduced == "0":
		return end == "" || oneTrain(c.Scheme, releases, end)
	case named[c.Introduced], end != "" && c.Introduced == EndBranch(c.Scheme, c.Quote, end):
		return true
	}
	ls, ok := LineStart(c.Scheme, end)
	return ok && ls == c.Introduced
}

// oneTrain says every release of named (canonical in scheme) is end or on end's train: its line start, or a release of that line.
func oneTrain(scheme string, named []string, end string) bool {
	ls, _ := lineOf(scheme, end)
	for _, r := range named {
		if r == end {
			continue
		}
		if l, _ := lineOf(scheme, r); ls == "" || r != ls && l != ls {
			return false
		}
	}
	return true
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
// "17.0.10", the kernel's "6.1" of "6.1.149"); in dotted/1 the release a qualified bound qualifies ("4.3" of the patch "4.3p30", "1.1.1"
// of OpenSSL's "1.1.1n", "13.1" of the build "13.1-49.13", "10.2.9" of the hotfix "10.2.9-h1"), else the numbers without their last
// ("2.55" of "2.55.3", "2.4" of the pre-release "2.4.1-rc1": a pre-release comes before its release, so the release is no start; and
// "2.4.0-rc1" has none, as "2.4" is the release 2.4.0, after it).
func LineStart(scheme, v string) (string, bool) {
	out, ok := lineOf(scheme, v)
	if !ok || !startsBefore(scheme, out, v, true) {
		return "", false // no start before the bound ("2.4" of the pre-release "2.4.0-rc1" is the release after it)
	}
	return out, true
}

// lineOf is the line v is on in scheme, as LineStart writes it, whether or not that line's start comes before v (the line of
// "2.4.0-rc1" is "2.4", as is the line of "2.4.0").
func lineOf(scheme, v string) (string, bool) {
	if v == "" || v == "0" {
		return "", false
	}
	var out string
	if scheme == SchemeDotted {
		m := dottedParts.FindStringSubmatch(v)
		if m == nil {
			return "", false
		}
		out = m[1]
		if m[2] == "" || preRelease.MatchString(m[2]) {
			i := strings.LastIndexByte(m[1], '.')
			if i <= 0 {
				return "", false
			}
			out = m[1][:i]
		}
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

var (
	// dottedParts splits a dotted/1 bound into its numbers and its qualifier (canonicalDotted's forms).
	dottedParts = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)*)(.*)$`)
	// preRelease is the qualifier of a pre-release in dotted/1 ("-rc1", "-alpha", "-beta2").
	preRelease = regexp.MustCompile(`^-(?:alpha|beta|rc|pre|preview|dev|snapshot|nightly|cr)[0-9]*$`)
)

// startsBefore says the range from start (canonical in scheme) to end can hold a release: start before end, or start and an included
// end the same release. In a version scheme by its order (two releases it cannot order: no); in dotted/1 by the numbers, then a
// pre-release before its release before a qualified one ("4.3p30", "1.1.1n"); two qualifiers of one kind on the same numbers are not
// ordered here, and such a range is let through (the receiving box orders them itself).
func startsBefore(scheme, start, end string, endExcluded bool) bool {
	var c int
	if scheme == SchemeDotted {
		var sure bool
		if c, sure = dottedOrder(start, end); !sure {
			return true
		}
	} else {
		name, _ := strings.CutSuffix(scheme, schemeRule)
		s, ok := versionscheme.Lookup(name)
		if !ok {
			return false
		}
		read := func(v string) (versionscheme.Version, bool) {
			if x, ok := s.Parse(v); ok {
				return x, true
			}
			return s.Release(v)
		}
		a, okA := read(start)
		b, okB := read(end)
		if !okA || !okB {
			return false
		}
		if c, ok = versionscheme.Compare(a, b); !ok {
			return false
		}
	}
	return c < 0 || c == 0 && !endExcluded
}

// dottedOrder orders two dotted/1 bounds where their form says it: -1, 0 or +1, sure false when it does not.
func dottedOrder(a, b string) (int, bool) {
	ma, mb := dottedParts.FindStringSubmatch(a), dottedParts.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return 0, false
	}
	na, nb := strings.Split(ma[1], "."), strings.Split(mb[1], ".")
	for i := range max(len(na), len(nb)) {
		x, y := uint64(0), uint64(0)
		if i < len(na) {
			x = mustUint(na[i])
		}
		if i < len(nb) {
			y = mustUint(nb[i])
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	class := func(q string) int {
		switch {
		case q == "":
			return 1
		case preRelease.MatchString(q):
			return 0
		}
		return 2
	}
	switch ca, cb := class(ma[2]), class(mb[2]); {
	case ca < cb:
		return -1, true
	case ca > cb:
		return 1, true
	case ma[2] == mb[2]:
		return 0, true
	}
	return 0, false
}

// canonicalIn says v is a bound in its canonical form in scheme.
func canonicalIn(scheme, v string) bool {
	c, ok := CanonicalVersion(scheme, v)
	return ok && c == v
}

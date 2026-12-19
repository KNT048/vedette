package findings

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

// End of life (content/catalog/end-of-life.json, INV-4n): an exploited list's entry may state that the product it names is no longer
// supported by its vendor, so no fix will come ("The impacted product is end-of-life and should be disconnected if still in use."), and
// the CVE Program tags a record "unsupported when assigned" when the vendor no longer supported the product. On such an entry whose rows
// list every version of the product as affected, the version decides nothing and no fix will decide it either: a line without a version
// it can read opens a finding (Match.eol) instead of asking whether the product runs there, and the fix of every finding of the entry
// that names no release is to replace the product (FixEndOfLife). The wordings are data, one row each, never code per maker.

// eolRow is one row of end-of-life.json.
type eolRow struct {
	Says   string `json:"says"`
	Hedged bool   `json:"hedged"`
	Seen   string `json:"seen"`
	re     *regexp.Regexp
}

var eolRows, eolRowsErr = loadEndOfLife(catalogdata.EndOfLife)

// loadEndOfLife reads end-of-life.json: a row without its wording or an example fails, and none of the file is used then.
func loadEndOfLife(data []byte) ([]eolRow, error) {
	var f struct {
		Statements []eolRow `json:"statements"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err // TestEndOfLife_EveryRowMatchesItsExample fails on it; the matcher then reads no end of life
	}
	if len(f.Statements) == 0 {
		return nil, errors.New("no statements")
	}
	for i := range f.Statements {
		r := &f.Statements[i]
		words := strings.Fields(r.Says)
		if len(words) < 3 || strings.TrimSpace(r.Seen) == "" {
			return nil, fmt.Errorf("row %d: needs a wording of three words or more and an entry that carries it", i)
		}
		for j, w := range words {
			words[j] = regexp.QuoteMeta(w)
		}
		// at the start of the text or of a sentence of it, any case, any run of spaces
		r.re = regexp.MustCompile(`(?i)(?:^|[.!?]\s+)(` + strings.Join(words, `\s+`) + `)`)
	}
	return f.Statements, nil
}

// eolByRecord is eolWord.By of the CVE Program's unsupported-when-assigned tag.
const eolByRecord = "The CVE record"

// eolUnbounded says v's rows that name the line itself (entryFor's own: its CPE, name or alias; never a row the entry's key alone
// reaches, which a "Multiple Routers" entry's key reaches for every model of the maker) state no bound, and at least one names it: each
// lists every version (ANY with no range, or a range from the first release with no end) or, on an operating system or firmware row,
// no version at all (NA: the system as a whole, how NVD lists the firmware of a model it knows no releases of; an application's NA row
// may name a product whose release is in its name, or the product as another one hosts it: Flash Player's entries list Edge with "-",
// INV-4f). A row that ends, starts later or names a release leaves the version to decide, as on any entry.
func eolUnbounded(in swInfo, v Vuln, key []identity) bool {
	named := false
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if own, _, _ := entryFor(c, af, in, key); !own {
			continue
		}
		if af.Lost || statesBound(c, af) || af.Range.EndExcl != "" || af.Range.EndIncl != "" {
			return false // the record reader lost a statement of the product, or a row bounds the versions: the version decides
		}
		if c.Version.Kind == NA && partIs(c.Part, "o") || everyVersion(c) && (af.Range.IsZero() || af.Range.fromZero()) {
			named = true
		}
	}
	return named
}

// eolReaches says an exploited entry that states its product end of life names the line itself with no bound (eolUnbounded): NVD's
// rows about the model, which the entry's own key did not reach ("Multiple Routers", "DSL CPE Devices"), still decide it.
func eolReaches(in swInfo, v Vuln) bool {
	_, ok := v.endOfLife()
	return ok && eolUnbounded(in, v, nil)
}

// eolWord is what states the end of life of an entry's product: the source's own sentence, quoted, and who says it.
type eolWord struct {
	By     string // "CISA", "VulnCheck KEV", or "The CVE record"
	Says   string // the sentence quoted, one line
	Hedged bool   // the source says the product may be end of life
}

// endOfLife says whether entry v, on an exploited list, states that the product it names is end of life: its required action has a
// sentence one of eolRows begins, or its CVE record carries the CVE Program's unsupported-when-assigned tag (Vuln.Unsupported). A
// CVE on no exploited list never reads so.
func (v Vuln) endOfLife() (eolWord, bool) {
	if !v.listed() {
		return eolWord{}, false
	}
	for _, r := range eolRows {
		loc := r.re.FindStringSubmatchIndex(v.RequiredAction)
		if loc == nil {
			continue
		}
		return eolWord{By: v.listName(), Says: sentenceAt(v.RequiredAction, loc[2]), Hedged: r.Hedged}, true
	}
	if v.Unsupported {
		return eolWord{By: eolByRecord, Says: "the product was no longer supported by its vendor when the CVE was assigned"}, true
	}
	return eolWord{}, false
}

// sentenceAt is the sentence of s that starts at byte i, up to its full stop, on one line.
func sentenceAt(s string, i int) string {
	rest := s[i:]
	if j := strings.Index(rest, ". "); j >= 0 {
		rest = rest[:j+1]
	}
	return oneLine(strings.TrimSpace(rest), 300)
}

// sentence is w as the finding's evidence says it, ending with a full stop.
func (w eolWord) sentence() string {
	if w.By == eolByRecord {
		return "The CVE record states that " + w.Says + "."
	}
	return w.By + ` states: "` + strings.TrimSuffix(w.Says, ".") + `".`
}

// eolSummary is the evidence of a finding an end of life opened on a line without a version Vedette can read (Match.eol).
func eolSummary(name, sw string, v Vuln, w eolWord) string {
	then := "No fix will come for a product at its end of life, so its version decides nothing: replace it, or take it off the network until it is replaced"
	if w.Hedged {
		then = "If it is at its end of life no fix will come, and its version decides nothing: check with its maker, and replace it or take it off the network until it is replaced"
	}
	return fmt.Sprintf("%s runs %s. %s lists it as affected by %s, an exploited CVE, with no version that bounds it. %s %s"+suspectedClause,
		name, sw, v.rangesBy(true), v.CVE, w.sentence(), then)
}

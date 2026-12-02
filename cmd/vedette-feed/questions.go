package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
)

// QuestionsSchema is the schema of the questions file (feed/questions.json).
const QuestionsSchema = "vedette.research.questions.v1"

// maxOpenQuestions is the questions the file lists, the most asked first; the others wait until these are answered.
const maxOpenQuestions = 10_000

// QuestionsFile is the machine-readable list of unresolved CVEs (unresolved/unresolved.json, and feed/questions.json): the (CVE,
// product, release line) boxes could not settle from public evidence, most needed first, for the feed's maintainer and anyone else
// to research. It is rewritten on every run from every submission; a question the feed already
// answers, or whose CVE record changed after the boxes read it (they research it again), is not listed.
type QuestionsFile struct {
	Schema string `json:"schema"`
	// KEVVersion is the version of CISA's Known Exploited Vulnerabilities catalog Exploited was read from; "" when it could not be
	// read (every Exploited is then false).
	KEVVersion string         `json:"kev_version"`
	Questions  []OpenQuestion `json:"questions"`
}

// OpenQuestion is one question as boxes asked it, grouped by CVE, product, line and line rule.
type OpenQuestion struct {
	CVE      string                `json:"cve"`
	Product  communityfeed.Product `json:"product"`
	Line     string                `json:"line"`
	LineRule int                   `json:"line_rule"`
	// Contributors is how many distinct boxes asked it (the most distinct contributor ids within one month).
	Contributors int `json:"contributors"`
	// Causes counts the askings by cause (communityfeed's Cause*).
	Causes map[string]int `json:"causes"`
	// RecordModified is the newest CVE record date a box read when it asked.
	RecordModified string `json:"record_modified"`
	Exploited      bool   `json:"exploited"`
	LastAsked      string `json:"last_asked"`
}

// questionsReport is what the run did with the questions, for the summary.
type questionsReport struct {
	file      *QuestionsFile
	asked     int // valid questions read
	answered  int // grouped questions the feed answers
	changed   int // grouped questions whose CVE record changed since
	cut       int // grouped questions past maxOpenQuestions
	kevFailed string
	// boxes is, per CVE with open questions, how many distinct boxes asked any of them (the most distinct ids within one month)
	boxes map[string]int
}

func questionKey(q communityfeed.Question) string {
	return strings.Join([]string{q.CVE, q.Product.CPE, q.Product.Purl, strings.ToLower(q.Line), fmt.Sprint(q.LineRule)}, "\x1f")
}

// answers is the feed's (CVE, product, line, line rule) keys, and its (CVE, product) keys under "" for a question without a line.
// ranged is, per (CVE, product) key, the items that may answer other lines of the product: affected or fixed items that apply by
// their ranges (a box compares its own version with them, whatever its line). A not affected item speaks only for its own line,
// whatever its ranges (a box never reads them). Which lines a ranged item answers is rangeAnswers.
func answers(items []communityfeed.FeedItem) (keys map[string]bool, ranged map[string][]communityfeed.Item) {
	keys, ranged = map[string]bool{}, map[string][]communityfeed.Item{}
	for _, it := range items {
		keys[questionKey(communityfeed.Question{CVE: it.CVE, Product: it.Product, Line: it.Line, LineRule: it.LineRule})] = true
		lineless := questionKey(communityfeed.Question{CVE: it.CVE, Product: it.Product})
		keys[lineless] = true
		if it.AppliesTo == communityfeed.AppliesRanges && it.Verdict != communityfeed.VerdictNotAffected {
			ranged[lineless] = append(ranged[lineless], it.Item)
		}
	}
	return keys, ranged
}

// rangeAnswers says a ranged item answers the release line asked about product as a box decides it: the item is written in the
// scheme the box reads the product's versions with (a box skips an item of another scheme), and one of its ranges is on the line's
// train (the line is a dotted prefix of a bound, as the box's own train rule reads it: a fix on another train decides nothing there).
func rangeAnswers(it communityfeed.Item, product communityfeed.Product, line string) bool {
	if line == "" || it.Scheme != wireScheme(product) {
		return false
	}
	l := strings.ToLower(line)
	return slices.ContainsFunc(it.Ranges, func(r communityfeed.Range) bool {
		return trainPrefix(l, strings.ToLower(r.Introduced)) || trainPrefix(l, strings.ToLower(r.Fixed)) ||
			trainPrefix(l, strings.ToLower(r.LastAffected))
	})
}

// trainPrefix says version starts with line as a whole part ("10.2" of "10.2.9", not of "10.20"), as the box reads a train.
func trainPrefix(line, version string) bool {
	if line == "" || !strings.HasPrefix(version, line) {
		return false
	}
	if len(version) == len(line) {
		return true
	}
	c := version[len(line)]
	return c == '.' || c == '-' || c == '_' || c == ' ' || c == 'r'
}

// wireScheme is the scheme a box writes and reads a product's version bounds in (as the box's own rule: the catalogue's version
// scheme of the product's CPE when the wire format names it, else dotted/1); "" when the catalogue's scheme has no wire name (no
// item of the product is ever read).
func wireScheme(p communityfeed.Product) string {
	if p.CPE == "" {
		return communityfeed.SchemeDotted
	}
	cat, ok := productid.ResolveStored("", "", "", p.CPE)
	if !ok || cat.ID == "" || cat.Scheme == "" {
		return communityfeed.SchemeDotted
	}
	for _, w := range communityfeed.Schemes() {
		if strings.HasPrefix(w, cat.Scheme+"/") {
			return w
		}
	}
	return ""
}

// openQuestions groups the asked questions, drops the ones the feed answers, reads the CVE records of the rest (within the run's
// record cap; a question whose record was not read is kept) and drops the ones whose record changed after the newest reading, marks
// the exploited ones and sorts them: exploited first, then by contributors, the latest asked, then by CVE, product and line.
func (a *aggregator) openQuestions(ctx context.Context, qs []asked, feed []communityfeed.FeedItem, records map[string]*evidence.Record,
	rep *report,
) questionsReport {
	out := questionsReport{asked: len(qs), file: &QuestionsFile{Schema: QuestionsSchema, Questions: []OpenQuestion{}}}
	if len(qs) == 0 {
		return out
	}
	type acc struct {
		q   OpenQuestion
		ids map[string]map[string]bool // month -> contributor ids
	}
	groups := map[string]*acc{}
	for _, q := range qs {
		k := questionKey(q.Question)
		g := groups[k]
		if g == nil {
			g = &acc{q: OpenQuestion{CVE: q.CVE, Product: q.Product, Line: q.Line, LineRule: q.LineRule, Causes: map[string]int{}},
				ids: map[string]map[string]bool{}}
			groups[k] = g
		}
		g.q.Causes[q.Cause]++
		g.q.RecordModified = max(g.q.RecordModified, q.RecordModified) // the layout sorts as text
		g.q.LastAsked = max(g.q.LastAsked, q.AskedAt)
		if g.ids[q.month] == nil {
			g.ids[q.month] = map[string]bool{}
		}
		g.ids[q.month][q.contributor] = true
	}
	answered, ranged := answers(feed)
	need := map[string]int{}
	var open []*acc
	for _, k := range slices.Sorted(maps.Keys(groups)) {
		g := groups[k]
		for _, ids := range g.ids {
			g.q.Contributors = max(g.q.Contributors, len(ids))
		}
		lineless := questionKey(communityfeed.Question{CVE: g.q.CVE, Product: g.q.Product})
		if answered[k] || g.q.Line == "" && answered[lineless] ||
			slices.ContainsFunc(ranged[lineless], func(it communityfeed.Item) bool { return rangeAnswers(it, g.q.Product, g.q.Line) }) {
			out.answered++
			continue
		}
		open = append(open, g)
		need[g.q.CVE] = max(need[g.q.CVE], g.q.Contributors)
	}
	a.fetchRecords(ctx, byNeed(need, a.now().UTC().Format(time.DateOnly)), records, rep)

	var kev map[string]bool
	var version string
	if a.kev != nil {
		var err error
		if kev, version, err = a.kev(ctx); err != nil {
			out.kevFailed = err.Error()
		}
	}
	out.file.KEVVersion = version
	byCVE := map[string]map[string]map[string]bool{} // CVE -> month -> contributor ids
	for _, g := range open {
		if rec := records[g.q.CVE]; rec != nil {
			if upd, ok := rec.Updated(); ok {
				if asked, ok := communityfeed.ParseRecordTime(g.q.RecordModified); ok && upd.Truncate(time.Second).After(asked) {
					out.changed++
					continue
				}
			}
		}
		g.q.Exploited = kev[g.q.CVE]
		out.file.Questions = append(out.file.Questions, g.q)
		if byCVE[g.q.CVE] == nil {
			byCVE[g.q.CVE] = map[string]map[string]bool{}
		}
		for month, ids := range g.ids {
			if byCVE[g.q.CVE][month] == nil {
				byCVE[g.q.CVE][month] = map[string]bool{}
			}
			maps.Copy(byCVE[g.q.CVE][month], ids)
		}
	}
	out.boxes = map[string]int{}
	for cve, months := range byCVE {
		for _, ids := range months {
			out.boxes[cve] = max(out.boxes[cve], len(ids))
		}
	}
	slices.SortFunc(out.file.Questions, func(x, y OpenQuestion) int {
		return cmp.Or(
			compareBool(y.Exploited, x.Exploited),
			cmp.Compare(y.Contributors, x.Contributors),
			cmp.Compare(y.LastAsked, x.LastAsked),
			cmp.Compare(x.CVE, y.CVE),
			cmp.Compare(x.Product.CPE, y.Product.CPE),
			cmp.Compare(x.Product.Purl, y.Product.Purl),
			cmp.Compare(strings.ToLower(x.Line), strings.ToLower(y.Line)),
			cmp.Compare(x.LineRule, y.LineRule),
		)
	})
	if n := len(out.file.Questions); n > maxOpenQuestions {
		out.cut = n - maxOpenQuestions
		out.file.Questions = out.file.Questions[:maxOpenQuestions]
	}
	return out
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// encodeQuestions writes the questions file: indented, a final newline.
func encodeQuestions(f *QuestionsFile) ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// kevURL is CISA's Known Exploited Vulnerabilities catalog (CC0) as CISA publishes it on GitHub (cisagov/kev-data): the same file as
// on cisa.gov, from the host the CVE records come from.
const (
	kevURL     = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
	maxKEVSize = 16 << 20
)

var kevCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)

// fetchKEV reads the KEV catalog: its CVE ids and its version. The address is fixed (no address from a submission is ever read
// here), the answer capped at maxKEVSize.
func fetchKEV(ctx context.Context) (map[string]bool, string, error) {
	data, err := getFixed(ctx, kevURL, maxKEVSize, "the KEV catalog")
	if err != nil {
		return nil, "", err
	}
	return parseKEV(data)
}

// getFixed reads one of the fixed public files a run reads besides the cited pages (the KEV catalog, the CNA list), at most maxBytes
// and a minute; what names it in an error.
func getFixed(ctx context.Context, address string, maxBytes int64, what string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Vedette")
	client := &http.Client{Timeout: time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s could not be reached", what)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", what, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s could not be read whole", what)
	}
	return data, nil
}

// parseKEV reads the CVE ids and the version of a KEV catalog file.
func parseKEV(data []byte) (map[string]bool, string, error) {
	var raw struct {
		Version string `json:"catalogVersion"`
		Vulns   []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || len(raw.Vulns) == 0 {
		return nil, "", errors.New("the KEV catalog is not in its format")
	}
	out := make(map[string]bool, len(raw.Vulns))
	for _, v := range raw.Vulns {
		if c := strings.TrimSpace(v.CVE); kevCVE.MatchString(c) {
			out[c] = true
		}
	}
	return out, communityfeed.Clip(raw.Version, 40), nil
}

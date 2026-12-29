package main

// readings: the step of the feed repository's daily run that reads the CVE records whose affected versions stand only in words
// (core/cvereadings), with a model, once each:
//
//	vedette-feed readings --unread FILE --base DIR --out DIR --state DIR [--withdrawn FILE] [--cap-usd X] [--deadline 20m] [--calls 40] [--reread-all] [--accept-bounds]
//	vedette-feed readings --eval N --unread FILE --base DIR --state DIR [--cap-usd X]
//
// --unread is the list pack-build wrote (one cvereadings.Record a line), --base the files of the latest release (verified), --state
// what is kept between runs, --out where the new file (cve-readings.json, unsigned), the ledger and the summary (readings.md) go.
// A run that changes neither a reading nor the ledger writes no file: the release carries the one before. --withdrawn names CVEs
// whose reading the maintainer takes out, one a line.
//
// The ledger (cvereadings.LedgerFile) keeps every answer with the text it was given, an asset of every release: a record is read
// once while its text is the same, an answer of nothing included, and the checks (readings_check.go) run over every answer again each
// day. It is read from --base and --state, and every answer is appended to --state as it arrives, so a run cut short loses nothing
// that was paid for. Only a record whose versions stand in words, or that names no product or version in its fields, is asked about
// (notAsked); one the reader leaves out is structured data its rules are for. Records on the exploited list are read first, then the newest. Spending is capped per day (readings_call.go) and
// the run stops asking at --deadline; what is left waits for the next day.

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/cvereadings"
)

const (
	// rdMaxCapUSD is the most a day may spend on reading, whatever --cap-usd says (the first load by hand); the daily run is given 1.
	rdMaxCapUSD = 5.0
	// The record as it is sent is bounded, so a call's worst case is.
	sentText     = 2500
	sentEntries  = 12
	sentVersions = 25
	sentList     = 8
	sentName     = 200
	// A record whose entries write very many versions is cut further, to sentBytes.
	sentBytes = 12000

	rdStateLedger = "readings-ledger.jsonl"
	rdBudgetFile  = "readings-budget.json"
	rdReportFile  = "readings.md"
	rdModelFamily = "claude-haiku"
	// rdMaxNew is the most records a run asks the API about. A day brings some tens of new ones, so more due at once is a lost ledger
	// or many records changed: that is read over the days, never in one go.
	rdMaxNew    = 150
	listDays    = 365 // how far back the list of records reaches (pack-build), beside every exploited one
	rdMaxLine   = 1 << 20
	rdMaxLedger = 512 << 20 // of the ledger, uncompressed
)

const rdNotice = "Read by an AI model from the text of CVE Records of the CVE Program (https://www.cve.org), used under its terms of use " +
	"(https://www.cve.org/Legal/TermsOfUse). A reading may be wrong. Not public domain."

// rdEntry is one line of the ledger: what was asked and what was answered.
type rdEntry struct {
	CVE    string             `json:"cve"`
	Hash   string             `json:"hash"`   // SHA-256 of the text sent
	Prompt int                `json:"prompt"` // rdPrompt then
	Model  string             `json:"model"`
	Day    string             `json:"day"`
	Stop   string             `json:"stop"`
	Answer string             `json:"answer,omitempty"` // the model's text, as it came
	In     int64              `json:"in"`
	Out    int64              `json:"out"`
	Record cvereadings.Record `json:"record"` // the record as sent: the checks of a later day read it
	// Page is set on the answer a page the record names was asked for (readings_pages.go): Hash is then the record's, Answer the
	// model's answer about it with the quotes that stand on the page.
	Page *rdPage `json:"page,omitempty"`
	// Outside says the answer was given outside the API (readings_outside.go).
	Outside bool `json:"outside,omitempty"`
	// Refusals counts the runs in which the API refused the request for this text.
	Refusals int `json:"refusals,omitempty"`
}

// refusedDue says a refused request is to be asked again today.
func (e rdEntry) refusedDue(now time.Time) bool {
	if e.Refusals < 1 || e.Refusals > len(rdRefusedAgain) {
		return false
	}
	day, err := time.Parse(time.DateOnly, e.Day)
	return err == nil && !now.Before(day.AddDate(0, 0, rdRefusedAgain[e.Refusals-1]))
}

// key tells a record's answer about its text from the one about its page.
func (e rdEntry) key() string {
	if e.Page != nil {
		return e.CVE + pageKey
	}
	return e.CVE
}

// trimRecord is the record as it is sent and kept: what the checks search, bounded, and never NVD's rows.
func trimRecord(r cvereadings.Record) cvereadings.Record {
	out := cvereadings.Record{CVE: r.CVE, Assigner: r.Assigner, Published: r.Published, Reason: r.Reason,
		Title: clipText(r.Title, sentName*2), Text: clipText(r.Text, sentText)}
	list := func(s []string, n int) []string {
		var out []string
		for _, x := range s[:min(len(s), n)] {
			out = append(out, clipText(x, sentName))
		}
		return out
	}
	for _, a := range r.Affected[:min(len(r.Affected), sentEntries)] {
		e := cvereadings.Stated{Vendor: clipText(a.Vendor, sentName), Product: clipText(a.Product, sentName), Package: clipText(a.Package, sentName),
			Collection: clipText(a.Collection, sentName), Default: clipText(a.Default, sentName), CPEs: list(a.CPEs, sentList), Platforms: list(a.Platforms, sentList)}
		for _, v := range a.Versions[:min(len(a.Versions), sentVersions)] {
			e.Versions = append(e.Versions, cvereadings.StatedVersion{Version: clipText(v.Version, sentName), LessThan: clipText(v.LessThan, sentName),
				LessThanOrEqual: clipText(v.LessThanOrEqual, sentName), Status: clipText(v.Status, sentName)})
		}
		out.Affected = append(out.Affected, e)
	}
	for n := sentVersions; n > 1 && len(sentTextOf(out)) > sentBytes; {
		n /= 2
		for i := range out.Affected {
			if len(out.Affected[i].Versions) > n {
				out.Affected[i].Versions = out.Affected[i].Versions[:n]
			}
		}
	}
	for len(out.Affected) > 1 && len(sentTextOf(out)) > sentBytes {
		out.Affected = out.Affected[:len(out.Affected)-1]
	}
	return out
}

// chipOrPhoneRE is the product of a chip maker's or a phone maker's platform list: no inventory reports such a release.
var chipOrPhoneRE = regexp.MustCompile(`(?i)^(android|samsung mobile devices?)$|\b(snapdragon|exynos|ryzen|epyc|athlon|threadripper)\b|\bprocessors\b`)

// notAsked says why a record is not sent to the model; "" when it is. A record of any reason is asked about: one the reader leaves
// out states its versions in forms no rule reads and a model does.
func notAsked(r cvereadings.Record) string {
	if distroCNAs[strings.ToLower(r.Assigner)] {
		return skipDistro
	}
	// what every named entry says of its maker and product
	named, ownData, chips, packages := 0, 0, 0, 0
	for _, a := range r.Affected {
		vendor, product := strings.ToLower(strings.TrimSpace(a.Vendor)), strings.TrimSpace(a.Product)
		if (vendor == "" || vendor == "n/a") && (product == "" || strings.EqualFold(product, "n/a")) && a.Package == "" {
			continue
		}
		named++
		if strings.Contains(vendor, "microsoft") || strings.Contains(vendor, "juniper") {
			ownData++
		}
		if chipOrPhoneRE.MatchString(product) || strings.HasPrefix(vendor, "qualcomm") || strings.HasPrefix(vendor, "mediatek") {
			chips++
		}
		if registryRE.MatchString(a.Collection) {
			packages++
		}
	}
	by := strings.ToLower(r.Assigner)
	switch {
	case named > 0 && ownData == named, named == 0 && (by == "microsoft" || by == "juniper"):
		return skipOwnData
	case named > 0 && chips == named:
		return skipChips
	case named > 0 && packages == named:
		return skipRegistry
	case everyVersion(r):
		return skipEvery
	case !statesAVersion(trimRecord(r)):
		return skipNoVersion
	}
	return ""
}

var (
	// registryRE is a language's package registry whose packages no device lists as a program.
	registryRE = regexp.MustCompile(`(?i)(^|[/.])cpan\.org(/|$)`)
	everyRE    = regexp.MustCompile(`(?i)^(all( versions?)?|\*|\*\.\*)$`)
)

// everyVersion says the record states every version affected and names no other: the box's reader reads it so.
func everyVersion(r cvereadings.Record) bool {
	every := false
	for _, a := range r.Affected {
		for _, v := range a.Versions {
			if v.Status != "" && !strings.EqualFold(v.Status, "affected") {
				continue
			}
			from, end := strings.TrimSpace(v.Version), strings.TrimSpace(v.LessThan+v.LessThanOrEqual)
			nothing := from == "" || from == "0" || strings.EqualFold(from, "n/a")
			switch {
			case everyRE.MatchString(from) && (end == "" || everyRE.MatchString(end)), nothing && everyRE.MatchString(end):
				every = true
			case strings.ContainsAny(from+end, "123456789"):
				return false
			}
		}
	}
	return every
}

// sentTextOf is the text the model is given for a trimmed record, which its hash is of.
func sentTextOf(r cvereadings.Record) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // "< 2.3" reads as written
	_ = enc.Encode(struct {
		CVE      string               `json:"cve"`
		Title    string               `json:"title,omitempty"`
		Text     string               `json:"text"`
		Affected []cvereadings.Stated `json:"affected,omitempty"`
	}{r.CVE, r.Title, r.Text, r.Affected})
	// text of a record cannot close its own block
	return strings.NewReplacer("<record", "‹record", "</record", "‹/record").Replace(strings.TrimSpace(b.String()))
}

func textHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ledger holds the newest answer of each CVE.
type ledger map[string]rdEntry

func (l ledger) add(e rdEntry) {
	if o, ok := l[e.key()]; !ok || e.Day >= o.Day {
		l[e.key()] = e
	}
}

// read adds the JSON lines of r; a line that does not read (a run cut while writing it) is left out and counted.
func (l ledger) read(r io.Reader) (bad int, err error) {
	sc := bufio.NewScanner(io.LimitReader(r, rdMaxLedger))
	sc.Buffer(make([]byte, 64<<10), rdMaxLine)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var e rdEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil || !cvereadings.CVERE.MatchString(e.CVE) || e.Record.CVE != e.CVE {
			bad++
			continue
		}
		l.add(e)
	}
	return bad, sc.Err()
}

// readFile adds a ledger file, xz-compressed or not; a missing file adds nothing.
func (l ledger) readFile(path string) (bad int, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: a file of a directory the command was given
	if errors.Is(err, iofs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = bufio.NewReader(f)
	if strings.HasSuffix(path, ".xz") {
		if r, err = xz.NewReader(r); err != nil {
			return 0, fmt.Errorf("the ledger %s does not read: %w", path, err)
		}
	}
	return l.read(r)
}

// packed is the ledger as released: xz, by CVE.
func (l ledger) packed() ([]byte, error) {
	var b bytes.Buffer
	z, err := xz.WriterConfig{DictCap: 8 << 20}.NewWriter(&b)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(z)
	enc.SetEscapeHTML(false)
	cves := make([]string, 0, len(l))
	for c := range l {
		cves = append(cves, c)
	}
	slices.SortFunc(cves, compareKeys)
	for _, c := range cves {
		if err := enc.Encode(l[c]); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// compareKeys orders the ledger's keys by CVE, the text's answer before the page's.
func compareKeys(a, b string) int {
	x, xp, _ := strings.Cut(a, "|")
	y, yp, _ := strings.Cut(b, "|")
	return cmp.Or(cvereadings.CompareCVE(x, y), strings.Compare(xp, yp))
}

// readUnread reads the list pack-build wrote; a line that does not read is left out and counted.
func readUnread(path string) (records []cvereadings.Record, bad int, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: the file the command was given
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	seen := map[string]bool{}
	for sc.Scan() {
		r, err := cvereadings.ParseRecord(sc.Bytes())
		if err != nil || seen[r.CVE] {
			bad++
			continue
		}
		seen[r.CVE] = true
		records = append(records, r)
	}
	return records, bad, sc.Err()
}

// readingOrder puts the exploited first, then the newest.
func readingOrder(a, b cvereadings.Record) int {
	if a.Exploited != b.Exploited {
		if a.Exploited {
			return -1
		}
		return 1
	}
	return cmp.Or(strings.Compare(b.Published, a.Published), cvereadings.CompareCVE(b.CVE, a.CVE))
}

// rdRun is one run of the step.
type rdRun struct {
	now     time.Time
	records []cvereadings.Record
	ledger  ledger
	checker *rdChecker

	reasons   map[string]int // records listed, by the reason their versions are not read
	skipped   map[string]int // records not asked, by why
	outcomes  map[string]int // answers of this run, by what they gave
	asked     int
	left      int // records due that no call was made for
	pages     map[string]int
	model     string         // who answers this run
	outside   bool           // answered from files, not by the API
	exploited map[string]int // of the records not asked, those on the exploited list, by why
	maxNew    int            // the most records asked about, 0 for no bound
	allowMu   sync.Mutex
	taken     int // records asked about
	held      int // records of pages that wait because of the bound
	notes     []string
}

// gives says the ledger's answer for a record passes the checks with at least one entry.
func (r *rdRun) gives(rec cvereadings.Record, e rdEntry) bool {
	return len(r.checker.quiet().check(rec, e.Answer)) > 0
}

// due is the records to ask about, in order.
func (r *rdRun) due(rereadAll bool) []cvereadings.Record {
	var out []cvereadings.Record
	for _, rec := range r.records {
		r.reasons[rec.Reason]++
		why := notAsked(rec)
		switch {
		case len(rec.NVD) > 0:
			r.skipped[skipNVD]++
			if rec.Exploited {
				r.exploited[skipNVD]++
			}
		case why != "":
			r.skipped[why]++
			if rec.Exploited {
				r.exploited[why]++
			}
		default:
			t := trimRecord(rec)
			e, ok := r.ledger[rec.CVE]
			if ok && e.Hash == textHash(sentTextOf(t)) && !rereadAll && (e.Prompt >= rdPrompt || r.gives(t, e)) && !e.refusedDue(r.now) {
				r.skipped["read before"]++
				if rec.Exploited {
					r.exploited["read before"]++
				}
				continue
			}
			t.Exploited = rec.Exploited
			out = append(out, t)
		}
	}
	slices.SortFunc(out, readingOrder)
	return out
}

// read asks about the records, many at once, appending each answer to the state's ledger as it arrives.
func (r *rdRun) read(ctx context.Context, c rdAsker, due []cvereadings.Record, calls int, end time.Time, appendTo *os.File) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	next := 0
	failed := 0
	var answered []rdEntry
	type refusal struct {
		e  rdEntry
		at int
	}
	var refused []refusal
	// calls and refusals are numbered in order: seq counts them, answeredFrom is the latest call that was answered
	seq, answeredFrom := 0, 0
	before := map[string]rdEntry{} // the answers about to be replaced
	take := func() (cvereadings.Record, bool) {
		mu.Lock()
		defer mu.Unlock()
		if next >= len(due) || ctx.Err() != nil || c.why() != "" {
			return cvereadings.Record{}, false
		}
		if !time.Now().Before(end) {
			c.stop("the run's deadline is reached")
			return cvereadings.Record{}, false
		}
		if !r.allow(1) {
			return cvereadings.Record{}, false
		}
		next++
		return due[next-1], true
	}
	for range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for rec, ok := take(); ok; rec, ok = take() {
				rec.Exploited = false
				sent := sentTextOf(rec)
				body, err := rdRequest(sent)
				if err != nil {
					continue
				}
				mu.Lock()
				seq++
				mine := seq
				mu.Unlock()
				a, err := c.ask(ctx, rec.CVE+"#"+textHash(sent)[:12], body, rdMaxTokens)
				mu.Lock()
				switch {
				case errors.Is(err, errDeferred):
				case errors.Is(err, errRefused):
					seq++
					refused = append(refused, refusal{at: seq, e: rdEntry{CVE: rec.CVE, Hash: textHash(sent), Prompt: rdPrompt, Model: r.model,
						Day: r.now.Format(time.DateOnly), Stop: stopRefused, Record: rec, Refusals: 1}})
				case errors.Is(err, errNotAsked):
					next--
				case err != nil:
					failed++
					if failed >= 20 && failed > r.asked { // the API is not answering: stop before the whole list is tried
						c.stop("the API keeps failing: " + err.Error())
					}
				default:
					e := rdEntry{CVE: rec.CVE, Hash: textHash(sent), Prompt: rdPrompt, Model: r.model, Day: r.now.Format(time.DateOnly),
						Stop: a.stop, Answer: a.text, In: a.in, Out: a.out, Record: rec, Outside: r.outside}
					r.asked++
					answeredFrom = max(answeredFrom, mine)
					answered = append(answered, e)
					if old, ok := r.ledger[rec.CVE]; ok {
						before[rec.CVE] = old
					}
					r.keep(c, appendTo, e)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	// A refusal is noted for its record only when a call sent after it was answered and the run did not stop on a fault: an
	// account out of credit refuses requests too, and calls sent before it ran out may still be answered.
	for _, x := range refused {
		if c.broken() || answeredFrom <= x.at {
			r.outcomes["the API refuses the request, not noted"]++
			continue
		}
		e := x.e
		if old, ok := r.ledger[e.CVE]; ok {
			before[e.CVE] = old
			if old.Hash == e.Hash && old.Prompt == e.Prompt {
				e.Refusals += old.Refusals
			}
		}
		answered = append(answered, e)
		r.keep(c, appendTo, e)
	}
	r.left = len(due) - len(answered)
	known := answerProducts(r.ledger)
	maps.Copy(known, answerProducts(ledger(before)))
	r.checker = r.checkerWith(known) // the makers of the products the new and the replaced answers name
	for _, e := range answered {
		// a paid reading stays until a better one replaces it: an answer that gives nothing does not take away one that the
		// record, as it stands now, still bears out
		if old, ok := before[e.CVE]; ok && !r.gives(e.Record, e) && r.gives(e.Record, old) {
			kept := old
			kept.Hash, kept.Prompt, kept.Record, kept.Day, kept.Refusals = e.Hash, e.Prompt, e.Record, e.Day, e.Refusals
			r.keep(c, appendTo, kept)
			r.outcomes["the reading before is kept"]++
			continue
		}
		switch {
		case e.Stop == stopRefused:
			r.outcomes["the API refuses the request"]++
		case e.Stop != "end_turn":
			r.outcomes["no answer ("+e.Stop+")"]++
		case r.gives(e.Record, e):
			r.outcomes["a reading"]++
		default:
			r.outcomes["nothing that passes the checks"]++
		}
	}
}

// allow takes n records from the run's bound; false when they do not fit.
func (r *rdRun) allow(n int) bool {
	r.allowMu.Lock()
	defer r.allowMu.Unlock()
	if r.maxNew > 0 && r.taken+n > r.maxNew {
		return false
	}
	r.taken += n
	return true
}

// keep puts an answer in the ledger and appends it to the state's; the caller holds the lock of the step.
func (r *rdRun) keep(c rdAsker, appendTo *os.File, e rdEntry) {
	r.ledger[e.key()] = e
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(e)
	if err == nil {
		_, err = appendTo.Write(b.Bytes())
	}
	if err != nil {
		c.stop("the ledger could not be written: " + err.Error())
	}
}

var modelVersionRE = regexp.MustCompile(`(-[0-9]+)+$`)

// modelFamily is a model's name without its version, as a reading names it.
func modelFamily(model string) string {
	return cmp.Or(modelVersionRE.ReplaceAllString(model, ""), rdModelFamily)
}

// readings is every reading the ledger's answers give today. A record of today's list is checked as it stands now; one no longer
// listed (older than the list reaches) keeps its reading, checked against the text it was read from.
func (r *rdRun) readings(withdrawn map[string]bool) []cvereadings.Reading {
	current := map[string]cvereadings.Record{}
	for _, rec := range r.records {
		current[rec.CVE] = trimRecord(rec)
	}
	keys := make([]string, 0, len(r.ledger))
	for k := range r.ledger {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareKeys) // a CVE's text comes before its page: a page is read for what the text does not give
	out := []cvereadings.Reading{}
	for _, k := range keys {
		e := r.ledger[k]
		cve := e.CVE
		if len(out) > 0 && out[len(out)-1].CVE == cve {
			continue
		}
		if withdrawn[cve] {
			r.checker.count["withdrawn"]++
			continue
		}
		rec, ok := current[cve]
		if !ok {
			// a record the list should hold and does not is one the box's reader reads itself now; an older one has only left the list's reach
			if e.Record.Published > r.now.AddDate(0, 0, -listDays).Format(time.DateOnly) {
				continue
			}
			rec = e.Record
		}
		// what is not asked about is not published from an answer the eval or an earlier rule paid for either
		if why := notAsked(rec); why != "" && why != skipNoVersion {
			continue
		}
		reading := cvereadings.Reading{CVE: cve, Model: modelFamily(e.Model), Day: e.Day}
		if e.Page != nil {
			reading.Page, reading.Day = e.Page.URL, cmp.Or(e.Page.First, e.Day)
			if refused(evidence.HostOf(e.Page.URL)) == "" {
				reading.Affected = r.checker.build(rec, e.Page.Passed)
			}
		} else {
			reading.Affected = r.checker.check(rec, e.Answer)
		}
		reading.Affected = r.checker.underRecordName(rec, reading.Affected)
		if len(reading.Affected) == 0 {
			continue
		}
		if reading.Check() != nil {
			r.checker.count[chkForm]++
			continue
		}
		out = append(out, reading)
	}
	return out
}

var modelNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)

// newPages reads the pages of a run; a test reads its own server.
var newPages = func() *pageFetcher { return newPageFetcher(nil) }

// checkerWith is a checker that knows the makers of the products named, counting on from the run's.
func (r *rdRun) checkerWith(products map[string]bool) *rdChecker {
	c := newRDChecker(products)
	c.count = r.checker.count
	return c
}

// answerProducts are the squashed product names of every answer, for the one pass over the CPE dictionary.
func answerProducts(l ledger) map[string]bool {
	out := map[string]bool{}
	for _, e := range l {
		var a rdProducts
		if json.Unmarshal([]byte(e.Answer), &a) == nil {
			for _, p := range a.Products {
				out[squashName(strings.TrimSpace(p.Product))] = true
			}
		}
	}
	return out
}

func readWithdrawn(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: the maintainer's list
	if errors.Is(err, iofs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if !cvereadings.CVERE.MatchString(line) {
			return nil, fmt.Errorf("%s: %q is not a CVE id", path, line)
		}
		out[line] = true
	}
	return out, nil
}

// readBaseReadings is the readings of the release before; ok is false when it has none.
func readBaseReadings(dir string) (f cvereadings.Readings, ok bool, err error) {
	data, err := os.ReadFile(filepath.Join(dir, cvereadings.File)) //nolint:gosec // G304: a file of the directory the command was given
	if errors.Is(err, iofs.ErrNotExist) {
		return f, false, nil
	}
	if err != nil {
		return f, false, err
	}
	f, _, err = cvereadings.Parse(data)
	return f, err == nil, err
}

func encodeReadings(f cvereadings.Readings) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(f); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// fit drops the oldest readings until the file is within a box's bounds.
func fit(rs []cvereadings.Reading) []cvereadings.Reading {
	for len(rs) > cvereadings.MaxReadings {
		rs = rs[len(rs)-cvereadings.MaxReadings:]
	}
	for {
		data, err := json.Marshal(rs)
		if err != nil || len(data) < cvereadings.MaxBytes-(64<<10) {
			return rs
		}
		rs = rs[len(rs)/20:]
	}
}

func runReadings(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("readings", flag.ContinueOnError)
	fs.SetOutput(stderr)
	unread := fs.String("unread", "", "the list of records whose versions the box cannot read (pack-build --unread)")
	base := fs.String("base", "", "the verified files of the latest release")
	out := fs.String("out", "", "where to write the new readings, the ledger and the summary")
	stateDir := fs.String("state", "", "the state kept between runs (ledger, spending)")
	withdrawnFile := fs.String("withdrawn", "", "CVE ids whose reading the maintainer takes out, one a line")
	capUSD := fs.Float64("cap-usd", 1, "the most the reading may spend in a day (UTC), in US dollars (at most 5)")
	deadline := fs.Duration("deadline", 20*time.Minute, "no call is started after this long")
	calls := fs.Int("calls", 40, "calls in flight at once")
	eval := fs.Int("eval", 0, "read this many records NVD analysed and print how the readings agree with it; publishes nothing")
	rereadAll := fs.Bool("reread-all", false, "read every record again, not only the ones an earlier prompt got nothing from")
	questions := fs.String("questions", "", "ask no model: write the due questions to work files in this directory")
	answers := fs.String("answers", "", "ask no model: take the answers of this directory's answers*.jsonl")
	model := fs.String("model", rdModel, "the model that answered (--answers)")
	mixEval := fs.Int("mix-eval", 0, "add this many records NVD analysed to the questions, unmarked")
	maxNew := fs.Int("max-new", rdMaxNew, "the most records asked about in one run of the API, exploited and newest first; 0 for no bound")
	accept := fs.Bool("accept-bounds", false, "publish a run that trips a bound (after looking at why)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *unread == "" || *base == "" || *stateDir == "" || (*out == "") != (*eval > 0 || *questions != "") || *questions != "" && (*answers != "" || *eval > 0) ||
		*answers != "" && *eval > 0 || !modelNameRE.MatchString(*model) || *mixEval < 0 || *maxNew < 0 ||
		*calls < 1 || *calls > 100 || *deadline <= 0 || *eval < 0 {
		return errUsage
	}
	if math.IsNaN(*capUSD) || *capUSD < 0 || *capUSD > rdMaxCapUSD {
		return fmt.Errorf("readings: --cap-usd must be between 0 and %.0f", rdMaxCapUSD)
	}
	start := time.Now()
	r := &rdRun{now: start.UTC(), ledger: ledger{}, reasons: map[string]int{}, skipped: map[string]int{}, outcomes: map[string]int{}, pages: map[string]int{}, model: rdModel, exploited: map[string]int{}}
	records, badLines, err := readUnread(*unread)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("readings: the unread list holds no record")
	}
	r.records = records
	if badLines > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d lines of the unread list do not read.", badLines))
	}
	if err := os.MkdirAll(*stateDir, 0o750); err != nil {
		return err
	}
	statePath := filepath.Join(*stateDir, rdStateLedger)
	for _, p := range []string{filepath.Join(*base, cvereadings.LedgerFile), statePath} {
		bad, err := r.ledger.readFile(p)
		if err != nil {
			return err
		}
		if bad > 0 {
			r.notes = append(r.notes, fmt.Sprintf("%d lines of %s do not read.", bad, filepath.Base(p)))
		}
	}
	withdrawn, err := readWithdrawn(*withdrawnFile)
	if err != nil {
		return err
	}
	r.checker = newRDChecker(answerProducts(r.ledger))

	var due []cvereadings.Record
	if *eval > 0 {
		due = r.evalDue(*eval)
	} else {
		due = r.due(*rereadAll)
	}

	budgetPath := filepath.Join(*stateDir, rdBudgetFile)
	budget, err := loadBudget(budgetPath, r.now.Format(time.DateOnly))
	if err != nil {
		return err
	}
	tasks := r.pageTasks(*eval > 0)
	if *mixEval > 0 {
		counted := r.pages
		r.pages = map[string]int{} // the mixed-in records are no part of the run's counts
		for address, t := range r.pageTasks(true) {
			tasks[address] = append(tasks[address], t...)
		}
		r.pages = counted
	}
	if *mixEval > 0 {
		due = append(due, r.mixDue(*mixEval)...)
		slices.SortFunc(due, readingOrder)
	}
	var caller *rdCaller
	var files *rdFiles
	if *answers == "" && *questions == "" && *eval == 0 {
		r.maxNew = *maxNew
	}
	dir := cmp.Or(*questions, *answers)
	switch {
	case *questions != "":
		files = &rdFiles{counts: map[string]int{}}
	case *answers != "":
		if files, err = readAnswerFiles(*answers); err != nil {
			return err
		}
		r.model, r.outside = *model, true
	}
	key := strings.TrimSpace(getenv("ANTHROPIC_API_KEY"))
	switch {
	case len(due) == 0 && len(tasks) == 0:
	case files == nil && (key == "" || *capUSD == 0):
		r.left = len(due)
		r.notes = append(r.notes, "No record was read: no API key, or a cap of 0.")
	default:
		var asker rdAsker = files
		if files == nil {
			caller = newRDCaller(key, int64(math.Round(*capUSD*1e9)), budget)
			caller.persist = func() error {
				data, err := json.Marshal(budget)
				if err != nil {
					return err
				}
				return writeFile(budgetPath, data)
			}
			asker = caller
		}
		f, err := os.OpenFile(statePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: the state the command was given
		if err != nil {
			return err
		}
		if st, err := f.Stat(); err == nil && st.Size() > 0 {
			_, _ = f.WriteString("\n") // a line cut by a stopped run stays its own
		}
		end := time.Now().Add(*deadline)
		if files != nil {
			*calls = 1 // the questions in the order they are due
		}
		r.read(ctx, asker, due, *calls, end, f)
		if len(tasks) > 0 {
			pages := newPages()
			if dir != "" {
				pages.cache = filepath.Join(dir, "pages")
			}
			r.readPages(ctx, asker, pages, tasks, end, func(e rdEntry) { r.keep(asker, f, e) })
			r.checker = r.checkerWith(answerProducts(r.ledger))
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if waiting := r.left + r.held; r.maxNew > 0 && waiting > 0 && r.taken >= r.maxNew-pageCVEs {
		r.notes = append(r.notes, fmt.Sprintf("%d records wait: a run asks about %d at most (--max-new), exploited and newest first.", waiting, r.maxNew))
	}
	if *questions != "" {
		if files == nil {
			files = &rdFiles{}
		}
		written, err := files.write(*questions)
		if err != nil {
			return err
		}
		_, _ = io.WriteString(stdout, r.report("Questions written; no model was asked.\n\n"+written))
		return nil
	}
	if files != nil && files.answers != nil {
		files.unused()
		for why, n := range files.left {
			r.notes = append(r.notes, fmt.Sprintf("%d answers left out: %s.", n, why))
		}
		r.notes = append(r.notes, "Answered outside the API by "+r.model+".")
	}
	if *eval > 0 {
		_, _ = io.WriteString(stdout, r.evalReport(*eval)+r.money(caller, budget, start))
		return nil
	}

	if err := os.MkdirAll(*out, 0o750); err != nil {
		return err
	}
	line, err := r.publish(*base, *out, withdrawn, *accept)
	if err != nil {
		return err
	}
	report := r.report(line) + r.money(caller, budget, start)
	if err := writeFile(filepath.Join(*out, rdReportFile), []byte(report)); err != nil {
		return err
	}
	_, _ = io.WriteString(stdout, report)
	return nil
}

// publish writes the new file and ledger to out, unless neither differs from the base release's. It returns the summary's line.
func (r *rdRun) publish(baseDir, outDir string, withdrawn map[string]bool, accept bool) (string, error) {
	old, had, err := readBaseReadings(baseDir)
	if err != nil {
		return "", fmt.Errorf("readings: the base release's %s: %w", cvereadings.File, err)
	}
	next := r.readings(withdrawn)
	if !accept {
		var notes []string
		next, notes = bounded(old.Readings, next, withdrawn, r.records)
		r.notes = append(r.notes, notes...)
	}
	next = fit(next)
	if len(r.ledger) == 0 {
		return "No answer yet: no file.", nil
	}
	packed, err := r.ledger.packed()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(packed)
	f := cvereadings.Readings{Schema: cvereadings.Schema, Notice: rdNotice, Ledger: hex.EncodeToString(sum[:]), Readings: next}
	if had && old.Ledger == f.Ledger && sameReadings(old.Readings, next) {
		return fmt.Sprintf("Nothing changed: the %d readings of %s are carried.", len(old.Readings), old.Version), nil
	}
	if f.Version, err = nextVersion(old.Version, r.now); err != nil {
		return "", err
	}
	data, err := encodeReadings(f)
	if err != nil {
		return "", err
	}
	if _, left, err := cvereadings.Parse(data); err != nil || left > 0 {
		return "", fmt.Errorf("readings: the new file does not read as a box reads it (%d left out): %w", left, err)
	}
	if err := writeFile(filepath.Join(outDir, cvereadings.LedgerFile), packed); err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(outDir, cvereadings.File), data); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d readings, version %s (%d before).", len(next), f.Version, len(old.Readings)), nil
}

func sameReadings(a, b []cvereadings.Reading) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && len(a) == len(b) && bytes.Equal(x, y)
}

func counts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(m[b], m[a]), strings.Compare(a, b)) })
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "| %s | %d |\n", k, m[k])
	}
	return b.String()
}

func (r *rdRun) report(line string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## CVE records read %s\n\n%s\n\n", r.now.Format(time.DateOnly), line)
	fmt.Fprintf(&b, "%d records listed, %d answers in the ledger, %d read this run, %d left for a later run.\n\n", len(r.records), len(r.ledger), r.asked, r.left)
	for _, t := range []struct {
		title string
		m     map[string]int
	}{{"Pages the records name in place of a version", r.pages}, {"Listed, by why the box cannot read them", r.reasons}, {"Answers of this run", r.outcomes}, {"Taken out or changed by a check (all answers)", r.checker.count}} {
		if len(t.m) > 0 {
			fmt.Fprintf(&b, "| %s | |\n|---|---:|\n%s\n", t.title, counts(t.m))
		}
	}
	if len(r.skipped) > 0 {
		b.WriteString("| Not asked | records | on the exploited list |\n|---|---:|---:|\n")
		for _, line := range strings.Split(strings.TrimSpace(counts(r.skipped)), "\n") {
			why := strings.TrimSpace(strings.Split(line, "|")[1])
			fmt.Fprintf(&b, "%s %d |\n", line, r.exploited[why])
		}
		b.WriteString("\n")
	}
	b.WriteString(r.againstNVD())
	for _, n := range r.notes {
		fmt.Fprintf(&b, "- %s\n", oneLine(n, 300))
	}
	return b.String()
}

func (r *rdRun) money(c *rdCaller, budget *aiBudget, start time.Time) string {
	took := time.Since(start).Round(time.Second)
	if c == nil {
		return fmt.Sprintf("\nNo call was made. %s.\n", took)
	}
	s := fmt.Sprintf("\n%s: %s this run (%d input and %d output tokens, %d calls, %d retried), %s of the day's cap %s spent. %s.\n", rdModel,
		usdText(c.runNano), c.inTok, c.outTok, c.calls, c.retries, usdText(budget.SpentNano), usdText(c.capNano), took)
	if why := c.why(); why != "" {
		s += "The reading stopped: " + oneLine(why, 200) + ".\n"
	}
	return s
}

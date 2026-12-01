package findings

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/versionscheme"
)

// The shared research feed (P-14). Three parts, all about products and never about the box:
//
//   - SharedReadings: the readings the customer's own research made (P-12) that another box may reuse, as communityfeed items: a
//     quote the box checked, a product with a standard id, a verdict that decides (never unsure, never a rejected reading, never a
//     reading another box shared), the version scope the quote states as ranges, and the release line only when the product's
//     scheme reads lines and the line is no version installed here, its bounds in the scheme a receiver reads them by (wireBounds).
//     Core sends them to the relay (modules/core community.go).
//   - SharedQuestions: the (CVE, product, line) the box could not settle from public evidence, with the cause (about the evidence
//     only, wireCauses), so the feed's maintainer can research what many boxes could not. Sent with the readings.
//   - SetCommunityFeed and the community readings: the signed feed core received. When a line of an installed product is due for
//     research, an item for the same CVE and product that speaks for the line's versions (inside its ranges, or the same line read by
//     the same line rule) becomes the line's reading instead of a research call: its quote checked again here when its page can be
//     read (a page that no longer has it: the item is not used), its basis decided by this box's own rules (statedForAll), stored as a
//     reading whose research is marked "community". From there every rule of P-6 and P-12 applies unchanged: "affected" with a
//     checked quote opens a finding, "not affected" is a proposal a person confirms in Review AI answers (an exploited CVE only with
//     its extra tick), nothing closes by itself, and no community reading is a proof of the closing gate. An item older than this
//     box's CVE record (record_modified before the record's own dateUpdated, never NVD's lastModified), or met on a box that does not
//     know its record's dateUpdated, is not used; the line is researched as before.

// ModeCommunity is the research mode of a reading another box shared (LineResearch.Detail.Mode): Review AI answers labels it "From the
// community".
const ModeCommunity = "community"

// communityProfile is the profile column of a community reading: no profile of this box made it.
const communityProfile = "community"

// communityIndex is the feed as findings reads it: its items by CVE, in the feed's order.
type communityIndex struct {
	version string
	byCVE   map[string][]communityfeed.FeedItem
}

var errNoChecker = errors.New("findings: no record reader")

// SetCommunityFeed replaces the feed findings applies (core's verified feed; nil clears it) and returns the number of its items about
// a CVE this box has a possible question of. The lines it covers are read at once in the background (ApplyCommunity).
func (s *Service) SetCommunityFeed(ctx context.Context, version string, items []communityfeed.FeedItem) int {
	idx := &communityIndex{version: version, byCVE: map[string][]communityfeed.FeedItem{}}
	for _, it := range items {
		if it.Validate() == nil && it.LineRule == communityfeed.LineRule {
			idx.byCVE[it.CVE] = append(idx.byCVE[it.CVE], it)
		}
	}
	for _, list := range idx.byCVE { // the item more boxes agree on first
		slices.SortStableFunc(list, func(a, b communityfeed.FeedItem) int { return cmp.Compare(b.Contributors, a.Contributors) })
	}
	s.community.idx.Store(idx)
	n := 0
	if items, err := s.possibleItems(ctx, ""); err == nil {
		seen := map[string]bool{}
		for _, it := range items {
			if len(idx.byCVE[it.CVE]) > 0 && !seen[it.CVE] {
				seen[it.CVE] = true
				n += len(idx.byCVE[it.CVE])
			}
		}
	}
	return n
}

// communityState is the feed held in memory and the one pass at a time that applies it.
type communityState struct {
	idx atomic.Pointer[communityIndex]
	mu  sync.Mutex // ApplyCommunity
}

// ApplyCommunity reads, from the feed, every due line no AI research covers yet: the pass for a box whose AI does not run (no profile,
// the module off, the budget used up), and the first look after a new feed. It stores the readings it makes and matches their devices
// again; it returns how many lines it read. A line with a reading that still stands is left alone.
func (s *Service) ApplyCommunity(ctx context.Context) (int, error) {
	idx := s.community.idx.Load()
	if idx == nil || len(idx.byCVE) == 0 {
		return 0, nil
	}
	if s.cfg.Checker == nil {
		return 0, errNoChecker
	}
	s.community.mu.Lock()
	defer s.community.mu.Unlock()
	items, err := s.possibleItems(ctx, "")
	if err != nil {
		return 0, err
	}
	items = slices.DeleteFunc(items, func(it PossibleItem) bool { return len(idx.byCVE[it.CVE]) == 0 })
	units := checkUnits(items, nil)
	byCVE := map[string][]checkUnit{}
	var cves []string
	for _, u := range units {
		if _, ok := byCVE[u.cve]; !ok {
			cves = append(cves, u.cve)
		}
		byCVE[u.cve] = append(byCVE[u.cve], u)
	}
	read := 0
	for _, cve := range cves {
		if ctx.Err() != nil {
			return read, ctx.Err()
		}
		readings, devices, err := s.communityCVE(ctx, cve, byCVE[cve])
		if err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: reading the shared research of a CVE failed", "cve", cve, "error", err)
			continue
		}
		if len(readings) == 0 {
			continue
		}
		if err := s.storeChecks(ctx, nil, readings, nil, nil, nil); err != nil {
			// one CVE's readings that cannot be stored never hold back the others: the next pass tries it again
			s.cfg.Log.WarnContext(ctx, "findings: storing the shared research of a CVE failed", "cve", cve, "error", err)
			continue
		}
		read += len(readings)
		others, err := devicesOfCVE(ctx, s.rd(ctx), cve)
		if err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: reading the devices of a CVE after a shared reading failed", "cve", cve, "error", err)
		}
		for _, d := range others {
			devices[d] = true
		}
		for _, d := range slices.Sorted(mapsKeys(devices)) {
			s.stamps.drop(d)
			if _, err := s.OnMatchChanged(ctx, d); err != nil && !errors.Is(err, ErrUnknownAsset) {
				s.cfg.Log.WarnContext(ctx, "findings: matching a device after a shared reading failed", "device", d, "error", err)
			}
		}
	}
	return read, nil
}

// communityCVE makes the community readings of one CVE's due lines: those with no reading that still stands for the record as it is now.
func (s *Service) communityCVE(ctx context.Context, cve string, units []checkUnit) ([]LineStatement, map[string]bool, error) {
	rec, err := s.cfg.Checker.Record(ctx, cve)
	if err != nil {
		return nil, nil, err
	}
	lines, err := s.linesToAsk(ctx, cve, units)
	if err != nil {
		return nil, nil, err
	}
	recText := recordText(rec, readRecordRows(rec, units[0].id.Product, units[0].q))
	fetch := func(u string) (string, bool) {
		for _, p := range s.cfg.Checker.Fetch(ctx, []string{u}) {
			if p.URL == u && p.Status == "ok" {
				return p.Text, true
			}
		}
		return "", false
	}
	now := s.now()
	devices := map[string]bool{}
	var out []LineStatement
	for _, l := range lines {
		id := l.units[0].id
		if rec.Stamp != "" {
			id.Record = recordHash(rec.Stamp)
		}
		if st := l.last; st != nil && (st.RejectedBy != "" || !st.toResearch() && st.RecordHash == cmpNonEmpty(id.Record, recordHash(""))) {
			continue // a reading of the record as it is now stands, or a person rejected the line's reading: never replaced from the feed
		}
		st, ok := s.communityReading(cve, id, l.units, rec, nil, recText, fetch, now)
		if !ok {
			continue
		}
		out = append(out, st)
		for _, u := range l.units {
			for _, d := range u.devs {
				devices[d] = true
			}
		}
	}
	return out, devices, nil
}

// communityReading is the reading the feed gives one release line (id, with the record as it is now), ok false when no item of the
// feed speaks for it. pages are the reference pages the box read now (nil: none), recText the record's text, fetch the box's own
// guarded fetch of a page.
func (s *Service) communityReading(cve string, id CheckID, units []checkUnit, rec CVERecordText, pages []FetchedPage, recText string,
	fetch func(string) (string, bool), now time.Time) (LineStatement, bool) {
	idx := s.community.idx.Load()
	if idx == nil {
		return LineStatement{}, false
	}
	// only versions the box's own comparison reads as the device states them (the product's scheme, else the generic order): the
	// canonical bounds of the item are written for that comparison, and a version it cannot read is never decided from the feed
	scheme, _ := wireBounds(id.Product)
	if scheme == "" {
		return LineStatement{}, false
	}
	var ids []CheckID
	for _, u := range units {
		if readsVersion(u.id) {
			ids = append(ids, u.id)
		}
	}
	if len(ids) == 0 {
		return LineStatement{}, false
	}
	first := ids[0]
	first.Record = id.Record // the record as it is now, never the one the last match read
	id = first
	for _, it := range idx.byCVE[cve] {
		if !cpeNames(it.Product.CPE, id.Product) {
			continue
		}
		if it.Scheme != scheme {
			continue // bounds written in a scheme this box does not read the product's versions by: never compared
		}
		// A record whose last change this box does not know cannot be compared (the sender's rule too): the line is researched here.
		if at, ok := communityfeed.ParseRecordTime(it.RecordModified); !ok || rec.Modified.IsZero() || rec.Modified.Truncate(time.Second).After(at) { // items carry whole seconds
			continue // this box's record changed since the research read it: the line is researched here
		}
		for _, cand := range communityCandidates(it, id) {
			st, ok := communityStatement(cve, id, ids, units[0].q, it, cand, rec, pages, recText, fetch, now)
			if ok {
				return st, true
			}
		}
	}
	return LineStatement{}, false
}

// readsVersion says the box's own comparison reads id's version as the device states it: the product's scheme (with the build), else
// the generic order of versions.
func readsVersion(id CheckID) bool {
	if sc := productScheme(id.Product); sc != nil {
		_, ok := sc.Installed(id.Version, id.Build)
		return ok
	}
	_, ok := parseVersion(id.Version)
	return ok && id.Build == ""
}

// communityCandidates are the statements an item may make for id's line: one per range with an end (status fixed: inside it is
// affected, past its fix on the same train is not affected, verdictFor decides), or the line's own verdict when the item speaks for
// the whole line and the line is id's, read by the same line rule.
func communityCandidates(it communityfeed.FeedItem, id CheckID) []LineStatement {
	var out []LineStatement
	// a "not affected" item keeps its verdict: its ranges are never read as a fixed statement (inside them it would call a version
	// affected); it speaks only for its own line
	if it.Verdict == communityfeed.VerdictNotAffected && it.AppliesTo == communityfeed.AppliesRanges {
		it.AppliesTo = communityfeed.AppliesLine
	}
	switch it.AppliesTo {
	case communityfeed.AppliesRanges:
		for _, r := range it.Ranges {
			intro := r.Introduced
			if intro == "0" {
				intro = ""
			}
			out = append(out, LineStatement{Status: StatementFixed, Introduced: intro, FixedIn: r.Fixed, Last: r.LastAffected, StatedLine: it.Line})
		}
	case communityfeed.AppliesLine:
		// the same line read by the same rule; for a product with no scheme (its line here is the version) the line the quote names
		// that contains the version ("115" for 115.3.0)
		same := it.Line != "" && (strings.EqualFold(it.Line, id.Line) || productScheme(id.Product) == nil && dottedPrefix(it.Line, id.Version))
		if it.LineRule == communityfeed.LineRule && same {
			out = append(out, LineStatement{Status: it.Verdict, Introduced: it.Scope.Introduced, FixedIn: it.Scope.FixedIn, Last: it.Scope.LastAffected, StatedLine: it.Line})
		}
	}
	return out
}

// communityStatement completes one candidate into the line's reading: the quote checked again where this box can read it, the page
// marked the vendor's by the record's tags or the vendor's host, the basis decided by this box. ok false when the page this box read no
// longer has the quote, the page names neither the CVE nor an advisory of the record, or the reading decides no version of the line.
func communityStatement(cve string, id CheckID, ids []CheckID, q Question, it communityfeed.FeedItem, st LineStatement, rec CVERecordText,
	pages []FetchedPage, recText string, fetch func(string) (string, bool), now time.Time) (LineStatement, bool) {
	record := it.URL == communityfeed.RecordURL(cve)
	// the feed checked the quote on its page; unless this box reads that page itself, the item's own check stands
	text, reachable, check := "", false, it.QuoteCheck
	switch {
	case record:
		text, reachable, check = recText, recText != "", communityfeed.QuoteDigest
	default:
		for _, p := range pages {
			if p.Status == "ok" && (p.URL == it.URL || httpsForm(p.URL) == it.URL) {
				text, reachable = p.Text, true
			}
		}
		// fetched only on a site the CVE record itself references: a signed feed never makes the box contact a host its sender chose
		if !reachable && fetch != nil && referenceHost(rec.Refs, it.URL) {
			text, reachable = fetch(it.URL)
		}
		if reachable {
			check = communityfeed.QuoteLive
		}
	}
	if reachable && (!quoteFound(it.Quote, text) || !record && !aboutCVE(text, cve, rec.Refs)) {
		return LineStatement{}, false // the page as this box reads it now does not say it: the line is researched here
	}
	st.CVE, st.Product, st.Line = cve, id.Product, id.Line
	st.RecordHash = cmpNonEmpty(id.Record, recordHash(""))
	st.PageHash = pageHash("community1\x1f" + it.URL + "\x1f" + it.Quote)
	if reachable {
		st.PageHash = pageHash(text)
	}
	st.Quote, st.QuoteFound = oneLine(it.Quote, 400), true
	if !record {
		st.URL, st.Host = it.URL, hostOf(it.URL)
		fp := []FetchedPage{{URL: it.URL}}
		markVendorPages(fp, rec.Refs, id.Product)
		st.VendorPage = fp[0].Vendor
	}
	st.Model, st.Profile, st.AskedBy, st.AskedAt, st.SeenAt = oneLine(it.Model, 80), communityProfile, SystemUser, now, now
	st.Reason = oneLine(communityReason(it), 600)
	st.Basis = BasisStated
	if it.Basis == communityfeed.BasisInferred {
		st.Basis, st.Introduced, st.FixedIn, st.Last = BasisInferred, "", "", ""
		if st.Status != StatementAffected && st.Status != StatementNotAffected {
			return LineStatement{}, false
		}
	} else {
		var eds []string
		if e := strings.ToLower(strings.TrimSpace(edition(q))); e != "" {
			eds = []string{e}
		}
		if !st.statedForAll(ids, ownNames(rec, id.Product), eds, ownVendors(id.Product)) {
			st.Basis = BasisUnpaired
		}
	}
	if st.Status == StatementFixed && st.FixedIn == "" && st.Last == "" {
		return LineStatement{}, false
	}
	if !slices.ContainsFunc(ids, func(x CheckID) bool { return st.verdictFor(x) != "" }) {
		return LineStatement{}, false // it decides no version installed on the line
	}
	basis := communityfeed.BasisStated
	if st.Basis != BasisStated {
		basis = communityfeed.BasisInferred
	}
	st.Research = &LineResearch{Layer: "quick", QuoteCheck: check, Detail: ResearchDetail{Mode: ModeCommunity, Verdict: it.Verdict, Basis: basis,
		FixedIn: oneLine(st.FixedIn, 100), Note: oneLine(communityNote(reachable, record, check), 300), Steps: []ResearchStep{}, Reader: researchReader,
		Community: &CommunityResearch{Contributors: it.Contributors, VendorDomain: !record && st.VendorPage}}}
	st.Key = st.identity()
	return st, true
}

// referenceHost says the page u is on a site the CVE record references (the host of one of its references, as typed or in its https
// form): the only sites the box contacts to check a shared quote again.
func referenceHost(refs []RefLink, u string) bool {
	h := hostOf(u)
	if h == "" {
		return false
	}
	for _, r := range refs {
		if hostOf(r.URL) == h || hostOf(httpsForm(r.URL)) == h {
			return true
		}
	}
	return false
}

// communityReason is the reading's reason as a person reads it: who stated it and how many boxes agree.
func communityReason(it communityfeed.FeedItem) string {
	boxes := "one other Vedette box"
	if it.Contributors > 1 {
		boxes = fmt.Sprintf("%d other Vedette boxes", it.Contributors)
	}
	why := map[string]string{
		communityfeed.ReasonStatedRange:      "the cited page states the affected versions",
		communityfeed.ReasonStatedUnaffected: "the cited page states the release line is not affected",
		communityfeed.ReasonReleasedAfterFix: "the release line came after every stated fix",
		communityfeed.ReasonVendorListOmits:  "the vendor's list names no later release line",
	}[it.Reason]
	if why == "" {
		why = "inferred from the cited page"
	}
	return "From the community: researched by " + boxes + "; " + why + "."
}

func communityNote(reachable, record bool, check string) string {
	switch {
	case check == QuotePerson:
		return "Shared by the feed's maintainer, who read this quote on the page; no program can read that page, so this box did not check it."
	case reachable && record:
		return "Shared by other Vedette boxes; this box found the quote in the CVE record."
	case reachable:
		return "Shared by other Vedette boxes; this box found the quote on the page itself."
	}
	return "Shared by other Vedette boxes; the feed's review found the quote on the page, which this box did not read (it reads only the sites the CVE record references)."
}

// IsCommunity says the reading was shared by other boxes.
func (st LineStatement) IsCommunity() bool {
	return st.Research != nil && st.Research.Detail.Mode == ModeCommunity
}

// cpeNames says a CPE's vendor:product (part aside) is the product of key: one of the catalogue product's NVD names, or, for a product
// the catalogue does not list, the key's own vendor and product compared letter for letter (productid.Norm).
func cpeNames(cpe, key string) bool {
	f := strings.Split(cpe, ":")
	if len(f) < 5 {
		return false
	}
	vendor, product := f[3], f[4]
	if p, ok := productid.ByKey(key); ok && p.HasCPE() {
		return slices.ContainsFunc(p.CPEs, func(c productid.CPEName) bool { return !c.Prefix && c.Vendor == vendor && c.Product == product })
	}
	v, pr, _ := strings.Cut(key, "|")
	return productid.Norm(v) != "" && productid.Norm(v) == productid.Norm(vendor) && productid.Norm(pr) == productid.Norm(product)
}

// productCPE is the standard id a product is shared by: its catalogue NVD name, else a row of the CVE record that names the same vendor
// and product letter for letter (public data of this very CVE). "" when neither: the box's own name of a product never leaves it.
func productCPE(key string, rec CVERecordText) string {
	if p, ok := productid.ByKey(key); ok {
		for _, c := range p.CPEs {
			if !c.Prefix {
				return "cpe:2.3:" + c.Part + ":" + c.Vendor + ":" + c.Product
			}
		}
		return ""
	}
	v, pr, _ := strings.Cut(key, "|")
	for _, r := range rec.Rows {
		if productid.Norm(r.Vendor) != "" && productid.Norm(r.Vendor) == productid.Norm(v) && productid.Norm(r.Product) == productid.Norm(pr) {
			if cpe := "cpe:2.3:a:" + cpeWord(r.Vendor) + ":" + cpeWord(r.Product); communityfeed.ValidCPE(cpe) {
				return cpe
			}
		}
	}
	return ""
}

func cpeWord(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), " ", "_")
}

// ---- sending ----

// SharedReadings are the readings of this box's own research after since, that may be shared, as communityfeed items, in the order
// of their mark (asked time, then statement key), with the mark of each. A reading is shared only when: the customer's research made it
// (never a reading another box shared, never one a person rejected); its quote was checked (tool, digest or live); it decides
// (affected, fixed, not affected); its record is the record as it is now; its product has a standard id (productCPE); and it can speak
// for another box's version: ranges with an end, or a line the product's scheme reads that is no version installed on this box. At
// most limit readings are looked at; a reading whose record cannot be read now ends the look before it, so it is looked at again the
// next call. last is the mark of the last reading looked at (since when none), so the next call starts after it; a caller that sends
// only some of the items starts after the last one it sent.
func (s *Service) SharedReadings(ctx context.Context, since communityfeed.Mark, limit int) (items []communityfeed.Item, marks []communityfeed.Mark,
	last communityfeed.Mark, err error) {
	last = since
	if s.cfg.Checker == nil {
		return nil, nil, last, nil
	}
	sts, err := statementsWhere(ctx, s.rd(ctx), `rejected_by IS NULL AND quote_found = 1 AND status IN ('affected', 'fixed', 'not_affected')
		AND (asked_at > ?1 OR asked_at = ?1 AND statement_key > ?2)
		AND statement_key IN (SELECT statement_key FROM fnd_line_research WHERE quote_check IN ('tool', 'digest', 'live')
			AND ifnull(json_extract(detail, '$.mode'), '') <> ?3)
		ORDER BY asked_at, statement_key LIMIT ?4`, formatTS(since.At), since.Key, ModeCommunity, max(1, min(limit, communityfeed.MaxItems)))
	if err != nil || len(sts) == 0 {
		return nil, nil, last, err
	}
	installed, err := s.installedVersions(ctx)
	if err != nil {
		return nil, nil, last, err
	}
	recs := map[string]*CVERecordText{}
	for _, st := range sts {
		rec, ok := recs[st.CVE]
		if !ok {
			if r, err := s.cfg.Checker.Record(ctx, st.CVE); err == nil {
				rec = &r
			}
			recs[st.CVE] = rec
		}
		if rec == nil {
			break // the record cannot be read now: this reading and the ones after it are looked at the next call
		}
		mark := communityfeed.Mark{At: st.AskedAt, Key: st.Key}
		last = mark
		if rec.Modified.IsZero() || rec.Stamp == "" || recordHash(rec.Stamp) != st.RecordHash {
			continue // a reading of an older record, or a record whose last change is not known: another box could not compare it
		}
		if it, ok := shareItem(st, *rec, installed); ok {
			items, marks = append(items, it), append(marks, mark)
		}
	}
	return items, marks, last, nil
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return store.FormatTS(t)
}

// installedVersions is every version installed on a device here (lower case): a release line equal to one is never sent.
func (s *Service) installedVersions(ctx context.Context) (map[string]bool, error) {
	installed, _, err := s.boxSoftware(ctx)
	return installed, err
}

// boxSoftware is every version installed on a device here (lower case) and every software line by device and line id (swKey), as the
// match reads them (with the products the AI chose).
func (s *Service) boxSoftware(ctx context.Context) (map[string]bool, map[string]Software, error) {
	ids, err := s.cfg.Inventory.AssetIDs(ctx)
	if err != nil {
		return nil, nil, err
	}
	out, lines := map[string]bool{}, map[string]Software{}
	for _, id := range ids {
		a, ok, err := s.cfg.Inventory.MatchInput(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		for _, sw := range a.Software {
			for _, v := range []string{sw.Version, sw.PkgVersion} {
				if v != "" {
					out[strings.ToLower(strings.TrimSpace(v))] = true
				}
			}
			if sw.ID != "" {
				lines[swKey(id, sw.ID)] = sw
			}
		}
	}
	return out, lines, nil
}

func swKey(asset, software string) string { return asset + "\x1f" + software }

// ---- questions ----

// wireCauses are the causes of a possible CVE that are facts about the product's public evidence, as a question carries them. Every
// other cause is about this box (no AI set up, its budget, a version only the device states, a person's choice, an identity the box
// could not tie, a distribution's word on its own build) and is never sent.
var wireCauses = map[string]string{
	CauseVendorSilent:   communityfeed.CauseVendorSilent,
	CausePageUnreadable: communityfeed.CausePageUnreadable,
	CauseAIUnsure:       communityfeed.CauseAIUnsure,
	CausePendingNVD:     communityfeed.CausePendingNVD,
}

// SharedQuestions are the (CVE, product, release line) this box could not settle from public evidence, after since, that may be
// shared, as communityfeed questions, in the order of their mark (time tried, then questionKey), with the mark of each. A possible CVE
// is asked only when: its cause is one of wireCauses; the box tried to settle it (the time of its last reading or check, of its last
// failed page read, or of the match for a CVE NVD has not answered); a reading or check it rests on is of the record as it is now; its
// product has a standard id (productCPE); and the record's dateUpdated is known. The line goes only when the product's scheme reads it
// from the installed version and it is no version installed here (shareQuestion). One question per CVE, product and line (the newest
// try). At most limit; a CVE whose record cannot be read now holds back every question tried at or after its time, so none is passed
// over. last is the mark of the last question returned (since when none), so the next call starts after it.
func (s *Service) SharedQuestions(ctx context.Context, since communityfeed.Mark, limit int) (qs []communityfeed.Question, marks []communityfeed.Mark,
	last communityfeed.Mark, err error) {
	last = since
	if s.cfg.Checker == nil {
		return nil, nil, last, nil
	}
	items, err := s.possibleItems(ctx, "")
	if err != nil {
		return nil, nil, last, err
	}
	rs, unread := s.ReadState(ctx), s.unreadTimes()
	type asked struct {
		it    PossibleItem
		cause string
		at    time.Time
	}
	var tried []asked
	for _, it := range items {
		cause, ok := wireCauses[PossibleCause(it, rs)]
		if !ok {
			continue
		}
		if at := triedAt(it, cause, unread); !at.IsZero() && !at.Before(since.At) {
			tried = append(tried, asked{it, cause, at})
		}
	}
	if len(tried) == 0 {
		return nil, nil, last, nil
	}
	installed, lines, err := s.boxSoftware(ctx)
	if err != nil {
		return nil, nil, last, err
	}
	recs := map[string]*CVERecordText{}
	type question struct {
		q    communityfeed.Question
		mark communityfeed.Mark
	}
	byKey := map[string]question{}
	var held time.Time // the earliest time of a question whose record cannot be read now
	for _, a := range tried {
		rec, ok := recs[a.it.CVE]
		if !ok {
			if r, err := s.cfg.Checker.Record(ctx, a.it.CVE); err == nil {
				rec = &r
			}
			recs[a.it.CVE] = rec
		}
		if rec == nil {
			if held.IsZero() || a.at.Before(held) {
				held = a.at
			}
			continue
		}
		if c := a.it.Check; a.cause != communityfeed.CausePendingNVD && c != nil &&
			(c.Stale && !unread[a.it.Question.CheckKey].After(c.CheckedAt) || c.Reading != nil && c.Reading.RecordHash != recordHash(rec.Stamp)) {
			continue // what the box tried was an older record: it tries the record as it is now first
		}
		product, line, version, build := questionLine(a.it.Question, lines)
		q, ok := shareQuestion(a.it.CVE, product, schemeLine(product, line, version, build), a.cause, a.at, *rec, installed)
		if !ok {
			continue
		}
		k := questionKey(q)
		if prev, seen := byKey[k]; !seen || a.at.After(prev.mark.At) {
			byKey[k] = question{q, communityfeed.Mark{At: a.at, Key: k}}
		}
	}
	all := slices.SortedFunc(maps.Values(byKey), func(a, b question) int { return a.mark.Compare(b.mark) })
	all = slices.DeleteFunc(all, func(x question) bool { return !x.mark.After(since) || !held.IsZero() && !x.mark.At.Before(held) })
	all = all[:min(len(all), max(1, min(limit, communityfeed.MaxQuestions)))]
	for _, x := range all {
		qs, marks = append(qs, x.q), append(marks, x.mark)
	}
	if len(all) > 0 {
		last = all[len(all)-1].mark
	}
	return qs, marks, last, nil
}

// questionKey orders questions tried at the same time and names one question: its CVE, product ids and line.
func questionKey(q communityfeed.Question) string {
	return q.CVE + "|" + q.Product.CPE + "|" + q.Product.Purl + "|" + q.Line
}

// triedAt is when the box last tried to settle a possible CVE whose wire cause is cause: the match that found it when NVD has not
// answered, else the newest of its reading or check and of the last read of its pages that failed. Zero: never tried.
func triedAt(it PossibleItem, cause string, unread map[string]time.Time) time.Time {
	if cause == communityfeed.CausePendingNVD {
		return it.Question.AskedAt
	}
	var at time.Time
	if it.Check != nil {
		at = it.Check.CheckedAt
	}
	if u := unread[it.Question.CheckKey]; it.Question.CheckKey != "" && u.After(at) {
		at = u
	}
	return at
}

// questionLine is the product (core/productid key), line, version and build a possible CVE asks about: its check identity's, else (a
// question no check reads, such as a CVE NVD has not answered) its software line's product, version and stated build. product "" when
// the box has no product for it.
func questionLine(q Question, lines map[string]Software) (product, line, version, build string) {
	if id := q.Detail.Check; id != nil && id.Product != "" {
		return id.Product, id.Line, id.Version, id.Build
	}
	sw, ok := lines[swKey(q.AssetID, q.SoftwareID)]
	if q.SoftwareID == "" || !ok {
		return "", "", "", ""
	}
	if product = productKey(sw); product == "" || q.Detail.Version == "" {
		return product, "", "", ""
	}
	return product, releaseLine(product, q.Detail.Version, statedBuild(sw)), q.Detail.Version, statedBuild(sw)
}

// schemeLine is line when the product's scheme reads it from the installed version (the label of its line start), else "": a line
// that is the version itself (a product with no scheme, or a version the scheme does not read) is never sent.
func schemeLine(product, line, version, build string) string {
	sc := productScheme(product)
	if sc == nil || line == "" {
		return ""
	}
	v, ok := sc.Installed(version, build)
	if !ok || versionscheme.LineStart(v).Label != line {
		return ""
	}
	return line
}

// readingLine is a stored reading's line when the product's scheme reads it and names that release's line by the same label (DSM
// "7.2.1", Java "17", the kernel's "6.1"), else "": the line of a version the scheme did not read is the version itself and never sent.
func readingLine(product, line string) string {
	sc := productScheme(product)
	if sc == nil || line == "" {
		return ""
	}
	v, ok := sc.Parse(line)
	if !ok || versionscheme.LineStart(v).Label != line {
		return "" // a release, not its line ("6.8.0-45-generic", ESXi's "8.0.3" read without its build)
	}
	return line
}

// shareQuestion is the strict builder of a question, field by field: the CVE, the product's standard id (productCPE, never the box's own
// name of it), the release line (the caller passes only a line the product's scheme read, schemeLine) when it is no version installed
// on this box, the cause, the record's dateUpdated and the day tried. ok false when the product has no
// standard id or the record's dateUpdated is not known.
func shareQuestion(cve, product, line, cause string, at time.Time, rec CVERecordText, installed map[string]bool) (communityfeed.Question, bool) {
	if product == "" || rec.Modified.IsZero() {
		return communityfeed.Question{}, false
	}
	cpe := productCPE(product, rec)
	if cpe == "" {
		return communityfeed.Question{}, false
	}
	if installed[strings.ToLower(strings.TrimSpace(line))] {
		line = ""
	}
	q := communityfeed.Question{CVE: cve, Product: communityfeed.Product{CPE: cpe}, Line: line, LineRule: communityfeed.LineRule, Cause: cause,
		RecordModified: communityfeed.RecordTime(rec.Modified), AskedAt: communityfeed.Day(at)}
	if q.Line != "" && q.Validate() != nil {
		q.Line = "" // a line the wire cannot carry: the question is about the product
	}
	if q.Validate() != nil {
		return communityfeed.Question{}, false
	}
	return q, true
}

// wireBounds is the scheme a product's version bounds are written in on the wire, and the function that writes a bound in that scheme's
// canonical form (communityfeed.CanonicalVersion; "" when it cannot: the item is not shared, a bound is never guessed). The sender
// writes every bound of an item through it (shareItem) and the receiver reads only items of the same scheme (communityReading), so two
// boxes compare bounds only when both read them the same way. A product whose version scheme the wire format names is written in it
// ("vmware-esxi/1"); any other in the generic dotted scheme.
func wireBounds(product string) (scheme string, canon func(string) string) {
	scheme = communityfeed.SchemeDotted
	if sc := productScheme(product); sc != nil {
		if i := slices.IndexFunc(communityfeed.Schemes(), func(w string) bool { return strings.HasPrefix(w, sc.Name+"/") }); i >= 0 {
			scheme = communityfeed.Schemes()[i]
		} else {
			scheme = "" // a scheme the wire format does not name: the product's bounds are never written in another one
		}
	}
	return scheme, func(v string) string {
		if scheme == "" || v == "" {
			return ""
		}
		c, ok := communityfeed.CanonicalVersion(scheme, v)
		if !ok {
			return ""
		}
		return c
	}
}

// shareItem is the strict builder: one stored reading to one item, field by field from an allowlist. Nothing of the reading that the
// box or the model wrote in its own words (the reason, the profile, who asked, the research's steps and pages) is read.
func shareItem(st LineStatement, rec CVERecordText, installed map[string]bool) (communityfeed.Item, bool) {
	if st.Research == nil || st.IsCommunity() {
		return communityfeed.Item{}, false
	}
	cpe := productCPE(st.Product, rec)
	if cpe == "" {
		return communityfeed.Item{}, false
	}
	u := communityfeed.RecordURL(st.CVE)
	if st.URL != "" {
		var ok bool
		if u, ok = communityfeed.PublicURL(st.URL); !ok {
			return communityfeed.Item{}, false
		}
	}
	it := communityfeed.Item{CVE: st.CVE, Product: communityfeed.Product{CPE: cpe}, Verdict: st.Status, URL: u, Quote: communityfeed.ClipQuote(st.Quote),
		QuoteCheck: st.Research.QuoteCheck, Model: communityfeed.ModelFamily(st.Model), ResearchedAt: communityfeed.Day(st.AskedAt),
		PageFetched: communityfeed.Day(st.SeenAt), RecordModified: communityfeed.RecordTime(rec.Modified), LineRule: communityfeed.LineRule,
		Basis: communityfeed.BasisStated, Ranges: []communityfeed.Range{}}
	scheme, canon := wireBounds(st.Product)
	if scheme == "" {
		return communityfeed.Item{}, false
	}
	it.Scheme = scheme
	// stated on the wire is the cited page's own statement about this product (this box's stated or unpaired: whether every release
	// the quote names follows the product's name, a receiver decides again by its own rules); inferred is from another product's line
	if st.Basis == BasisInferred {
		it.Basis = communityfeed.BasisInferred
	}
	// the line: the release line the product's scheme reads, else (a product with no scheme, whose line here is the installed version
	// itself) the line as the quote names it ("115"); never a version installed here
	line := readingLine(st.Product, st.Line)
	if productScheme(st.Product) == nil {
		line = ""
		if st.StatedLine != "" && namesToken(st.Quote, st.StatedLine) {
			line = st.StatedLine
		}
	}
	if line != "" && !installed[strings.ToLower(line)] && len(line) <= 64 {
		it.Line = line
	}
	if st.Basis != BasisInferred {
		fixed, intro, last := canon(st.FixedIn), canon(st.Introduced), canon(st.Last)
		if fixed == "" && st.FixedIn != "" || intro == "" && st.Introduced != "" || last == "" && st.Last != "" {
			return communityfeed.Item{}, false // a bound the scheme cannot write in its canonical form
		}
		it.Scope = communityfeed.Scope{FixedIn: fixed, Introduced: intro, LastAffected: last}
		if fixed != "" || last != "" {
			if fixed != "" {
				last = ""
			}
			it.Ranges = []communityfeed.Range{{Introduced: cmpNonEmpty(intro, "0"), Fixed: fixed, LastAffected: last}}
		}
	}
	// a line first released after every stated fix (laterline.go): the line as the release sentence names it ("9"), the vendor's fix or
	// last affected release, and the reason the box checked: a stated fix, or a list of affected releases that leaves the later line out
	raf := st.Research.Detail.ReleasedAfterFix
	if raf != nil && st.Status == StatementNotAffected {
		it.Line, it.Ranges, it.Scope = "", []communityfeed.Range{}, communityfeed.Scope{}
		if raf.Line != "" && !installed[strings.ToLower(raf.Line)] && len(raf.Line) <= 64 {
			it.Line = raf.Line
		}
		fix := canon(raf.Fix)
		if fix == "" && raf.Fix != "" {
			return communityfeed.Item{}, false
		}
		it.Scope.FixedIn = fix
		if raf.Fix != "" && raf.Fix == st.Last && st.FixedIn == "" {
			it.Scope.FixedIn, it.Scope.LastAffected = "", fix
		}
	}
	switch {
	case raf != nil && st.Status == StatementNotAffected:
		if it.Line == "" {
			return communityfeed.Item{}, false
		}
		it.AppliesTo, it.Reason = communityfeed.AppliesLine, communityfeed.ReasonReleasedAfterFix
		if it.Scope.LastAffected != "" {
			it.Reason = communityfeed.ReasonVendorListOmits
		}
	case len(it.Ranges) > 0 && st.Status != StatementNotAffected:
		it.AppliesTo, it.Reason = communityfeed.AppliesRanges, communityfeed.ReasonStatedRange
	case it.Line != "":
		it.AppliesTo, it.Reason = communityfeed.AppliesLine, communityfeed.ReasonOther
		if st.Status == StatementNotAffected && it.Basis == communityfeed.BasisStated {
			it.Reason = communityfeed.ReasonStatedUnaffected
			if st.FixedIn != "" {
				it.Reason = communityfeed.ReasonReleasedAfterFix
			}
		}
	default:
		return communityfeed.Item{}, false // it speaks only for this box's own version
	}
	it.Scope.Note = map[string]string{
		communityfeed.ReasonStatedRange:      "the quoted page states these versions",
		communityfeed.ReasonStatedUnaffected: "the quoted page states this release line is not affected",
		communityfeed.ReasonReleasedAfterFix: "this release line came after every stated fix",
		communityfeed.ReasonVendorListOmits:  "the vendor's list of affected releases leaves this later line out",
	}[it.Reason]
	if it.Scope.Note == "" {
		it.Scope.Note = "inferred from the quoted page"
	}
	if it.Validate() != nil {
		return communityfeed.Item{}, false
	}
	return it, true
}

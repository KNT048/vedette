package findings

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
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
//   - Withdrawal: each community reading keeps the key of the item it was read from (communityfeed.ItemKey). A later feed that no
//     longer carries that key (the item corrected in its product, ranges or verdict, or removed), or the feed switched off, marks the
//     reading withdrawn (markShared): it opens nothing, is no proposal and its line is researched again. A finding only it opened ends
//     as shared_research_withdrawn (goneVia): an exit back to the state without the item, never a "not affected". A person's answer
//     stays as given. A corrected item that still speaks for the line is read before the devices are matched again, so its finding
//     never closes and opens again (applyCommunity).

// ModeCommunity is the research mode of a reading another box shared (LineResearch.Detail.Mode): Review AI answers labels it "From the
// community".
const ModeCommunity = "community"

// communityProfile is the profile column of a community reading: no profile of this box made it.
const communityProfile = "community"

// communityIndex is the feed as findings reads it: its items by CVE, in the feed's order, and the keys of every item it applies
// (communityfeed.ItemKey).
type communityIndex struct {
	version string
	byCVE   map[string][]communityfeed.FeedItem
	keys    map[string]bool
}

var errNoChecker = errors.New("findings: no record reader")

// SetCommunityFeed replaces the feed findings applies (core's verified feed; nil clears it: the Privacy switch is off) and returns the
// number of its items about a CVE this box has a possible question of. The lines it covers are read at once in the background
// (ApplyCommunity), which also withdraws the readings of items the feed no longer carries. A feed with no item withdraws every shared
// reading here, and the devices they concern are matched again: nothing can replace them.
func (s *Service) SetCommunityFeed(ctx context.Context, version string, items []communityfeed.FeedItem) int {
	idx := &communityIndex{version: version, byCVE: map[string][]communityfeed.FeedItem{}, keys: map[string]bool{}}
	for _, it := range items {
		if it.Validate() == nil && it.LineRule == communityfeed.LineRule {
			idx.byCVE[it.CVE] = append(idx.byCVE[it.CVE], it)
			idx.keys[communityfeed.ItemKey(it.Item)] = true
		}
	}
	for _, list := range idx.byCVE { // the item more boxes agree on first
		slices.SortStableFunc(list, func(a, b communityfeed.FeedItem) int { return cmp.Compare(b.Contributors, a.Contributors) })
	}
	s.community.idx.Store(idx)
	if len(idx.byCVE) == 0 {
		s.community.mu.Lock()
		_, err := s.applyCommunity(ctx, idx)
		s.community.mu.Unlock()
		if err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: withdrawing the shared research failed", "error", err)
		}
		return 0
	}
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

// communityState is the feed held in memory, the one pass at a time that applies it, and the lines whose finding stands on a
// reading of the feed, by device, as each device's last match found them (noteShared).
type communityState struct {
	idx atomic.Pointer[communityIndex]
	mu  sync.Mutex // applyCommunity

	smu      sync.Mutex
	standing map[string][]checkUnit // by device; a device matched since the start has an entry, maybe empty
}

// noteShared keeps, for the feed's next pass, the lines of device whose finding stands on a reading of the shared feed (units), as the
// match that asked qs found them: they replace the noted lines of the CVEs qs asks about, and the others stay (a match of a few CVEs
// notes only those). Such a line has no question, so only the match knows what it asks (as noteReadingDue).
func (s *Service) noteShared(device string, qs []Question, units []checkUnit) {
	asked := map[string]bool{}
	for _, q := range qs {
		asked[q.CVE] = true
	}
	s.community.smu.Lock()
	defer s.community.smu.Unlock()
	if s.community.standing == nil {
		s.community.standing = map[string][]checkUnit{}
	}
	kept := slices.DeleteFunc(slices.Clone(s.community.standing[device]), func(u checkUnit) bool { return asked[u.cve] })
	s.community.standing[device] = append(kept, units...)
}

// ApplyCommunity reads, from the feed, every due line no AI research covers yet: the pass for a box whose AI does not run (no profile,
// the module off, the budget used up), and the first look after a new feed. It withdraws the readings of items the feed no longer
// carries, stores the readings it makes and matches their devices again; it returns how many lines it read. A line with a reading that
// still stands is left alone.
func (s *Service) ApplyCommunity(ctx context.Context) (int, error) {
	idx := s.community.idx.Load()
	if idx == nil || len(idx.byCVE) == 0 {
		return 0, nil // no feed since the start leaves every reading as it was; an empty one was applied when it was set
	}
	s.community.mu.Lock()
	defer s.community.mu.Unlock()
	return s.applyCommunity(ctx, idx)
}

// applyCommunity is one pass of the feed idx, in an order that never closes a finding a corrected item still opens:
//  1. the stored shared readings whose item idx no longer carries are found (to withdraw), and those whose item is back;
//  2. the due lines are read from idx: the possible CVEs, and the lines whose finding stands on a reading to withdraw (noteShared),
//     each read as if that reading were gone, so a corrected item that still speaks for the line is its new reading;
//  3. the new readings are stored, then the withdrawals marked in one write (by item, so a new reading is never marked); a CVE whose
//     record could not be read or whose readings could not be stored keeps its readings this pass while the feed still has an item
//     of it (the next pass reads the correction first);
//  4. every device of a CVE that changed is matched once: a finding only a withdrawn reading opened ends as shared_research_withdrawn
//     (goneVia), and a line no longer read from the feed is due for research here.
func (s *Service) applyCommunity(ctx context.Context, idx *communityIndex) (int, error) {
	stored, err := s.sharedStored(ctx)
	if err != nil {
		return 0, err
	}
	gone := map[string]bool{} // statement keys to withdraw now
	var goneCVEs []string
	for _, r := range stored {
		if r.out(idx) && r.mark.Withdrawn.IsZero() {
			gone[r.key] = true
			if !slices.Contains(goneCVEs, r.cve) {
				goneCVEs = append(goneCVEs, r.cve)
			}
		}
	}
	devices := map[string]bool{}
	read := 0
	var readErr error
	var held map[string]bool
	switch {
	case len(idx.byCVE) == 0:
	case s.cfg.Checker == nil:
		readErr = errNoChecker // nothing can be read from the feed here: the withdrawals still apply
	default:
		if read, held, readErr = s.readCommunity(ctx, idx, gone, goneCVEs, devices); readErr != nil {
			return read, readErr // the next pass withdraws, once a corrected item can be read first
		}
	}
	if ctx.Err() != nil {
		return read, ctx.Err()
	}
	changed, err := s.markShared(ctx, idx, held)
	if err != nil {
		return read, err
	}
	for _, cve := range changed {
		ds, err := devicesOfCVE(ctx, s.rd(ctx), cve)
		if err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: reading the devices of a CVE after a shared reading was withdrawn failed", "cve", cve, "error", err)
		}
		for _, d := range ds {
			devices[d] = true
		}
	}
	for _, d := range slices.Sorted(mapsKeys(devices)) {
		s.stamps.drop(d)
		if _, err := s.OnMatchChanged(ctx, d); err != nil && !errors.Is(err, ErrUnknownAsset) {
			s.cfg.Log.WarnContext(ctx, "findings: matching a device after a shared reading failed", "device", d, "error", err)
		}
	}
	return read, readErr
}

// readCommunity makes and stores the readings idx gives the due lines (applyCommunity step 2 and 3), the stored readings of gone
// left out, and adds the devices to match again; it returns how many lines it read and the CVEs whose record could not be read or
// whose readings could not be stored (held: none of their readings is withdrawn this pass).
func (s *Service) readCommunity(ctx context.Context, idx *communityIndex, gone map[string]bool, goneCVEs []string, devices map[string]bool) (int,
	map[string]bool, error) {
	held := map[string]bool{}
	items, err := s.possibleItems(ctx, "")
	if err != nil {
		return 0, held, err
	}
	// a version the box settled from the vendor's word (a document an item pointed to included) is not read from the feed again
	items = slices.DeleteFunc(items, func(it PossibleItem) bool { return len(idx.byCVE[it.CVE]) == 0 || it.State == PossibleSettled })
	units := checkUnits(items, nil)
	have := map[string]bool{}
	for _, u := range units {
		have[u.key] = true
	}
	for _, u := range s.standingUnits(ctx, goneCVEs) {
		if !have[u.key] && len(idx.byCVE[u.cve]) > 0 {
			have[u.key] = true
			units = append(units, u)
		}
	}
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
			return read, held, ctx.Err()
		}
		readings, checks, devs, err := s.communityCVE(ctx, idx, cve, byCVE[cve], gone)
		if err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: reading the shared research of a CVE failed", "cve", cve, "error", err)
			held[cve] = true
			continue
		}
		if len(readings)+len(checks) == 0 {
			continue
		}
		if err := s.storeChecks(ctx, checks, readings, nil, nil, nil); err != nil {
			// one CVE's readings that cannot be stored never hold back the others: the next pass tries it again
			s.cfg.Log.WarnContext(ctx, "findings: storing the shared research of a CVE failed", "cve", cve, "error", err)
			held[cve] = true
			continue
		}
		read += len(readings) + len(checks)
		others, err := devicesOfCVE(ctx, s.rd(ctx), cve)
		if err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: reading the devices of a CVE after a shared reading failed", "cve", cve, "error", err)
		}
		for _, d := range others {
			devs[d] = true
		}
		for d := range devs {
			devices[d] = true
		}
	}
	return read, held, nil
}

// standingUnits is the lines of the CVEs whose finding stands on a reading of the shared feed, as the devices' last match noted them
// (noteShared). A device with such a finding that no match has noted since the start is matched first, which changes nothing (the
// reading still stands) and notes its lines.
func (s *Service) standingUnits(ctx context.Context, cves []string) []checkUnit {
	if len(cves) == 0 {
		return nil
	}
	ds, err := sharedFindingDevices(ctx, s.rd(ctx), cves)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading the findings of shared research failed", "error", err)
	}
	for _, d := range ds {
		s.community.smu.Lock()
		_, noted := s.community.standing[d]
		s.community.smu.Unlock()
		if !noted {
			if _, err := s.OnMatchChanged(ctx, d); err != nil && !errors.Is(err, ErrUnknownAsset) {
				s.cfg.Log.WarnContext(ctx, "findings: matching a device before its shared research is withdrawn failed", "device", d, "error", err)
			}
		}
	}
	s.community.smu.Lock()
	defer s.community.smu.Unlock()
	by := map[string]int{}
	var out []checkUnit
	for _, d := range slices.Sorted(mapsKeys(s.community.standing)) {
		for _, u := range s.community.standing[d] {
			if !slices.Contains(cves, u.cve) {
				continue
			}
			if i, ok := by[u.key]; ok {
				out[i].devs = append(out[i].devs, u.devs...)
				continue
			}
			by[u.key] = len(out)
			u.devs = slices.Clone(u.devs)
			out = append(out, u)
		}
	}
	return out
}

// sharedFindingDevices is the devices with an open finding of one of the CVEs that a reading of the shared feed opened.
func sharedFindingDevices(ctx context.Context, q querier, cves []string) ([]string, error) {
	b, err := json.Marshal(cves)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT asset_id FROM fnd_finding WHERE state = 'open' AND range_origin = ? AND cve IN (SELECT value FROM json_each(?))
		AND json_extract(evidence, '$.community') = 1 ORDER BY 1`, RangeAIRead, string(b))
	if err != nil {
		return nil, fmt.Errorf("findings: reading the findings of shared research: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("findings: reading the findings of shared research: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// carries says a reading may be stored under the feed idx: the box's own reading always; a reading of the shared feed only while idx
// carries the item it was read from (a reading made from a feed that was replaced meanwhile would stand on withdrawn research).
func (idx *communityIndex) carries(st LineStatement) bool {
	if !st.IsCommunity() {
		return true
	}
	return idx != nil && st.Research.Detail.Community != nil && idx.keys[st.Research.Detail.Community.Item]
}

// sharedReading is one stored reading of the shared feed as the withdrawal reads it: its key, CVE and community part.
type sharedReading struct {
	key, cve, product string
	mark              CommunityResearch
}

// out says the feed idx no longer carries the item the reading was read from. A reading stored before readings kept their item
// stands while idx has an item of the same CVE and product (it cannot tell which), and goes with the last of them.
func (r sharedReading) out(idx *communityIndex) bool {
	if r.mark.Item != "" {
		return !idx.keys[r.mark.Item]
	}
	return !slices.ContainsFunc(idx.byCVE[r.cve], func(it communityfeed.FeedItem) bool { return cpeNames(it.Product.CPE, r.product) })
}

// sharedStored is every stored reading of the shared feed.
func (s *Service) sharedStored(ctx context.Context) ([]sharedReading, error) {
	return sharedReadingsOf(ctx, s.rd(ctx))
}

func sharedReadingsOf(ctx context.Context, q querier) ([]sharedReading, error) {
	rows, err := q.QueryContext(ctx, `SELECT s.statement_key, s.cve, s.product_key, ifnull(json_extract(r.detail, '$.community'), '{}') FROM fnd_line_research r
		JOIN fnd_line_statement s ON s.statement_key = r.statement_key WHERE json_extract(r.detail, '$.mode') = ? ORDER BY s.statement_key`, ModeCommunity)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the shared readings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []sharedReading
	for rows.Next() {
		var r sharedReading
		var mark string
		if err := rows.Scan(&r.key, &r.cve, &r.product, &mark); err != nil {
			return nil, fmt.Errorf("findings: reading the shared readings: %w", err)
		}
		if err := json.Unmarshal([]byte(mark), &r.mark); err != nil {
			return nil, fmt.Errorf("findings: reading the shared readings: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// markShared writes, in one write, which stored readings of the shared feed stand under the feed idx: a reading whose item idx no
// longer carries is marked withdrawn (once: the first time stays), one whose item is back loses the mark. It returns the CVEs whose
// readings changed.
func (s *Service) markShared(ctx context.Context, idx *communityIndex, held map[string]bool) ([]string, error) {
	var changed []string
	now := s.now()
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		changed = changed[:0]
		stored, err := sharedReadingsOf(ctx, tx)
		if err != nil {
			return err
		}
		for _, r := range stored {
			out, was := r.out(idx), !r.mark.Withdrawn.IsZero()
			if out == was || out && held[r.cve] && len(idx.byCVE[r.cve]) > 0 {
				continue // unchanged, or its CVE could not be read from the feed this pass: withdrawn once a correction can be read first
			}
			m := r.mark
			m.Withdrawn = time.Time{}
			if out {
				m.Withdrawn = now.UTC()
			}
			b, err := json.Marshal(m.stored())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE fnd_line_research SET detail = json_set(detail, '$.community', json(?)) WHERE statement_key = ?`,
				string(b), r.key); err != nil {
				return fmt.Errorf("findings: marking a shared reading: %w", err)
			}
			if !slices.Contains(changed, r.cve) {
				changed = append(changed, r.cve)
			}
		}
		return nil
	})
	return changed, err
}

// communityCVE makes the community readings of one CVE's due lines: those with no reading that still stands for the record as it is
// now, the stored readings of gone (to be withdrawn) left out.
func (s *Service) communityCVE(ctx context.Context, idx *communityIndex, cve string, units []checkUnit, gone map[string]bool) ([]LineStatement, []Check,
	map[string]bool, error) {
	rec, err := s.cfg.Checker.Record(ctx, cve)
	if err != nil {
		return nil, nil, nil, err
	}
	lines, err := s.linesToAsk(ctx, cve, units, gone)
	if err != nil {
		return nil, nil, nil, err
	}
	recText := recordText(rec, readRecordRows(rec, units[0].id.Product, units[0].q))
	fetchPage := s.pageFetcher(ctx)
	fetch := sharedPage(fetchPage) // a page an item points to: never one it redirects to on another site
	domains := s.vendorDomainsOf(ctx)
	// the record's own reference pages, read only when an item points to a document: they are read beside it, as a check reads them
	recordPages := func(product string) func() []FetchedPage {
		return func() []FetchedPage {
			var out []FetchedPage
			for _, u := range chooseRefs(rec.Refs, product) {
				if p, ok := fetchPage(u); ok {
					out = append(out, p)
				}
			}
			return out
		}
	}
	now := s.now()
	devices := map[string]bool{}
	var out []LineStatement
	var checks []Check // the versions a vendor's document an item points to settles (communityDocuments)
	for _, l := range lines {
		id := l.units[0].id
		if rec.Stamp != "" {
			id.Record = recordHash(rec.Stamp)
		}
		if st := l.last; st != nil && (st.RejectedBy != "" || !st.toResearch() && st.RecordHash == cmpNonEmpty(id.Record, recordHash(""))) {
			continue // a reading of the record as it is now stands, or a person rejected the line's reading: never replaced from the feed
		}
		docs := communityDocuments(idx, cve, l.units, rec, nil, recordPages(l.units[0].id.Product), fetchPage, domains, SystemUser, now)
		checks = append(checks, docs...)
		var st LineStatement
		ok := false
		if len(docs) < len(l.units) {
			st, ok = communityReading(idx, cve, id, l.units, rec, nil, recText, fetch, domains, now)
		}
		if !ok && len(docs) == 0 {
			continue
		}
		if ok {
			out = append(out, st)
		}
		for _, u := range l.units {
			for _, d := range u.devs {
				devices[d] = true
			}
		}
	}
	return out, checks, devices, nil
}

// communityReading is the reading the feed idx (the one the pass reads; nil: none) gives one release line (id, with the record as it is now), ok false when no item of the
// feed speaks for it. pages are the reference pages the box read now (nil: none), recText the record's text, fetch the box's own
// guarded fetch of a page, domains the registrable domains of a product's vendor (vendorDomainsOf).
func communityReading(idx *communityIndex, cve string, id CheckID, units []checkUnit, rec CVERecordText, pages []FetchedPage, recText string,
	fetch func(string) (FetchedPage, bool), domains func(product string) []string, now time.Time) (LineStatement, bool) {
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
			st, ok := communityStatement(cve, id, ids, units[0].q, it, cand, rec, pages, recText, fetch, domains, now)
			if ok {
				// the item it stands on: a later feed that no longer carries it withdraws the reading (markShared); its product id is the
				// scope the closing gate reads it with (communityProofs)
				c := st.Research.Detail.Community
				c.Feed, c.Item, c.CPE = idx.version, communityfeed.ItemKey(it.Item), it.Product.CPE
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
// marked the vendor's by the record's tags or the vendor's host (a page to read, VendorPage), the basis decided by this box, and whether
// the page is on the vendor's own registrable domain (CommunityResearch.VendorDomain: domains of the product's vendor and a page only the
// vendor writes, vendorPage, as a vendor's document is judged; the feed's word on it is never read). ok false when the page this box read no longer has the quote, the page
// names neither the CVE nor an advisory of the record, or the reading decides no version of the line.
func communityStatement(cve string, id CheckID, ids []CheckID, q Question, it communityfeed.FeedItem, st LineStatement, rec CVERecordText,
	pages []FetchedPage, recText string, fetch func(string) (FetchedPage, bool), domains func(product string) []string, now time.Time) (LineStatement, bool) {
	record := it.URL == communityfeed.RecordURL(cve)
	// the feed checked the quote on its page; unless this box reads that page itself, the item's own check stands
	text, reachable, check := "", false, it.QuoteCheck
	final := "" // the address the page was read from after redirects, when this box read it
	switch {
	case record:
		text, reachable, check = recText, recText != "", communityfeed.QuoteDigest
	default:
		for _, p := range pages {
			if p.Status == "ok" && (p.URL == it.URL || httpsForm(p.URL) == it.URL) {
				text, reachable, final = p.Text, true, p.Final
			}
		}
		// fetched only on a site the CVE record itself references: a signed feed never makes the box contact a host its sender chose
		if !reachable && fetch != nil && referenceHost(rec.Refs, it.URL) {
			var p FetchedPage
			p, reachable = fetch(it.URL)
			text, final = p.Text, p.Final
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
		Community: &CommunityResearch{Contributors: it.Contributors, VendorDomain: !record && domains != nil && vendorPage(it.URL, domains(id.Product)) &&
			(final == "" || vendorPage(final, domains(id.Product))),
			Verified: reachable}}}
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

// withdrawn says the reading came from an item of the shared feed that a later feed corrected or removed, or the feed was switched
// off (markShared), and no person rejected it: it is no opener, no proposal and no proof, and its line is researched again. A person's
// rejection of it stays the person's word.
func (st LineStatement) withdrawn() bool {
	return st.RejectedBy == "" && st.IsCommunity() && st.Research.Detail.Community != nil && !st.Research.Detail.Community.Withdrawn.IsZero()
}

// pageFetcher is the box's guarded fetch of one page for one pass, each address fetched once (a page an item points to is read for its
// document and for its quote alike); ok false when the page could not be read.
func (s *Service) pageFetcher(ctx context.Context) func(u string) (FetchedPage, bool) {
	seen := map[string]FetchedPage{}
	return func(u string) (FetchedPage, bool) {
		p, ok := seen[u]
		if !ok {
			p = FetchedPage{URL: u, Status: "failed"}
			for _, f := range s.cfg.Checker.Fetch(ctx, []string{u}) {
				if f.URL == u && f.Status == "ok" {
					p = f
				}
			}
			seen[u] = p
		}
		return p, p.Status == "ok"
	}
}

// recordReference says u is itself one of the CVE record's references (as typed or in its https form), not only on a site one is on.
func recordReference(refs []RefLink, u string) bool {
	return u != "" && slices.ContainsFunc(refs, func(r RefLink) bool { return r.URL == u || httpsForm(r.URL) == u })
}

// sharedPage is fetch for a page a shared item points to: read only when it stays on the host asked for (a redirect to another site,
// an open redirect on a vendor's site included, would let the feed choose the page the box reads).
func sharedPage(fetch func(string) (FetchedPage, bool)) func(string) (FetchedPage, bool) {
	return func(u string) (FetchedPage, bool) {
		p, ok := fetch(u)
		if ok && p.Final != "" && hostOf(p.Final) != hostOf(u) {
			return FetchedPage{URL: u, Status: "failed", Note: "the site redirected to another site"}, false
		}
		return p, ok
	}
}

// communityDocuments are the checks of units (one release line of the product) that a vendor's CSAF or OpenVEX document settles when an
// item of the shared feed idx about the CVE and the product cites it: the item only says which of the CVE record's own references to
// read. Only a document whose address is itself a reference of the record (recordReference; and, when the page was read after a
// redirect, the address it was read from too) is read: a host the record references can serve other paths (a code host's raw files, a
// forum's attachments) whose content anyone writes, so a path the feed chose is never a document of the vendor's here, either way; the
// item is then read as before (communityReading), its "affected" a finding marked as the community's and its "not affected" a proposal
// for a person. The document is a page the box read (pages) or fetched now, and decided exactly as a document the box found itself
// (readAdvisory: its affected versions from any page; its "not affected" only through the closing gate, only from the product vendor's
// own domain, ownDocument with domains). Every page is read beside the others, the record's other reference pages included (pages, the
// ones a check read now; recordPages, read when a document was found and pages is nil): "affected" from any of them wins, whatever their
// order, and "not affected" settles only when none says affected. A version so decided is settled by the vendor's word on the record's
// own reference (DecidedAdvisory, actor's check), never the item's: its verdict, quote and dates are never read, and its withdrawal
// leaves the check, which is the box's own reading of the record's reference. None when no item points to such a document this box can
// read, or nothing decides a version of the line; a person's answer is never asked again (an answered question is no unit).
func communityDocuments(idx *communityIndex, cve string, units []checkUnit, rec CVERecordText, pages []FetchedPage, recordPages func() []FetchedPage,
	fetch func(string) (FetchedPage, bool), domains func(product string) []string, actor string, now time.Time) []Check {
	if idx == nil || len(units) == 0 {
		return nil
	}
	product := units[0].id.Product
	var docs []FetchedPage
	seen := map[string]bool{}
	for _, it := range idx.byCVE[cve] {
		if it.URL == communityfeed.RecordURL(cve) || seen[it.URL] || !cpeNames(it.Product.CPE, product) {
			continue
		}
		seen[it.URL] = true
		var p FetchedPage
		ok := false
		for _, x := range pages {
			if x.Status == "ok" && (x.URL == it.URL || httpsForm(x.URL) == it.URL) {
				p, ok = x, true
			}
		}
		if !recordReference(rec.Refs, it.URL) {
			continue // a path the feed chose on a referenced site: never a document of the vendor's here
		}
		if !ok && fetch != nil {
			p, ok = fetch(it.URL)
		}
		if ok && p.Final != "" && p.Final != it.URL && !recordReference(rec.Refs, p.Final) {
			continue // redirected to an address the record does not reference
		}
		if ok && p.JSON && p.Text != "" {
			docs = append(docs, p)
		}
	}
	if len(docs) == 0 {
		return nil
	}
	if pages == nil && recordPages != nil {
		pages = recordPages()
	}
	for _, p := range pages {
		if p.Status == "ok" && !slices.ContainsFunc(docs, func(d FetchedPage) bool { return d.URL == p.URL }) {
			docs = append(docs, p)
		}
	}
	slices.SortFunc(docs, func(a, b FetchedPage) int { return strings.Compare(a.URL, b.URL) })
	var out []Check
	for _, u := range units {
		var d []string
		if domains != nil {
			d = domains(u.id.Product)
		}
		var best *advisoryVerdict
		var by FetchedPage
		for _, p := range docs {
			v, ok, _ := readAdvisory([]FetchedPage{p}, u.id, cve, d)
			if ok && (best == nil || best.verdict != VerdictAffected && v.verdict == VerdictAffected) {
				best, by = &v, p
			}
		}
		if best == nil {
			continue
		}
		out = append(out, Check{Key: u.key, CVE: cve, ID: u.id, DecidedBy: DecidedAdvisory, Verdict: best.verdict, Quote: best.quote,
			Sources: []CheckSource{{URL: by.URL, Title: by.Title, Status: "ok", Cited: true}}, Reason: advisoryReason(*best), CheckedBy: actor, CheckedAt: now})
	}
	return out
}

// vendorDomainsOf reads the registrable domains of a product's vendor (PossibleChecker.VendorDomains of ownVendors) once per product
// for one pass; a list that cannot be read gives none, so no page is the vendor's own (fail closed).
func (s *Service) vendorDomainsOf(ctx context.Context) func(product string) []string {
	seen := map[string][]string{}
	return func(product string) []string {
		if d, ok := seen[product]; ok {
			return d
		}
		d, err := s.cfg.Checker.VendorDomains(ctx, ownVendors(product))
		if err != nil {
			d = nil
		}
		seen[product] = d
		return d
	}
}

// communityShadow is what the readings of the shared research feed state to the closing gate about finding f's pair (gateGoneOf):
// the reading of the line that applies now and an older one it holds open (readingFor, with the line's version as it is now and the CVE
// record as the catalogue holds it), each as communityProofs builds it; nil when they state nothing. sts are the stored readings of
// f's CVE.
func communityShadow(sts []LineStatement, lines map[string]line, vulns map[string]Vuln, f Finding) *gateShadow {
	l, ok := lines[f.SoftwareID]
	v, okV := vulns[f.CVE]
	if !ok || !okV || l.reading == nil || l.reading.Version == "" {
		return nil
	}
	product := productKey(l.sw)
	if product == "" {
		return nil
	}
	build := statedBuild(l.sw)
	id := CheckID{Product: product, Line: releaseLine(product, l.reading.Version, build), Version: l.reading.Version, Build: build,
		Record: recordHash(v.Stamp)}
	r := readingFor(sts, f.CVE, id)
	var g *gateShadow
	for _, st := range []*LineStatement{r.applied, r.held} {
		if st == nil {
			continue
		}
		ps, line, ver, scheme := communityProofs(*st, id)
		if len(ps) == 0 {
			continue
		}
		if g == nil {
			g = &gateShadow{producer: prodCommunity, line: line, ver: ver, scheme: scheme}
		}
		g.proofs = append(g.proofs, ps...)
	}
	return g
}

// communityProofs is what one stored reading of the shared feed states to the closing gate for the line read as id: one proof of format
// community, which never closes (Gate) and only says what the item claims for the version, with the installation's release line and
// version as the proof's scope reads them (line; ver in scheme, "" for the generic order). The scope:
//   - the product of the item's id (CommunityResearch.CPE), contained only through the line's own names, as for every proof;
//   - the upstream build: research reads vendor pages, never a distribution's build of the product (origin_other_build there);
//   - the versions as the reading states them, in the scheme its bounds are written in (wireBounds: dotted is the generic order, a
//     versionscheme name is that notation): past a fix (fixed_at, within the release line the item names), the line stated not affected
//     (stated_unaffected), or the affected span or line; every platform (the wire format names none), no single installation.
//
// None for a reading of the box's own research, a person's rejected or a withdrawn one, one of another record than id's (stale), one
// inferred from another product's line, one whose quote was not found, one that decides nothing for id's version (verdictFor), and a
// product whose scheme the wire format does not name. An unpaired reading (a version of its quote does not follow the product's name)
// states what it says like a stated one: it opens a finding and its "not affected" is a person's to confirm, and the proof only ever
// names that or holds.
func communityProofs(st LineStatement, id CheckID) (ps []Proof, line, ver, scheme string) {
	if !st.IsCommunity() || st.RejectedBy != "" || st.withdrawn() || id.Record != "" && st.RecordHash != id.Record || st.Basis == BasisInferred ||
		!st.QuoteFound {
		return nil, "", "", ""
	}
	verdict := st.verdictFor(id)
	wire, _ := wireBounds(st.Product)
	if verdict == "" || wire == "" {
		return nil, "", "", ""
	}
	vs, ver := VersionSet{Scheme: SchemeGeneric}, id.Version
	if sc := productScheme(st.Product); sc != nil {
		iv, ok := sc.Installed(id.Version, id.Build)
		if !ok {
			return nil, "", "", ""
		}
		if ver, ok = vendorText(sc, iv); !ok {
			return nil, "", "", ""
		}
		vs.Scheme, scheme = sc.Name, sc.Name
	}
	line = cmpNonEmpty(st.StatedLine, st.Line)
	p := Proof{Kind: ProofFixedAt, CVE: st.CVE, Producer: prodCommunity, Quote: st.Quote,
		Scope: Scope{Product: cpeRef(st.Research.Detail.Community), Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true}},
		Src: ProofSource{Format: FormatCommunity, Publisher: prodCommunity, Ref: cmpNonEmpty(st.URL, communityfeed.RecordURL(st.CVE)),
			Community: communityRef(st)}}
	bounded := st.FixedIn != "" || st.Last != ""
	switch {
	case verdict == VerdictNotAffected && st.Status == StatementFixed && bounded:
		p.Says, vs.Ranges = SaysNotAffected, []Span{{From: st.FixedIn}}
		if st.FixedIn == "" {
			vs.Ranges = []Span{{From: st.Last, FromExcl: true}}
		}
	case verdict == VerdictNotAffected:
		p.Kind, p.Says, vs = ProofStatedUnaffected, SaysNotAffected, VersionSet{Every: true}
	case bounded:
		p.Says, vs.Ranges = SaysAffected, []Span{{From: st.Introduced, To: st.FixedIn}}
		if st.FixedIn == "" {
			vs.Ranges = []Span{{From: st.Introduced, To: st.Last, ToIncl: true}}
		}
	default:
		p.Says, vs = SaysAffected, VersionSet{Every: true}
	}
	if vs.Every || st.StatedLine != "" {
		vs.Lines = []string{line}
	} else {
		line = ""
	}
	p.Scope.Versions = vs
	return []Proof{p}, line, ver, scheme
}

// cpeRef is the vendor and product of a shared item's product id; none when it is not known (a reading stored before readings kept
// it): the scope then names no product and contains nothing (product_unproved).
func cpeRef(c *CommunityResearch) ProductRef {
	if c == nil {
		return ProductRef{}
	}
	f := strings.Split(c.CPE, ":")
	if len(f) < 5 {
		return ProductRef{}
	}
	return ProductRef{Vendor: f[3], Product: f[4]}
}

// communityRef is the shared item a reading of the feed was read from, as a proof's source names it.
func communityRef(st LineStatement) *CommunityRef {
	c := st.Research.Detail.Community
	if c == nil {
		c = &CommunityResearch{}
	}
	return &CommunityRef{Feed: c.Feed, Item: c.Item, Contributors: c.Contributors, VendorDomain: c.VendorDomain, QuoteCheck: st.Research.QuoteCheck,
		Verified: c.Verified, Stated: cmpNonEmpty(st.Basis, BasisStated) == BasisStated}
}

// communityClash is the one case where research other boxes shared holds a pair: an affected statement of format community whose
// quote this box found itself (CommunityRef.Verified: on the page it read, never the feed's own check, whatever it says) on the
// vendor's own registrable domain (CommunityRef.VendorDomain, computed here), stated for this product (CommunityRef.Stated: an unpaired
// reading's bounds are not the quote's word on this product, so it names a cause but never blocks), and whose scope contains
// installation in. The vendor then
// says this version is affected on its own site, which a "not affected" from other data contradicts: a record conflict (Blocker),
// which holds and never closes. The feed's word alone (a quote it checked, a page the box did not read) or a page on another site
// never blocks.
func communityClash(cve string, in Installation, ps []Proof) []Blocker {
	for _, p := range ps {
		c := p.Src.Community
		if p.Src.Format != FormatCommunity || p.Says != SaysAffected || c == nil || !c.VendorDomain || !c.Verified || !c.Stated {
			continue
		}
		if t, _ := p.Scope.Contains(in); t == Yes {
			return []Blocker{{CVE: cve, Cause: CauseRecordClash, Producer: prodCommunity}}
		}
	}
	return nil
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

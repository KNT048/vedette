package findings

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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

// The shared research feed (P-14). Two parts, both about products and never about the box:
//
//   - SharedReadings: what the pages the customer's own research read state about a product (P-12), as communityfeed claims: from a
//     reading of the box's own research that is affected or fixed with a stated end (never not affected, never inferred or unpaired,
//     never a rejected reading, never a reading another box shared), one affected range of the product; and, from any reading of the
//     box's own research made while it shared, the ranges its sources state for the product on every release train and a page's
//     default (productclaims.go). Every bound is named by the quote in the scheme a receiver reads them by (wireBounds,
//     communityfeed.NamesBound); never the box's verdict or its version (no field names its line, though a range's start may show the
//     train it researched). Core sends them to the relay (modules/core community.go).
//   - SetCommunityFeed and the community readings: the signed feed core received. When a line of an installed product is due for
//     research, the claims the feed holds for the CVE, product and scheme decide the line's versions together (communityVerdict): the
//     affected ranges judged jointly (jointVerdict: the ranges of the version's own release train first, never one range alone);
//     inside one is affected, and opens a finding instead of a research call; so does a page's affected default where it applies
//     (defaultApplies: with that page's ranges, and only when no range of the product ends on the version's train). Inside an unaffected
//     range, under a page's unaffected default, or past a stated fix on the version's own train (only when two boxes agree or this box
//     read the quote on the vendor's own domain) is a "not affected" proposal that never replaces the box's own research. Affected
//     wins; anything else is unknown. Each claim's quote is checked again here when its page can be read (a page that no longer has it: the claim is not
//     used), the basis decided by this box's own rules (statedForAll), stored as a reading whose research is marked "community". From
//     there every rule of P-6 and P-12 applies unchanged: "affected" with a checked quote opens a finding, "not affected" is a
//     proposal a person confirms in Review AI answers (an exploited CVE only with its extra tick), nothing closes by itself, and no
//     community reading is a proof of the closing gate. A claim older than this box's CVE record (record_modified before the record's
//     own dateUpdated, never NVD's lastModified), or met on a box that does not know its record's dateUpdated, is not used.
//   - Withdrawal: each community reading keeps the key of the claim that decided it (communityfeed.ClaimKey). A later feed that no
//     longer carries that key (the claim corrected or removed), or the feed switched off, marks the reading withdrawn (markShared): it
//     opens nothing, is no proposal and its line is researched again. A finding only it opened ends as shared_research_withdrawn
//     (goneVia): an exit back to the state without the claim, never a "not affected". A person's answer stays as given. A corrected
//     claim that still speaks for the line is read before the devices are matched again, so its finding never closes and opens again
//     (applyCommunity).

// ModeCommunity is the research mode of a reading another box shared (LineResearch.Detail.Mode): Review AI answers labels it "From the
// community".
const ModeCommunity = "community"

// communityProfile is the profile column of a community reading: no profile of this box made it.
const communityProfile = "community"

// communityIndex is the feed as findings reads it: its claims by CVE (the most contributors first), and the keys of every claim it
// carries (communityfeed.ClaimKey).
type communityIndex struct {
	version string
	byCVE   map[string][]communityfeed.FeedClaim
	keys    map[string]bool
}

var errNoChecker = errors.New("findings: no record reader")

// SetCommunityFeed replaces the feed findings applies (core's verified feed; nil clears it: the Privacy switch is off) and returns the
// number of its claims about a CVE this box has a possible question of. The lines it covers are read at once in the background
// (ApplyCommunity), which also withdraws the readings of claims the feed no longer carries. A feed with no claim withdraws every
// shared reading here, and the devices they concern are matched again: nothing can replace them.
func (s *Service) SetCommunityFeed(ctx context.Context, version string, claims []communityfeed.FeedClaim) int {
	idx := newCommunityIndex(version, claims)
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

// newCommunityIndex is the feed of claims as findings reads it: the well-formed claims by CVE (the most contributors first) and the
// keys of every claim it carries.
func newCommunityIndex(version string, claims []communityfeed.FeedClaim) *communityIndex {
	idx := &communityIndex{version: version, byCVE: map[string][]communityfeed.FeedClaim{}, keys: map[string]bool{}}
	for _, c := range claims {
		if communityfeed.Sendable(c.Claim) && c.Contributors >= 1 {
			idx.byCVE[c.CVE] = append(idx.byCVE[c.CVE], c)
			idx.keys[communityfeed.ClaimKey(c.Claim)] = true
		}
	}
	for _, list := range idx.byCVE { // the claim more boxes agree on first
		slices.SortStableFunc(list, func(a, b communityfeed.FeedClaim) int { return cmp.Compare(b.Contributors, a.Contributors) })
		for _, c := range list { // a default's reading stands on the product's ranges too (defaultItem)
			if c.Scope == communityfeed.ScopeDefault {
				idx.keys[defaultItem(c.Claim, list)] = true
			}
		}
	}
	return idx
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
	s.rematch(ctx, slices.Sorted(mapsKeys(devices)), "a shared reading")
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
// carries the claim it was read from (a reading made from a feed that was replaced meanwhile would stand on withdrawn research).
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

// out says the feed idx no longer carries the claim the reading was read from. A reading stored before readings kept their claim
// stands while idx has a claim of the same CVE and product (it cannot tell which), and goes with the last of them.
func (r sharedReading) out(idx *communityIndex) bool {
	if r.mark.Item != "" {
		return !idx.keys[r.mark.Item]
	}
	return !slices.ContainsFunc(idx.byCVE[r.cve], func(c communityfeed.FeedClaim) bool { return cpeNames(c.Product.CPE, r.product) })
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
		if st := l.last; st != nil && (st.RejectedBy != "" || (!st.toResearch() || st.IsCommunity()) && st.RecordHash == cmpNonEmpty(id.Record, recordHash(""))) {
			// a reading of the record as it is now stands (a shared "not affected" too: it waits for the box's own research, which
			// only the check makes), or a person rejected the line's reading: never replaced from the feed
			continue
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

// communityReading is the reading the feed idx (the one the pass reads; nil: none) gives one release line (id, with the record as it is
// now), ok false when no claim of the feed decides it. pages are the reference pages the box read now (nil: none), recText the record's
// text, fetch the box's own guarded fetch of a page, domains the registrable domains of a product's vendor (vendorDomainsOf).
//
// The claims of the CVE, product and scheme whose quote stands here (sharedClaimOf) decide each version of the line together
// (communityVerdict): the affected ranges with an end judged jointly (jointVerdict), an unaffected range, and a page's default. The
// reading is the claim that decides: inside an affected range, or under a page's affected default, "affected" (a finding, no research
// call); inside an unaffected range, under a page's unaffected default, or past a stated fix on the version's own train, "not
// affected", only ever a proposal beside the box's own research (Detail.Verdict, toResearch); past a fix only when two boxes sent it
// or this box read its quote on the vendor's own domain (a single box's range only ever opens). Affected wins over not affected. A claim
// whose own reading of a version of the line says otherwise than the joint verdict is not used.
func communityReading(idx *communityIndex, cve string, id CheckID, units []checkUnit, rec CVERecordText, pages []FetchedPage, recText string,
	fetch func(string) (FetchedPage, bool), domains func(product string) []string, now time.Time) (LineStatement, bool) {
	if idx == nil {
		return LineStatement{}, false
	}
	// only versions the box's own comparison reads as the device states them (the product's scheme, else the generic order): the
	// canonical bounds of a claim are written for that comparison, and a version it cannot read is never decided from the feed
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
	var ranges []communityfeed.FeedClaim // every range of the product and scheme, read or not: which trains and versions the pages list
	var claims []sharedClaim
	for _, c := range idx.byCVE[cve] {
		if !cpeNames(c.Product.CPE, id.Product) || c.Scheme != scheme {
			continue // another product, or bounds written in a scheme this box does not read the product's versions by
		}
		// A record whose last change this box does not know cannot be compared (the sender's rule too): the line is researched here.
		if at, ok := communityfeed.ParseRecordTime(c.RecordModified); !ok || rec.Modified.IsZero() || rec.Modified.Truncate(time.Second).After(at) || // claims carry whole seconds
			at.After(now.Add(24*time.Hour)) {
			continue // this box's record changed since the research read it, or a date no record has yet
		}
		if c.Scope == communityfeed.ScopeRange {
			ranges = append(ranges, c)
		}
		if c.Status == communityfeed.StatusAffected && c.Scope == communityfeed.ScopeRange && c.Fixed == "" && c.LastAffected == "" {
			continue // an affected range with no end decides no version here
		}
		if sc, ok := sharedClaimOf(cve, id, c, rec, pages, recText, fetch, domains, now); ok {
			claims = append(claims, sc)
		}
	}
	if len(claims) == 0 {
		return LineStatement{}, false
	}
	// what claim i alone says of x: a range by its reading of the line, a default where it applies (defaultApplies)
	says := func(i int, x CheckID) string {
		if c := claims[i]; c.claim.Scope == communityfeed.ScopeDefault {
			if defaultApplies(c.claim.Claim, ranges, x) {
				return statusVerdict(c.claim.Status)
			}
			return ""
		}
		return claims[i].st.verdictFor(x)
	}
	verdicts, deciders := make([]string, len(ids)), make([]int, len(ids))
	for k, x := range ids {
		verdicts[k], deciders[k] = communityVerdict(claims, ranges, x)
	}
	// the claim that decides one version must not say otherwise of another version of the line than the joint verdict
	consistent := func(i int) bool {
		for k, x := range ids {
			if v := says(i, x); v != "" && v != verdicts[k] {
				return false
			}
		}
		return true
	}
	pick := func(want string) (int, bool) {
		for k, x := range ids {
			if i := deciders[k]; verdicts[k] == want && says(i, x) == want && consistent(i) {
				return i, true
			}
		}
		return -1, false
	}
	verdict := VerdictAffected
	i, ok := pick(VerdictAffected)
	if !ok {
		verdict = VerdictNotAffected
		if i, ok = pick(VerdictNotAffected); !ok {
			return LineStatement{}, false
		}
		// past a fix only from two boxes, or from the vendor's own page this box read itself: one box's range only ever opens (an
		// unaffected range or a page's default the feed accepted only on agreement or the vendor's site)
		if pastFix := claims[i].claim.Status == communityfeed.StatusAffected; pastFix && claims[i].claim.Contributors < 2 &&
			(!claims[i].verified || !claims[i].vendorDomain) {
			return LineStatement{}, false
		}
	}
	c, st := claims[i].claim, claims[i].st
	var eds []string
	if e := strings.ToLower(strings.TrimSpace(edition(units[0].q))); e != "" {
		eds = []string{e}
	}
	basis := BasisStated // the research's own word: a reading unpaired here is no statement for this product
	if !st.statedForAll(ids, ownNames(rec, id.Product), eds, ownVendors(id.Product)) {
		st.Basis, basis = BasisUnpaired, BasisInferred
	}
	st.Research.Detail.Verdict, st.Research.Detail.Basis = verdict, basis
	// the claim it stands on: a later feed that no longer carries it withdraws the reading (markShared); its product id is the scope
	// the closing gate reads it with (communityProofs)
	st.Research.Detail.Community = &CommunityResearch{Contributors: c.Contributors, VendorDomain: claims[i].vendorDomain, Verified: claims[i].verified,
		Feed: idx.version, Item: communityfeed.ClaimKey(c.Claim), CPE: c.Product.CPE}
	if c.Scope == communityfeed.ScopeDefault { // a default decides only the versions it was read for: the page's list decided which
		st.Research.Detail.Community.Item = defaultItem(c.Claim, idx.byCVE[cve])
		st.Research.Detail.Community.Default = true
		for _, x := range ids {
			if says(i, x) == verdict {
				st.Research.Detail.Community.Versions = append(st.Research.Detail.Community.Versions, communityVersion(x))
			}
		}
	}
	st.Key = st.identity()
	return st, true
}

// defaultItem is the key a default's reading stands on (CommunityResearch.Item): the default's own claim key and the keys of every range
// of the same CVE, product and scheme the feed carries (claims), of any page. Where a default applies depends on those ranges (the page's
// own list, and the trains any range ends on: defaultApplies), so a later feed that adds, corrects or drops one of them no longer
// carries the key: the reading is withdrawn and its line read again (markShared).
func defaultItem(d communityfeed.Claim, claims []communityfeed.FeedClaim) string {
	keys := []string{communityfeed.ClaimKey(d)}
	for _, c := range claims {
		if c.Scope == communityfeed.ScopeRange && c.CVE == d.CVE && c.Product == d.Product && c.Scheme == d.Scheme {
			keys = append(keys, communityfeed.ClaimKey(c.Claim))
		}
	}
	slices.Sort(keys[1:])
	return hashHex("default1\x1f" + strings.Join(keys, "\x1f"))
}

// statusVerdict is the verdict a claim's status gives a version it speaks for.
func statusVerdict(status string) string {
	if status == communityfeed.StatusAffected {
		return VerdictAffected
	}
	return VerdictNotAffected
}

// communityVerdict is what the feed's claims of a product (claims: those whose quote stands here; ranges: every range of the product
// and scheme the feed carries, read or not) say of version x, and the claim that decides (-1 when none), in this order: the affected
// ranges with an end judged together (jointVerdict) when they call x affected; a page's affected default that applies to x
// (defaultApplies); an unaffected range x is inside; past a stated fix on x's own train (jointVerdict); a page's unaffected default
// that applies to x. Affected wins over not affected.
func communityVerdict(claims []sharedClaim, ranges []communityfeed.FeedClaim, x CheckID) (string, int) {
	var affected []sharedClaim
	var at []int
	for i, c := range claims {
		if c.claim.Status == communityfeed.StatusAffected && c.claim.Scope == communityfeed.ScopeRange {
			affected, at = append(affected, c), append(at, i)
		}
	}
	joint, k := jointVerdict(affected, x)
	if joint == VerdictAffected {
		return joint, at[k]
	}
	defaults := func(status string) int {
		for i, c := range claims {
			if c.claim.Scope == communityfeed.ScopeDefault && c.claim.Status == status && defaultApplies(c.claim.Claim, ranges, x) {
				return i
			}
		}
		return -1
	}
	if i := defaults(communityfeed.StatusAffected); i >= 0 {
		return VerdictAffected, i
	}
	for i, c := range claims {
		if c.claim.Status == communityfeed.StatusUnaffected && c.claim.Scope == communityfeed.ScopeRange &&
			inClaimRange(x, c.claim.Introduced, c.claim.Fixed, c.claim.LastAffected) {
			return VerdictNotAffected, i
		}
	}
	if joint == VerdictNotAffected {
		return joint, at[k]
	}
	if i := defaults(communityfeed.StatusUnaffected); i >= 0 {
		return VerdictNotAffected, i
	}
	return "", -1
}

// defaultApplies says the page's default d speaks for version x: the feed carries at least one range of the same page (a default is
// what the page says of the versions its own list leaves out, never of another page's list), x is inside none of that page's ranges
// (they decide it), and no range of the product, of any page, ends on x's release train (the page's list then names that train, and
// a range of it the feed does not carry may be the one that decides x).
func defaultApplies(d communityfeed.Claim, ranges []communityfeed.FeedClaim, x CheckID) bool {
	listed := false
	for _, r := range ranges {
		if endsOnTrain(r.Claim, x) {
			return false
		}
		if r.URL == d.URL {
			listed = true
			if inClaimRange(x, r.Introduced, r.Fixed, r.LastAffected) {
				return false
			}
		}
	}
	return listed
}

// endsOnTrain says the range c ends on x's release train: in the product's scheme, an end of the same line, variant and train (as
// jointVerdict reads it; an end it cannot read counts, so a default never applies past it); with no scheme, an end on x's fix train
// (onFixTrain). An open range ends on no train.
func endsOnTrain(c communityfeed.Claim, x CheckID) bool {
	end := cmpNonEmpty(c.Fixed, c.LastAffected)
	if end == "" {
		return false
	}
	if sc := productScheme(x.Product); sc != nil {
		in, ok := sc.Installed(x.Version, x.Build)
		if !ok {
			return true
		}
		sp, ok := sc.ReleaseSpan(c.Introduced, c.Fixed, c.LastAffected)
		if !ok || sp.End == nil {
			return true
		}
		e := *sp.End
		return !e.LineStart && e.Variant == in.Variant && slices.Equal(e.Line, in.Line) && e.Rank == in.Rank
	}
	return onFixTrain(end, x.Version)
}

// inClaimRange says x's version is inside the range from introduced ("0": no start) up to fixed (excluded) or lastAffected (included),
// or with no end, as the versions read it: the product's scheme (the range alone, versionscheme.Judge), else the generic order (never
// for a version a build qualifies). A version or bound that cannot be ordered is outside.
func inClaimRange(x CheckID, introduced, fixed, lastAffected string) bool {
	if sc := productScheme(x.Product); sc != nil {
		in, ok := sc.Installed(x.Version, x.Build)
		if !ok {
			return false
		}
		sp, ok := sc.ReleaseSpan(introduced, fixed, lastAffected)
		return ok && versionscheme.Judge(in, []versionscheme.Span{sp}).State == versionscheme.Affected
	}
	if x.Build != "" {
		return false
	}
	if introduced != "" && introduced != "0" {
		if c, ok := CompareVersions(x.Version, introduced); !ok || c < 0 {
			return false
		}
	}
	end, incl := fixed, false
	if end == "" {
		end, incl = lastAffected, true
	}
	if end == "" {
		return true
	}
	c, ok := CompareVersions(x.Version, end)
	return ok && (c < 0 || incl && c == 0)
}

// communityVersion is x's version as a default reading keeps the versions it decided (CommunityResearch.Versions).
func communityVersion(x CheckID) string {
	if x.Build == "" {
		return x.Version
	}
	return x.Version + " build " + x.Build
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

// sharedClaim is one affected range of the feed whose quote stands on this box, as a reading of the line (status fixed: inside it is
// affected, past its fix on the same train is not affected, verdictFor decides), with what this box found of its page.
type sharedClaim struct {
	claim        communityfeed.FeedClaim
	st           LineStatement
	verified     bool // this box found the quote itself, in the record or on the page it read
	vendorDomain bool // the page is on the product vendor's own registrable domain, as this box computed it
}

// sharedClaimOf checks one claim's evidence for id's line: its quote checked again where this box can read it (the record, or the page
// when it is on a site the record references), the page marked the vendor's by the record's tags or the vendor's host (a page to read,
// VendorPage), and whether the page is on the vendor's own registrable domain (domains of the product's vendor and a page only the
// vendor writes, vendorPage, as a vendor's document is judged; the feed's word on it is never read). ok false when the page this box
// read no longer has the quote, or names neither the CVE nor an advisory of the record.
func sharedClaimOf(cve string, id CheckID, c communityfeed.FeedClaim, rec CVERecordText, pages []FetchedPage, recText string,
	fetch func(string) (FetchedPage, bool), domains func(product string) []string, now time.Time) (sharedClaim, bool) {
	record := c.URL == communityfeed.RecordURL(cve)
	// the feed checked the quote on its page; unless this box reads that page itself, the claim's own check stands
	text, reachable, check := "", false, c.QuoteCheck
	final := "" // the address the page was read from after redirects, when this box read it
	var page FetchedPage
	switch {
	case record:
		text, reachable, check = recText, recText != "", communityfeed.QuoteDigest
	default:
		for _, p := range pages {
			if p.Status == "ok" && (p.URL == c.URL || httpsForm(p.URL) == c.URL) {
				page, text, reachable, final = p, p.Text, true, p.Final
			}
		}
		// fetched only on a site the CVE record itself references: a signed feed never makes the box contact a host its sender chose
		if !reachable && fetch != nil && referenceHost(rec.Refs, c.URL) {
			page, reachable = fetch(c.URL)
			text, final = page.Text, page.Final
		}
		if reachable {
			check = communityfeed.QuoteLive
		}
	}
	if reachable && (!quoteFound(c.Quote, text) || !record && !quoteAboutCVE(page, c.Quote, cve, rec.Refs)) {
		return sharedClaim{}, false // the page as this box reads it now does not say it: the line is researched here
	}
	st := claimReading(c.Claim, id.Product)
	st.CVE, st.Product, st.Line = cve, id.Product, id.Line
	st.RecordHash = cmpNonEmpty(id.Record, recordHash(""))
	st.PageHash = pageHash("community2\x1f" + c.URL + "\x1f" + c.Quote)
	if reachable {
		st.PageHash = pageHash(text)
	}
	st.Quote, st.QuoteFound = oneLine(c.Quote, 400), true
	if !record {
		st.URL, st.Host = c.URL, hostOf(c.URL)
		fp := []FetchedPage{{URL: c.URL}}
		markVendorPages(fp, rec.Refs, id.Product)
		st.VendorPage = fp[0].Vendor
	}
	st.Model, st.Profile, st.AskedBy, st.AskedAt, st.SeenAt = oneLine(c.Model, 80), communityProfile, SystemUser, now, now
	st.Reason = oneLine(communityReason(c.Contributors, c.Status, c.Scope), 600)
	st.Basis = BasisStated
	st.Research = &LineResearch{Layer: "quick", QuoteCheck: check, Detail: ResearchDetail{Mode: ModeCommunity, FixedIn: oneLine(st.FixedIn, 100),
		Note: oneLine(communityNote(reachable, record), 300), Steps: []ResearchStep{}, Reader: researchReader}}
	vendor := !record && domains != nil && vendorPage(c.URL, domains(id.Product)) && (final == "" || vendorPage(final, domains(id.Product)))
	return sharedClaim{claim: c, st: st, verified: reachable, vendorDomain: vendor}, true
}

// claimReading is a claim's range as a reading of product's line reads it: an affected range reads as a fix (inside: affected; past its
// fix on the same train: not affected, verdictFor), an unaffected range as "not affected" inside its bounds, a default as its status
// alone (communityReading decides where it applies).
func claimReading(c communityfeed.Claim, product string) LineStatement {
	st := LineStatement{Status: StatementFixed, Introduced: c.Introduced, FixedIn: c.Fixed, Last: c.LastAffected}
	switch {
	case c.Scope == communityfeed.ScopeDefault:
		st.Status = StatementAffected
		if c.Status == communityfeed.StatusUnaffected {
			st.Status = StatementNotAffected
		}
	case c.Status == communityfeed.StatusUnaffected:
		st.Status = StatementNotAffected
	}
	if st.Introduced == "0" {
		st.Introduced = ""
	}
	// a product with no scheme: a range from the line start of its end that the quote names ("the 115 line is fixed in 115.12") states
	// the line, so a version of it past the fix is past it on its own train (pastFix)
	if st.Status == StatementFixed && productScheme(product) == nil && st.Introduced != "" && namesToken(c.Quote, st.Introduced) {
		if ls, ok := communityfeed.LineStart(c.Scheme, cmpNonEmpty(c.Fixed, c.LastAffected)); ok && ls == st.Introduced {
			st.StatedLine = st.Introduced
		}
	}
	return st
}

// jointVerdict judges version x against every shared range together, as a vendor's advisory reads (the box's own rule for the record's
// rows): a range whose end is on x's own release train decides alone (versionscheme.Judge in the product's scheme; for a product with no
// scheme, a range whose end is on x's fix train, onFixTrain), else every range does. Inside one: affected, by the first such range
// (claims are in the feed's order, most contributors first). Past the end of a range of x's own train and inside none: not affected, by
// that range. Otherwise "" (unknown: a range of another train says nothing of x). i is the deciding claim, -1 when none.
func jointVerdict(claims []sharedClaim, x CheckID) (verdict string, i int) {
	if sc := productScheme(x.Product); sc != nil {
		in, ok := sc.Installed(x.Version, x.Build)
		if !ok {
			return "", -1
		}
		var spans []versionscheme.Span
		var at []int
		for i, c := range claims {
			if sp, ok := sc.ReleaseSpan(c.st.Introduced, c.st.FixedIn, c.st.Last); ok && sp.End != nil {
				spans, at = append(spans, sp), append(at, i)
			}
		}
		if len(spans) == 0 {
			return "", -1
		}
		var same []int
		for k, sp := range spans {
			if e := *sp.End; !e.LineStart && e.Variant == in.Variant && slices.Equal(e.Line, in.Line) && e.Rank == in.Rank {
				same = append(same, k)
			}
		}
		switch versionscheme.Judge(in, spans).State {
		case versionscheme.Affected:
			pool := same
			if len(pool) == 0 {
				pool = make([]int, len(spans))
				for k := range spans {
					pool[k] = k
				}
			}
			for _, k := range pool {
				if versionscheme.Judge(in, []versionscheme.Span{spans[k]}).State == versionscheme.Affected {
					return VerdictAffected, at[k]
				}
			}
		case versionscheme.NotAffected:
			for _, k := range same {
				if c, ok := versionscheme.Compare(*spans[k].End, in); ok && (c < 0 || c == 0 && !spans[k].EndIncl) {
					return VerdictNotAffected, at[k]
				}
			}
		}
		return "", -1
	}
	if x.Build != "" {
		return "", -1
	}
	end := func(c sharedClaim) string { return cmpNonEmpty(c.st.FixedIn, c.st.Last) }
	var same, pool []int
	for i, c := range claims {
		pool = append(pool, i)
		if onFixTrain(end(c), x.Version) {
			same = append(same, i)
		}
	}
	if len(same) > 0 {
		pool = same
	}
	for _, i := range pool {
		r := textRange{start: claims[i].st.Introduced, end: claims[i].st.FixedIn, quote: claims[i].st.Quote}
		if r.end == "" {
			r.end, r.endIncl = claims[i].st.Last, true
		}
		if v, _, ok := judgeTextRanges([]textRange{r}, x.Version, "", nil); ok && v == VerdictAffected {
			return VerdictAffected, i
		}
	}
	for _, i := range same {
		c, ok := CompareVersions(x.Version, end(claims[i]))
		if ok && (c > 0 || c == 0 && claims[i].st.FixedIn != "") {
			return VerdictNotAffected, i
		}
	}
	return "", -1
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

// communityReason is the reading's reason as a person reads it: who stated it, how many boxes agree, and what the page states.
func communityReason(contributors int, status, scope string) string {
	boxes := "one other Vedette box"
	if contributors > 1 {
		boxes = fmt.Sprintf("%d other Vedette boxes", contributors)
	}
	says := "the cited page states the affected versions."
	switch {
	case scope == communityfeed.ScopeDefault && status == communityfeed.StatusUnaffected:
		says = "the cited page states that the versions it does not list are not affected."
	case scope == communityfeed.ScopeDefault:
		says = "the cited page states that the versions it does not list are affected."
	case status == communityfeed.StatusUnaffected:
		says = "the cited page states versions that are not affected."
	}
	return "From the community: researched by " + boxes + "; " + says
}

func communityNote(reachable, record bool) string {
	switch {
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

// withdrawn says the reading came from a claim of the shared feed that a later feed corrected or removed, or the feed was switched
// off (markShared), and no person rejected it: it is no opener, no proposal and no proof, and its line is researched again. A person's
// rejection of it stays the person's word.
func (st LineStatement) withdrawn() bool {
	return st.RejectedBy == "" && st.IsCommunity() && st.Research.Detail.Community != nil && !st.Research.Detail.Community.Withdrawn.IsZero()
}

// pageFetcher is the box's guarded fetch of one page for one pass, each address fetched once (a page a claim points to is read for its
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

// sharedPage is fetch for a page a shared claim points to: read only when it stays on the host asked for (a redirect to another site,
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
//     versionscheme name is that notation): past a fix (fixed_at, within the release line the item names), an unaffected range's own
//     span (stated_unaffected), a page's default for the line (stated_unaffected or affected, the line), or the affected span or line;
//     every platform (the wire format names none), no single installation.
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
	isDefault := st.Research.Detail.Community != nil && st.Research.Detail.Community.Default
	switch {
	case verdict == VerdictNotAffected && st.Status == StatementFixed && bounded:
		p.Says, vs.Ranges = SaysNotAffected, []Span{{From: st.FixedIn}}
		if st.FixedIn == "" {
			vs.Ranges = []Span{{From: st.Last, FromExcl: true}}
		}
	case verdict == VerdictNotAffected && st.Status == StatementNotAffected && !isDefault && (bounded || st.Introduced != ""):
		// a range the page states not affected: its own span, an open one ("5.0 and later") from its start
		p.Kind, p.Says, vs.Ranges = ProofStatedUnaffected, SaysNotAffected, []Span{{From: st.Introduced, To: st.FixedIn}}
		if st.FixedIn == "" {
			vs.Ranges = []Span{{From: st.Introduced, To: st.Last, ToIncl: st.Last != ""}}
		}
	case verdict == VerdictNotAffected: // a page's default: the line, a proposal that holds (format community never closes)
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
		if productid.Norm(r.Vendor) != "" && productid.SameName(r.Vendor, r.Product, v, pr) {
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

// shareHold is how old a reading of the box's own research must be before it may be shared: the share run goes once a day, so without
// it a reading made this morning could leave the box tonight, before a person had a chance to see it in Review AI answers and say no.
// Three days cover a weekend. Only the readings at least this old are read (the share position never passes a younger one, as readings
// are read in the order of their asked time), and the rule of a person's "no" is read when it is shared, after the wait. One fixed
// value, no setting: the wait protects the person, it is not a preference.
const shareHold = 72 * time.Hour

// SharedReadings are the claims the readings of this box's own research after since state, as communityfeed claims, in the order of
// their mark (asked time, then statement key), with the mark of each (a reading's claims share its mark). Only a reading the box made
// at least shareHold ago is read: a younger one, its product claims too, waits behind the position for a later call. A reading is shared
// only when the customer's research made it (never a reading another box shared), no person's "no" stands for it (refusal: their rejection
// of it, or of another reading of its line that covers it for a version a device has there, so nothing the box itself would not trust
// for one of its devices leaves it), its record is the record as it is now and its product has a standard id (productCPE). It gives:
// one affected range when its quote was checked (tool, digest or live), it is affected or fixed with a stated end, stated for this
// product (never inferred or unpaired), and its quote is no row of the CVE record (every box reads those) (shareClaim); and, whatever
// its verdict, the product's claims its research kept
// (productClaims: page facts of every release train). At most limit readings are looked at; a reading whose record cannot be read now
// ends the look before it, so it is looked at again the next call. last is the mark of the last reading looked at (since when none),
// so the next call starts after it; a caller that sends only some of the claims starts again at the first reading it did not send whole.
// A reading held back is looked at all the same: the position moves past it and it is never sent later, also if the "no" no longer
// stands then (a new research of the line is a new reading).
func (s *Service) SharedReadings(ctx context.Context, since communityfeed.Mark, limit int) (claims []communityfeed.Claim, marks []communityfeed.Mark,
	last communityfeed.Mark, err error) {
	last = since
	if s.cfg.Checker == nil {
		return nil, nil, last, nil
	}
	var sts []LineStatement
	var refused refusals
	err = s.readTx(ctx, func(ctx context.Context) error { // the readings and what a person said of them, as one state
		var err error
		sts, err = statementsWhere(ctx, s.rd(ctx), `(asked_at > ?1 OR asked_at = ?1 AND statement_key > ?2) AND asked_at <= ?6
		AND EXISTS (SELECT 1 FROM fnd_line_research r WHERE r.statement_key = fnd_line_statement.statement_key
			AND ifnull(json_extract(r.detail, '$.mode'), '') <> ?3
			AND (r.quote_check IN ('tool', 'digest', 'live') AND fnd_line_statement.quote_found = 1
					AND fnd_line_statement.status IN ('affected', 'fixed') AND fnd_line_statement.basis = ?5
				OR ifnull(json_array_length(r.detail, '$.claims'), 0) > 0))
		ORDER BY asked_at, statement_key LIMIT ?4`, formatTS(since.At), since.Key, ModeCommunity, max(1, min(limit, communityfeed.MaxClaims)), BasisStated,
			store.FormatTS(s.now().Add(-shareHold)))
		if err != nil || len(sts) == 0 {
			return err
		}
		refused, err = refusedOf(ctx, s.rd(ctx), sts)
		return err
	})
	if err != nil || len(sts) == 0 {
		return nil, nil, last, err
	}
	recs := map[string]*CVERecordText{}
	facts := map[string]refusedFacts{} // by CVE
	for _, st := range sts {
		rec, ok := recs[st.CVE]
		if !ok {
			if r, err := s.cfg.Checker.Record(ctx, st.CVE); err == nil {
				rec = &r
				facts[st.CVE] = refused.facts(st.CVE, r)
			}
			recs[st.CVE] = rec
		}
		if rec == nil {
			break // the record cannot be read now: this reading and the ones after it are looked at the next call
		}
		mark := communityfeed.Mark{At: st.AskedAt, Key: st.Key}
		last = mark
		if refused.held[st.Key] {
			continue // a person said no to it: it never leaves the box
		}
		if rec.Modified.IsZero() || rec.Stamp == "" || recordHash(rec.Stamp) != st.RecordHash {
			continue // a reading of an older record, or a record whose last change is not known: another box could not compare it
		}
		f := facts[st.CVE]
		if c, ok := shareClaim(st, *rec); ok && !f.keys[communityfeed.GroupKey(c.Fact)] {
			claims, marks = append(claims, c), append(marks, mark)
		}
		for _, c := range f.keep(productClaims(st, *rec)) {
			claims, marks = append(claims, c), append(marks, mark)
		}
	}
	return claims, marks, last, nil
}

// refusals is what a person said no to among the readings of the CVEs one look of SharedReadings reads, as one state.
type refusals struct {
	held  map[string]bool            // the readings a person's "no" stands for (refusedOnLine), by key
	byCVE map[string][]LineStatement // each CVE's readings a person's "no" stands for, wherever they are in the order (behind the mark too)
	says  map[string][]refusedSay    // by CVE: the verdicts a person said no to, for a version a device has
}

// refusedSay is a verdict a person said no to for a version a device has: a reading their "no" stands for there says it there.
type refusedSay struct {
	id      CheckID
	verdict string
}

// refusedOf reads what a person said no to among every reading of the CVEs of sts, for the versions a device has on each line
// (lineVersionsOf, read once for them all), as the match reads it for each device (refusedOnLine).
func refusedOf(ctx context.Context, q querier, sts []LineStatement) (refusals, error) {
	var cves []string
	for _, st := range sts {
		if !slices.Contains(cves, st.CVE) {
			cves = append(cves, st.CVE)
		}
	}
	all, err := statementsOf(ctx, q, cves)
	if err != nil {
		return refusals{}, err
	}
	byCVE := map[string][]LineStatement{} // each CVE's readings, newest first, as coveredBy reads them
	var refs []lineRef
	for _, st := range all {
		byCVE[st.CVE] = append(byCVE[st.CVE], st)
		refs = append(refs, lineRef{CVE: st.CVE, Product: st.Product, Line: st.Line})
	}
	versions, err := lineVersionsOf(ctx, q, refs)
	if err != nil {
		return refusals{}, err
	}
	out := refusals{held: map[string]bool{}, byCVE: map[string][]LineStatement{}, says: map[string][]refusedSay{}}
	for _, cve := range cves {
		line := byCVE[cve]
		says := map[lineRef][][]string{}
		for i, st := range line {
			ref := lineRef{CVE: cve, Product: st.Product, Line: st.Line}
			ids := versions[ref]
			sy, ok := says[ref]
			if !ok {
				sy = linesSays(line, cve, ids)
				says[ref] = sy
			}
			if !refusedOnLine(line, sy, i) {
				continue
			}
			out.held[st.Key] = true
			out.byCVE[cve] = append(out.byCVE[cve], st)
			for k, id := range ids {
				if v := sy[k][i]; v != "" && refusal(line, sy[k:k+1], i) != nil {
					out.says[cve] = append(out.says[cve], refusedSay{id: id, verdict: v})
				}
			}
		}
	}
	return out, nil
}

// refusedOnLine says a person's "no" stands for reading sts[i] for a version a device has on its line (refusal; says: one per version).
// With no version left on the line (the devices gone), a rejection that covers it wherever the two say the same (mayBeCovered)
// stands: what leaves the box errs on the side of the person's "no".
func refusedOnLine(sts []LineStatement, says [][]string, i int) bool {
	if len(says) == 0 {
		return sts[i].RejectedBy != "" || mayBeCovered(sts, i) != nil
	}
	return refusal(sts, says, i) != nil
}

// refusedFacts is what no claim of one CVE may state: the facts of the readings a person's "no" stands for (their own claim and the
// product claims of their research, by communityfeed.GroupKey), and the verdicts the person said no to for a version a device has,
// by the product's standard id.
type refusedFacts struct {
	keys map[string]bool
	says map[string][]refusedSay
}

// facts is r's refusedFacts of cve, with the record as it is now (the product's standard id and the claims are written from it).
func (r refusals) facts(cve string, rec CVERecordText) refusedFacts {
	f := refusedFacts{keys: map[string]bool{}, says: map[string][]refusedSay{}}
	for _, st := range r.byCVE[cve] {
		if c, ok := readingClaim(st, rec); ok {
			f.keys[communityfeed.GroupKey(c.Fact)] = true
		}
		for _, c := range detailClaims(st, rec, false) {
			f.keys[communityfeed.GroupKey(c.Fact)] = true
		}
	}
	for _, s := range r.says[cve] {
		if cpe := productCPE(s.id.Product, rec); cpe != "" {
			f.says[cpe] = append(f.says[cpe], s)
		}
	}
	return f
}

// keep is the product claims of one reading's research, in their order, less every claim that states what a person said no to: a fact
// of a reading their "no" stands for, or, read as a box reads it for a version a device has, the verdict they said no to there
// (claimSays: also when written with other bounds, "115 fixed in 115.12" for "115.0 through 115.11"). A page's default goes with a
// range of its page that goes (it is what the page's list leaves out), and goes when it applies to such a version (inside none of its
// page's ranges) with the verdict the person said no to. The reading's own claim is the box's own reading, which refusal decides as
// the match does; only its fact is checked (keys).
func (f refusedFacts) keep(claims []communityfeed.Claim) []communityfeed.Claim {
	if len(f.keys) == 0 && len(f.says) == 0 {
		return claims
	}
	drop := make([]bool, len(claims))
	gone := map[string]bool{} // the pages a range of which goes
	for i, c := range claims {
		if c.Scope == communityfeed.ScopeDefault {
			continue
		}
		drop[i] = f.keys[communityfeed.GroupKey(c.Fact)] || slices.ContainsFunc(f.says[c.Product.CPE], func(s refusedSay) bool {
			return claimSays(c, s.id) == s.verdict
		})
		if drop[i] {
			gone[c.URL] = true
		}
	}
	for i, c := range claims {
		if c.Scope != communityfeed.ScopeDefault {
			continue
		}
		says := VerdictAffected
		if c.Status == communityfeed.StatusUnaffected {
			says = VerdictNotAffected
		}
		drop[i] = gone[c.URL] || f.keys[communityfeed.GroupKey(c.Fact)] || slices.ContainsFunc(f.says[c.Product.CPE], func(s refusedSay) bool {
			return s.verdict == says && !slices.ContainsFunc(claims, func(r communityfeed.Claim) bool {
				return r.Scope == communityfeed.ScopeRange && r.URL == c.URL && inClaimRange(s.id, r.Introduced, r.Fixed, r.LastAffected)
			})
		})
	}
	var out []communityfeed.Claim
	for i, c := range claims {
		if !drop[i] {
			out = append(out, c)
		}
	}
	return out
}

// claimSays is what a range claim states for x's version as a box reads it (claimReading): affected inside an affected range, not
// affected inside an unaffected range or past an affected range's fix on x's own train (pastFix), else "".
func claimSays(c communityfeed.Claim, x CheckID) string {
	if c.Scope != communityfeed.ScopeRange {
		return ""
	}
	st := claimReading(c, x.Product)
	st.Quote, st.QuoteFound = c.Quote, true
	switch {
	case inClaimRange(x, c.Introduced, c.Fixed, c.LastAffected):
		if st.Status == StatementNotAffected {
			return VerdictNotAffected
		}
		return VerdictAffected
	case st.Status == StatementFixed && st.pastFix(x):
		return VerdictNotAffected
	}
	return ""
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return store.FormatTS(t)
}

// wireBounds is the scheme a product's version bounds are written in on the wire, and the function that writes a bound in that scheme's
// canonical form (communityfeed.CanonicalVersion; "" when it cannot: the claim is not shared, a bound is never guessed). The sender
// writes every bound of a claim through it (shareClaim) and the receiver reads only claims of the same scheme (communityReading), so
// two boxes compare bounds only when both read them the same way. A product whose version scheme the wire format names is written in it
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

// shareClaim is the strict builder: one stored reading to one affected range, field by field from an allowlist. Nothing of the reading
// that the box or the model wrote in its own words (the reason, the profile, who asked, the research's steps and pages), nor this
// box's version or verdict, is read; no field names its release line, though a range's start may show the train it researched. The
// range ends at the reading's fix (or its last affected release) and starts where rangeStart puts it (the reading's introduced release
// when the quote names it, else the end's line or "0" by what the quote names). Every bound is written in the product's scheme
// (wireBounds) and named by the quote (communityfeed.NamesBound), or nothing is shared. Only an affected or fixed reading with a stated
// end, stated for this product, whose quote the box found.
func shareClaim(st LineStatement, rec CVERecordText) (communityfeed.Claim, bool) {
	c, ok := readingClaim(st, rec)
	if !ok || !mayLeave(rec, c.URL, st.Quote) {
		return communityfeed.Claim{}, false
	}
	return c, true
}

// readingClaim is shareClaim before the rule on what the feed takes (mayLeave): the fact a reading states, whatever it quotes. A
// person's "no" covers that fact (refusals.facts), also when its quote is a row of the record.
func readingClaim(st LineStatement, rec CVERecordText) (communityfeed.Claim, bool) {
	if st.Research == nil || st.IsCommunity() || st.Status != StatementAffected && st.Status != StatementFixed || cmpNonEmpty(st.Basis, BasisStated) != BasisStated ||
		!st.QuoteFound || !quoteChecked(st.Research.QuoteCheck) {
		return communityfeed.Claim{}, false
	}
	if st.FixedIn == "" && st.Last == "" {
		return communityfeed.Claim{}, false // no stated end: it speaks only for this box's own version or line
	}
	cpe := productCPE(st.Product, rec)
	scheme, canon := wireBounds(st.Product)
	if cpe == "" || scheme == "" {
		return communityfeed.Claim{}, false
	}
	u := communityfeed.RecordURL(st.CVE)
	if st.URL != "" {
		var ok bool
		if u, ok = communityfeed.PublicURL(st.URL); !ok {
			return communityfeed.Claim{}, false
		}
	}
	c := communityfeed.Claim{Fact: communityfeed.Fact{CVE: st.CVE, Product: communityfeed.Product{CPE: cpe}, Scheme: scheme, Status: communityfeed.StatusAffected,
		Scope: communityfeed.ScopeRange}, URL: u, Quote: communityfeed.ClipQuote(st.Quote), QuoteCheck: st.Research.QuoteCheck,
		Model: communityfeed.ModelFamily(st.Model), ResearchedAt: communityfeed.Day(st.AskedAt), RecordModified: communityfeed.RecordTime(rec.Modified)}
	end := canon(st.FixedIn)
	if st.FixedIn != "" {
		c.Fixed = end
	} else {
		end = canon(st.Last)
		c.LastAffected = end
	}
	if end == "" {
		return communityfeed.Claim{}, false // a bound the scheme cannot write in its canonical form
	}
	if !rangeStart(&c, canon(st.Introduced)) || !communityfeed.Sendable(c) {
		return communityfeed.Claim{}, false
	}
	return c, true
}

// mayLeave says a claim that cites the page u with quote is one the feed takes: never a row of the CVE record, which every box reads
// already; and a claim that cites the record itself quotes the record's own words (its description, solution or workaround), the check
// the feed's aggregator does, so a line only this box writes (its digest's "Default status of ... rows") never takes a place in a
// submission.
func mayLeave(rec CVERecordText, u, quote string) bool {
	if recordRow(rec, quote) {
		return false
	}
	if !strings.HasPrefix(u, communityfeed.RecordURL("")) {
		return true
	}
	return slices.ContainsFunc([]string{rec.Description, rec.Solution, rec.Workaround}, func(t string) bool {
		return quoteFound(quote, t) || normQuoteIn(quote, t)
	})
}

// recordRow says quote is from one of the CVE record's rows (a CNA's or NVD's, as the research's digest renders them).
func recordRow(rec CVERecordText, quote string) bool {
	return slices.ContainsFunc(rec.Rows, func(r RecordRow) bool { return strings.TrimSpace(r.Text) != "" && quoteFound(quote, r.Text) })
}

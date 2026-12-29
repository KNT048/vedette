package findings

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/namemap"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The shared software identifications (the identity half of the community feed; core sends and receives them, wire format
// communityfeed vedette.identity.v1). Two parts, both about products and never about the box:
//
//   - SharedIdentities: the products this box's own AI chose for a program's name (fnd_identity, kind ai, the program itself), at
//     least shareHold old and with no person's "Not this product" for it, as communityfeed identities: the cleaned publisher and name
//     (IdentityKey) only when the box's scrubber leaves them as they are and every word is the product's own or a generic one
//     (communityfeed.PublicIdentity), the product's key as the public CVE data names it, one public CVE the catalogue ties to that key
//     (the aggregator checks the key by it), the model's family and the day. Never "none" or "unsure", the version, a device, a person
//     or the box.
//   - SetIdentityFeed: the signed identity feed, held in memory only (never in fnd_identity). A line whose name this box's own AI has
//     not answered for takes the feed's product (aiProductOf: method ai, marked Shared), unless a person said it is not that product.
//     The box's own answer of any kind wins, its AI is still asked about the name (last in the queue), and a feed that no longer
//     carries an item, or the feed switched off, takes it away at once: the devices concerned are matched again.

// sharedIdentityState is the identity feed held in memory: each name's product, by cleaned publisher and name.
type sharedIdentityState struct {
	mu   sync.Mutex // SetIdentityFeed
	snap atomic.Pointer[sharedSnapshot]
}

// sharedSnapshot is one state of the identity feed, read whole: the names it gives a product, and loaded: core handed findings a
// verified feed, or said receiving is off, since the box started. Until then the index is empty for want of a download (a restart, a
// slow or failed fetch), not because the feed withdrew anything: nothing closes on it. The match reads both from the same snapshot as
// the lines it builds (identities), so a feed that arrives in the middle of a pass never meets lines read before it.
type sharedSnapshot struct {
	by     map[nameKey]communityfeed.IdentityKey
	loaded bool
	// listed are the placed program names, by hash (namemap.go), loaded as above.
	listed       map[string]namemap.Entry
	listedLoaded bool
}

// current is the feed's state now (empty and not loaded when none was set).
func (st *sharedIdentityState) current() sharedSnapshot {
	if p := st.snap.Load(); p != nil {
		return *p
	}
	return sharedSnapshot{}
}

// sharedProduct is the product the identity feed gives line names (pub, name), as the match reads a chosen product: a CPE's names, a
// CVE record's product key (Record), or an exploited-list entry's own vendor and product (Kev).
func sharedProduct(k communityfeed.IdentityKey, pub, name string) *AIProduct {
	p := &AIProduct{Vendor: k.Vendor, Product: k.Product, Publisher: pub, Name: name, Shared: true}
	switch k.Kind {
	case communityfeed.KeyRecord:
		p.Record = true
	case communityfeed.KeyKEV:
		p.Kev = productid.Key(k.Vendor, k.Product)
		p.Title = kevTitle(k.Vendor, k.Product)
	}
	p.Title = cmpNonEmpty(p.Title, titleOf(CatalogueProduct{Vendor: p.Vendor, Product: p.Product}))
	return p
}

// SetIdentityFeed replaces the identity feed findings applies (core's verified feed; "" and nil clear it: the Privacy switch is off) and
// returns the number of names it gives a product. An item is kept only when it is of the cleaning this box runs
// (communityfeed.IdentityKeyVersion), of a program, well formed, and its product shares a word that may tell the product with the
// name (sharesNameWord, the check the box applies to its own AI's choice). Two items that give one name different products both go:
// the feed does not agree on it. The feed is never written to fnd_identity. When it gives a name another product than before, or none
// any more, the kept identities are dropped and every device whose last match had a line of that name is matched again at once.
func (s *Service) SetIdentityFeed(ctx context.Context, version string, items []communityfeed.FeedIdentity) int {
	next := sharedNames(items)
	s.sharedIDs.mu.Lock()
	defer s.sharedIDs.mu.Unlock()
	old := s.sharedIDs.current().by
	changed := changedNames(old, next)
	if len(next) == 0 {
		next = nil
	}
	snap := s.sharedIDs.current()
	snap.by, snap.loaded = next, true
	s.sharedIDs.snap.Store(&snap)
	names := make(map[string]bool, len(changed))
	for k := range changed {
		names[k.String()] = true
	}
	// after the store: a read of the identities from here on holds the new feed. Also when it changes no name: it still turns loaded on
	s.idCache.dropNames(names)
	if len(changed) > 0 {
		s.cfg.Log.InfoContext(ctx, "findings: the shared identifications changed", "version", communityfeed.Clip(version, 40), "names", len(next),
			"changed", len(changed))
		s.rematch(ctx, s.covers.withNames(changed), "the shared identifications changed")
	}
	return len(next)
}

// sharedNames is the product the identity feed's items give each name, as SetIdentityFeed keeps them.
func sharedNames(items []communityfeed.FeedIdentity) map[nameKey]communityfeed.IdentityKey {
	next := map[nameKey]communityfeed.IdentityKey{}
	conflict := map[nameKey]bool{}
	for _, it := range items {
		if it.KeyVersion != communityfeed.IdentityKeyVersion || it.Kind != communityfeed.KindSoftware || it.Contributors < 1 || it.Validate() != nil {
			continue
		}
		k := nameKey{it.Publisher, it.Name}
		if conflict[k] {
			continue
		}
		if have, ok := next[k]; ok {
			if have != it.MapsTo {
				delete(next, k)
				conflict[k] = true
			}
			continue
		}
		next[k] = it.MapsTo
	}
	for k, key := range next { // after the conflicts: an item another one contradicts goes, whatever its own words
		if !sharesNameWord(key.Product, strings.Fields(k.name)) {
			delete(next, k)
		}
	}
	return next
}

// changedNames are the names whose product differs between old and next, or that only one of them gives a product.
func changedNames(old, next map[nameKey]communityfeed.IdentityKey) map[nameKey]bool {
	changed := map[nameKey]bool{}
	for k, key := range next {
		if o, ok := old[k]; !ok || o != key {
			changed[k] = true
		}
	}
	for k := range old {
		if _, ok := next[k]; !ok {
			changed[k] = true
		}
	}
	return changed
}

// sharedRow is one row of fnd_identity SharedIdentities looks at.
type sharedRow struct {
	identityRow
	mark communityfeed.Mark
}

// identityMark is the share position of an identity row: its time, then its cleaned publisher and name (a NUL between them sorts as
// the pair does).
func identityMark(r identityRow) communityfeed.Mark {
	return communityfeed.Mark{At: r.At, Key: r.Publisher + "\x00" + r.Name}
}

// SharedIdentities are the identifications this box's own AI made after since, as communityfeed identities, in the order of their mark
// (time, then publisher and name), with the mark of each and the mark of the last row looked at (since when none). A row is looked at
// only when it is the AI's choice of a product, for the program itself (fit exact), made at least shareHold ago (a younger one waits
// behind the position for a later call); at most limit rows are looked at. A row is shared only when no person said "Not this product"
// for it, the box's scrubber would not change its publisher or name (the text is never changed to be sent: such a name stays on the
// box), the catalogue still names its product (the key: a CPE's names, else a CVE record's product key, else the exploited-list
// entry's own halves), the catalogue ties one CVE to that key (Identifier.ExampleCVE) and the item passes communityfeed's Validate
// (every word the product's own or a generic one). A row held back is looked at all the same: the position moves past it. No
// Identifier: nothing to share.
func (s *Service) SharedIdentities(ctx context.Context, since communityfeed.Mark, limit int) (items []communityfeed.Identity, marks []communityfeed.Mark,
	last communityfeed.Mark, err error) {
	last = since
	id := s.cfg.Identifier
	if id == nil {
		return nil, nil, last, nil
	}
	pub, name, _ := strings.Cut(since.Key, "\x00")
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT publisher, name, vendor, product, record, kev, model, at FROM fnd_identity
		WHERE kind = 'ai' AND choice = 'product' AND fit = 'exact' AND at <= ?1
		AND (at > ?2 OR at = ?2 AND (publisher > ?3 OR publisher = ?3 AND name > ?4))
		ORDER BY at, publisher, name LIMIT ?5`, store.FormatTS(s.now().Add(-shareHold)), formatTS(since.At), pub, name,
		max(1, min(limit, communityfeed.MaxIdentities)))
	if err != nil {
		return nil, nil, last, fmt.Errorf("findings: reading the identities to share: %w", err)
	}
	var rs []sharedRow
	for rows.Next() {
		var r identityRow
		var at string
		if err := rows.Scan(&r.Publisher, &r.Name, &r.Vendor, &r.Product, &r.Record, &r.Kev, &r.Model, &at); err != nil {
			_ = rows.Close()
			return nil, nil, last, fmt.Errorf("findings: reading the identities to share: %w", err)
		}
		if r.At, err = parseTS(at); err != nil {
			_ = rows.Close()
			return nil, nil, last, fmt.Errorf("findings: reading the identities to share: %w", err)
		}
		rs = append(rs, sharedRow{identityRow: r, mark: identityMark(r)})
	}
	if err := rows.Close(); err != nil {
		return nil, nil, last, fmt.Errorf("findings: reading the identities to share: %w", err)
	}
	if err := rows.Err(); err != nil || len(rs) == 0 {
		return nil, nil, last, err
	}
	ids, err := s.identities(ctx)
	if err != nil {
		return nil, nil, last, err
	}
	names, err := id.Products(ctx)
	if err != nil {
		return nil, nil, last, err
	}
	private, err := id.PrivateNames(ctx)
	if err != nil {
		return nil, nil, last, err
	}
	scrub := newScrubber(private, commonProductWords(names))
	keys := catalogueKeysOf(names)
	for _, r := range rs {
		it, ok, err := s.sharedIdentity(ctx, r.identityRow, ids, scrub, keys)
		if err != nil {
			return nil, nil, since, err
		}
		last = r.mark
		if ok {
			items, marks = append(items, it), append(marks, r.mark)
		}
	}
	return items, marks, last, nil
}

// sharedIdentity is row r as it may leave the box, ok false when it may not (SharedIdentities).
func (s *Service) sharedIdentity(ctx context.Context, r identityRow, ids *identities, scrub scrubber, keys catalogueKeys) (communityfeed.Identity, bool,
	error) {
	if ids.rejected[nameKey{r.Publisher, r.Name}][r.product().key()] {
		return communityfeed.Identity{}, false, nil // a person said it is not this product: it never leaves the box
	}
	if scrub.clean(r.Publisher) != r.Publisher || scrub.clean(r.Name) != r.Name {
		return communityfeed.Identity{}, false, nil // it holds a name of the box's own: the name stays here, never a changed text
	}
	k, ok := keys.of(r)
	if !ok {
		return communityfeed.Identity{}, false, nil
	}
	cve, err := s.cfg.Identifier.ExampleCVE(ctx, k.Kind, k.Vendor, k.Product)
	if err != nil {
		return communityfeed.Identity{}, false, err
	}
	it := communityfeed.Identity{Kind: communityfeed.KindSoftware, KeyVersion: communityfeed.IdentityKeyVersion, Publisher: r.Publisher, Name: r.Name,
		MapsTo: k, CVE: cve, Model: communityfeed.ModelFamily(r.Model), Made: communityfeed.Day(r.At)}
	if it.Validate() != nil {
		return communityfeed.Identity{}, false, nil
	}
	return it, true, nil
}

// catalogueKeys are the catalogue's names of products by normalised vendor and product: a CPE's names, and a CVE record's product keys.
type catalogueKeys struct{ cpe, record map[string]CatalogueName }

func catalogueKeysOf(names []CatalogueName) catalogueKeys {
	out := catalogueKeys{cpe: map[string]CatalogueName{}, record: map[string]CatalogueName{}}
	for _, n := range names {
		k := productid.NormKey(n.Vendor, n.Product)
		m := out.cpe
		switch {
		case n.Kev:
			continue
		case n.Record:
			m = out.record
		}
		if _, ok := m[k]; !ok {
			m[k] = n
		}
	}
	return out
}

// of is the key a shared identity names row r's product by, as mergeCatalogue chose the product: the CPE's names when a catalogue range
// names it by a CPE, else the CVE record's product key, else the exploited-list entry's own vendor and product (productid.Key's
// halves). ok is false when the catalogue no longer names it.
func (c catalogueKeys) of(r identityRow) (communityfeed.IdentityKey, bool) {
	k := productid.NormKey(r.Vendor, r.Product)
	if n, ok := c.cpe[k]; ok {
		return communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: n.Vendor, Product: n.Product}, true
	}
	if n, ok := c.record[k]; ok {
		return communityfeed.IdentityKey{Kind: communityfeed.KeyRecord, Vendor: n.Vendor, Product: n.Product}, true
	}
	if v, p, ok := strings.Cut(r.Kev, "|"); ok && v != "" && p != "" {
		return communityfeed.IdentityKey{Kind: communityfeed.KeyKEV, Vendor: v, Product: p}, true
	}
	return communityfeed.IdentityKey{}, false
}

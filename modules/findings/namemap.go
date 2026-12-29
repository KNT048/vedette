package findings

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/namemap"
	"github.com/knt048/vedette/core/productid"
)

// The program names the project's feed run placed (core/namemap, names.json), held in memory beside the shared identifications: a
// salted hash of a name to a product. A line no standard data names is looked up in it after the box's own naming and before the
// customer's AI: a name it holds is not asked about, so no customer pays to have it read. This box's own AI answer that names a
// product stands, a person's "Not this product" wins over both, and the box's own reviewed names overrule it (SaysAnother). Like every
// chosen product it only opens findings, and a part of a product's family opens nothing. An entry that left a later file is gone at
// once: its lines are matched again, and a finding that rested on it alone ends as shared_research_withdrawn.

// basisListed marks the Basis of a product the placed names gave (AIProduct.Basis, IdentityNote.Basis), which is otherwise empty for
// a product an AI chose.
const basisListed = "names"

// SetNameMap replaces the placed names findings applies (core's verified file; nil: none) and returns how many it holds. A hash
// given two products is left out. The devices with a line of a name whose entry changed are matched again at once.
func (s *Service) SetNameMap(ctx context.Context, version string, entries []namemap.Entry) int {
	next := listedNames(entries)
	s.sharedIDs.mu.Lock()
	defer s.sharedIDs.mu.Unlock()
	snap := s.sharedIDs.current()
	changed := changedHashes(snap.listed, next)
	snap.listed, snap.listedLoaded = next, true
	s.sharedIDs.snap.Store(&snap)
	names := s.covers.namesHashing(changed)
	dropped := make(map[string]bool, len(names))
	for k := range names {
		dropped[k.String()] = true
	}
	s.idCache.dropNames(dropped) // also when nothing changed: the file is loaded from here on
	if len(names) > 0 {
		s.cfg.Log.InfoContext(ctx, "findings: the placed program names changed", "version", communityfeed.Clip(version, 40), "names", len(next),
			"on this box", len(names))
		s.rematch(ctx, s.covers.withNames(names), "the placed program names changed")
	}
	return len(next)
}

func listedNames(entries []namemap.Entry) map[string]namemap.Entry {
	out := make(map[string]namemap.Entry, len(entries))
	conflict := map[string]bool{}
	for _, e := range entries {
		if e.Check() != nil || conflict[e.Hash] {
			continue
		}
		if have, ok := out[e.Hash]; ok && have.Key() != e.Key() {
			delete(out, e.Hash)
			conflict[e.Hash] = true
			continue
		}
		out[e.Hash] = e
	}
	return out
}

func changedHashes(old, next map[string]namemap.Entry) map[string]bool {
	changed := map[string]bool{}
	for h, e := range next {
		if o, ok := old[h]; !ok || o.Key() != e.Key() || o.Fit != e.Fit {
			changed[h] = true
		}
	}
	for h := range old {
		if _, ok := next[h]; !ok {
			changed[h] = true
		}
	}
	return changed
}

// namesHashing are the names of the devices' lines, unidentified or chosen, whose hash is one of hashes.
func (c *covers) namesHashing(hashes map[string]bool) map[nameKey]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[nameKey]bool{}
	if len(hashes) == 0 {
		return out
	}
	seen := map[nameKey]bool{}
	see := func(k nameKey) {
		if !seen[k] {
			seen[k] = true
			if hashes[namemap.Hash(k.publisher, k.name)] {
				out[k] = true
			}
		}
	}
	for _, d := range c.m {
		for k := range d.unlinked {
			see(k)
		}
		for k := range d.byAI {
			see(k)
		}
	}
	return out
}

// listedOf is the product the placed names give line sw (nil: not at hand) of name k, false when they give none that applies: no
// entry, a person said it is not that product, the product's name shares no word with the line's, or the box's own names tell it is
// another program.
func (ids *identities) listedOf(sw *Software, k nameKey) (*AIProduct, bool) {
	if len(ids.listed) == 0 {
		return nil, false
	}
	e, ok := ids.listed[namemap.Hash(k.publisher, k.name)]
	if !ok || ids.rejected[k][productid.NormKey(e.Vendor, e.Product)] || !sharesNameWord(e.Product, strings.Fields(k.name)) ||
		sw != nil && SaysAnother(*sw, e.Vendor, e.Product) {
		return nil, false
	}
	p := sharedProduct(e.Key(), k.publisher, k.name)
	p.Basis, p.Family = basisListed, e.Fit != namemap.FitExact
	return p, true
}

// NamesClosing says, for a new file of placed names, which names of the applied one on a device with an open finding lose their
// product or get another (closing, sorted), out of how many applied names are on such a device (standing): core holds a release that
// would close an abnormal share at once.
func (s *Service) NamesClosing(ctx context.Context, entries []namemap.Entry) (closing []string, standing int, err error) {
	snap := s.sharedIDs.current()
	if !snap.listedLoaded || len(snap.listed) == 0 {
		return nil, 0, nil
	}
	devices, err := openDevices(ctx, s.cfg.DB)
	if err != nil {
		return nil, 0, err
	}
	next := listedNames(entries)
	all := make(map[string]bool, len(snap.listed))
	for h := range snap.listed {
		all[h] = true
	}
	on := s.covers.namesHashing(all)
	for _, k := range slices.SortedFunc(maps.Keys(on), func(a, b nameKey) int { return strings.Compare(a.String(), b.String()) }) {
		if !slices.ContainsFunc(s.covers.withNames(map[nameKey]bool{k: true}), func(d string) bool { return devices[d] }) {
			continue
		}
		standing++
		h := namemap.Hash(k.publisher, k.name)
		if n, ok := next[h]; !ok || n.Key() != snap.listed[h].Key() || n.Fit != snap.listed[h].Fit {
			closing = append(closing, k.publisher+"\x00"+k.name)
		}
	}
	return closing, standing, nil
}

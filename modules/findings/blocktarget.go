package findings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/knt048/vedette/core/versionscheme"
)

// The release a block names must clear every CVE the block lists. The newest of the findings' own fixes does not always: a CVE fixed
// in 1.30.7 that affects 1.31.0-<1.31.9 again is still open on 1.31.6, the fix of another CVE of the line. So when the open findings of
// one line need different releases of one product, the block's release is the lowest release the CVEs' ranges name (a finding's own
// fix, or a range's exclusive end) that is outside every range of every CVE of the block that applies to the line: the rule FixOf reads
// one CVE's fix by, applied to all of them. Ranges sort by release, so a fix in the line's own train comes first when it clears all.
// When no named release clears them all, the block splits: the lowest release that clears the most findings takes them, the rest
// get theirs the same way, so every block's release clears every CVE it lists. A CVE whose fix is not read from those ranges (a
// vendor's own notation, no catalogue entry, the device not readable) is taken as cleared by its own fix and any later release, as
// before.

// releaseJudge reads, for the lines whose open findings need different releases, the ranges of their CVEs that apply to them.
type releaseJudge struct {
	cves  map[[3]string][]string               // (device, line, stored fix key) -> the CVEs of its open findings
	lines map[[2]string]map[string]*fixedParts // (device, line) -> CVE -> its ranges that apply to the line; nil: not judged by ranges
}

// ends are the releases the ranges of g's CVEs name as exclusive ends: candidates for the block's release.
func (j *releaseJudge) ends(g lineGroup) []string {
	if j == nil {
		return nil
	}
	parts := j.lines[[2]string{g.Asset, g.Software}]
	var out []string
	for _, c := range j.cves[[3]string{g.Asset, g.Software, g.Key}] {
		if p := parts[c]; p != nil {
			for _, e := range p.usable {
				if e.r.EndExcl != "" {
					out = append(out, clean(e.r.EndExcl))
				}
			}
		}
	}
	return out
}

// clears reports whether release x of g's line clears every CVE of g: at or above g's own fix, and outside every range that applies of
// each CVE judged by its ranges.
func (j *releaseJudge) clears(g lineGroup, x string) bool {
	if x != g.Fix.Version {
		if c, ok := compareFix(familyKind(fixFamily(g.Fix.Kind)), g.Product, x, g.Fix.Version); !ok || c < 0 {
			return false
		}
	}
	if j == nil {
		return true
	}
	parts := j.lines[[2]string{g.Asset, g.Software}]
	for _, c := range j.cves[[3]string{g.Asset, g.Software, g.Key}] {
		if p := parts[c]; p != nil && !p.outside(x) {
			return false
		}
	}
	return true
}

// planReleases sets the blocks of the groups is of one device, line and product, each with an update to a release that compares with
// every other (combine checked it), as the comment at the top of this file says. A line can list hundreds of CVEs whose ranges name
// thousands of releases, so the candidates are deduplicated before they are ordered, only those at or above the highest fix of the
// groups left are tried for the release that clears them all (no lower one can), stopping at the first group one leaves open, and
// each (group, release) is judged once.
func planReleases(gs []lineGroup, is []int, product string, j *releaseJudge) {
	kind := FixUpdate // the release kinds (update, OS update, feature update) are one order
	stored, cands := map[string]bool{}, map[string]bool{}
	for _, i := range is {
		stored[gs[i].Fix.Version] = true
		cands[gs[i].Fix.Version] = true
		for _, x := range j.ends(gs[i]) {
			cands[x] = true
		}
	}
	order := func(a, b string) int {
		c, _ := compareFix(kind, product, a, b)
		return c
	}
	var list []string
	fixes := keys(stored)
	for x := range cands { // only releases that compare with every stored fix can be ordered with them
		if stored[x] || !slices.ContainsFunc(fixes, func(v string) bool { _, ok := compareFix(kind, product, x, v); return !ok }) {
			list = append(list, x)
		}
	}
	slices.Sort(list) // a fixed order before the stable sort by release, so equal releases keep one order run to run
	slices.SortStableFunc(list, order)
	memo := map[int]map[string]bool{}
	clears := func(i int, x string) bool {
		m := memo[i]
		if m == nil {
			m = map[string]bool{}
			memo[i] = m
		}
		ok, seen := m[x]
		if !seen {
			ok = j.clears(gs[i], x)
			m[x] = ok
		}
		return ok
	}
	left := slices.Clone(is)
	for len(left) > 0 {
		top := gs[left[0]].Fix.Version
		for _, i := range left[1:] {
			if order(gs[i].Fix.Version, top) > 0 {
				top = gs[i].Fix.Version
			}
		}
		best, set := "", []int(nil)
		for _, x := range list[slices.Index(list, top):] { // the lowest release that clears them all
			if !slices.ContainsFunc(left, func(i int) bool { return !clears(i, x) }) {
				best, set = x, slices.Clone(left)
				break
			}
		}
		if set == nil { // else the lowest that clears the most findings
			most := 0
			for _, x := range list {
				var cleared []int
				n := 0
				for _, i := range left {
					if clears(i, x) {
						cleared, n = append(cleared, i), n+gs[i].All
					}
				}
				if n > most {
					best, set, most = x, cleared, n
				}
			}
		}
		if len(set) == 0 {
			return // the data moved since the match stored these fixes: each group keeps its own until the next match
		}
		fx := Fix{Kind: kind, Version: best}
		for _, i := range is {
			if SameVersion(gs[i].Fix.Version, best) && (fx.Kind != FixOSUpdate || gs[i].Fix.Kind == FixOSUpdate) {
				fx = gs[i].Fix // the stored fix of that release (an OS update keeps its KB)
				if fx.Kind == FixOSUpdate {
					break
				}
			}
		}
		key := blockKey(product, fx)
		for _, i := range set {
			gs[i].Block, gs[i].BlockFix = key, fx
		}
		left = slices.DeleteFunc(left, func(i int) bool { return slices.Contains(set, i) })
	}
}

// releaseJudge reads what planReleases needs for the lines of gs (grouped from the rows of the condition rows) whose groups of one
// product need different update releases: the CVEs of each group, the line as the matcher reads it and the CVEs' ranges. nil when no
// line needs it. A device or catalogue that cannot be read leaves its CVEs unjudged (each cleared by its own fix and later releases),
// with a warning: the lists still show.
func (s *Service) releaseJudge(ctx context.Context, gs []lineGroup, rows string, args []any) (*releaseJudge, error) {
	type bucket struct{ asset, software, product string }
	versions := map[bucket]map[string]bool{}
	for _, g := range gs {
		if fixFamily(g.Fix.Kind) != "release" || g.Fix.Version == "" {
			continue
		}
		b := bucket{g.Asset, g.Software, g.Product}
		if versions[b] == nil {
			versions[b] = map[string]bool{}
		}
		versions[b][g.Fix.Version] = true
	}
	need := map[[2]string]bool{}
	assets := map[string]bool{}
	for b, vs := range versions {
		if len(vs) > 1 {
			need[[2]string{b.asset, b.software}] = true
			assets[b.asset] = true
		}
	}
	if len(need) == 0 {
		return nil, nil
	}
	j := &releaseJudge{cves: map[[3]string][]string{}, lines: map[[2]string]map[string]*fixedParts{}}
	as, _ := json.Marshal(keys(assets))
	r, err := s.rd(ctx).QueryContext(ctx, `SELECT asset_id, ifnull(software_id, ''), fix_key, cve FROM fnd_finding WHERE `+rows+
		` AND asset_id IN (SELECT value FROM json_each(?)) ORDER BY cve`, append(slices.Clone(args), string(as))...)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the CVEs of fix blocks: %w", err)
	}
	cves := map[string]bool{}
	for r.Next() {
		var k [3]string
		var cve string
		if err := r.Scan(&k[0], &k[1], &k[2], &cve); err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("findings: reading the CVEs of fix blocks: %w", err)
		}
		if need[[2]string{k[0], k[1]}] {
			j.cves[k] = append(j.cves[k], cve)
			cves[cve] = true
		}
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return nil, fmt.Errorf("findings: reading the CVEs of fix blocks: %w", err)
	}
	readsCVEs(ctx, keys(cves))
	vulns, err := s.cfg.Feeds.MatchSet(ctx, NewMatchScope(nil, keys(cves)))
	if err != nil {
		markPartial(ctx)
		s.cfg.Log.WarnContext(ctx, "findings: the ranges of fix blocks could not be read", "error", err)
		return j, nil
	}
	byCVE := make(map[string]Vuln, len(cves))
	for _, v := range vulns {
		if cves[v.CVE] {
			byCVE[v.CVE] = v
		}
	}
	for _, id := range keys(assets) {
		a, ok, err := s.cfg.Inventory.MatchInput(ctx, id)
		if err != nil {
			markPartial(ctx)
			s.cfg.Log.WarnContext(ctx, "findings: a device of fix blocks could not be read", "asset", id, "error", err)
			continue
		}
		if !ok {
			continue
		}
		a.memo = &deviceMemo{} // its rows do not change here: each (line, CVE) reads its architecture once (deviceMemo)
		for _, sw := range deviceSoftware(a) {
			k := [2]string{id, sw.ID}
			if !need[k] || j.lines[k] != nil {
				continue
			}
			in := swInfoOn(sw, a) // read once for the line, whatever its CVEs
			parts := map[string]*fixedParts{}
			for gk, cs := range j.cves {
				if gk[0] != id || gk[1] != sw.ID {
					continue
				}
				for _, c := range cs {
					if v, ok := byCVE[c]; ok {
						parts[c] = rangeParts(a, sw, in, v)
					}
				}
			}
			j.lines[k] = parts
		}
	}
	return j, nil
}

// rangeParts are the ranges of v that apply to line s of device a when FixOf reads v's fix on it from them (the nearest release
// outside every one of them), or the vendor's rows in its notation when FixOf reads the fix from those (schemeParts); nil when it
// reads it otherwise (Microsoft's release data, the distribution's package) or reads none. in is the line as the matcher reads it
// (swInfoOn(s, a)).
func rangeParts(a Asset, s Software, in swInfo, v Vuln) *fixedParts {
	if _, ok := schemeFixIn(a, s, in, v); ok {
		return schemeParts(a, s, in, v, keyedTo(s, in, v))
	}
	if _, ok := windowsFixedIn(in, v); ok {
		return nil
	}
	in, key := fixNames(in, rowKeys(s, in), v)
	if f := fixedInSoftware(in, v, key); f == nil || f.Kind != "fixed" {
		return nil
	}
	p := fixedPartsOf(in, v, key)
	return &p
}

// schemeParts reads the vendor's rows of v for line s the way the matcher does (schemeJudge): a release clears the CVE when the vendor's
// word on it is "not affected" from a row that ends in the release's own train (a train the vendor is silent on proves nothing, and so
// does a list of exact releases that leaves the release open: trainCleared), and
// the rows' fixed releases are candidates for the block's release. So a block of ESXi 8.0 Update 2 CVEs whose fixes are U2d, U2e and
// the U3 releases of CVEs that only Update 3 fixes names the one release that clears them all (8.0 U3k), and DSM's updates of one build
// combine into the newest one the CVEs need.
func schemeParts(a Asset, s Software, in swInfo, v Vuln, keyed bool) *fixedParts {
	scheme, spans, _, _, st := vendorRows(a, s, in, v)
	if scheme == nil {
		return nil
	}
	p := fixedParts{outside: func(x string) bool {
		rel, ok := scheme.Release(x)
		return ok && !st.listedOnly && (trainCleared(rel, spans, st.spansTold) || !st.unread && !st.dropped && pastEverySpan(rel, spans) && pastAllowed(a, s, v, keyed, x))
	}}
	for _, sp := range spans {
		if sp.End != nil && !sp.EndIncl && !sp.End.LineStart {
			p.usable = append(p.usable, fixedEntry{r: VersionRange{EndExcl: releaseName(*sp.End)}})
		}
	}
	return &p
}

// pastEverySpan says release x is later than every release the vendor's rows list as affected, and the rows state a fix: the rule the
// matcher reads a version by when a CVE's rows all end before it (pastAffected, INV-14y). The train x is on may be one the vendor's
// rows never name (Junos 23.2 beside a CVE of 19.1 to 21.1), which trainCleared cannot prove: the release is past everything the CVE
// lists, so the matcher does not match it. Every span must have an end that is earlier than x (an end of another variant by its release line), none may be
// open, and at least one must be a fixed release (an excluded end), so a CVE whose rows only say "up to" stays as it was.
func pastEverySpan(x versionscheme.Version, spans []versionscheme.Span) bool {
	fixed := false
	for _, sp := range spans {
		if sp.End == nil || sp.End.LineStart {
			return false
		}
		c, ok := versionscheme.Compare(*sp.End, x)
		if !ok { // another variant (a Junos X or F release) never compares: its line, a release line of its own, says whether it is earlier
			c = slices.Compare(sp.End.Line, x.Line)
			if sp.End.Variant == x.Variant || c >= 0 {
				return false
			}
		}
		if c > 0 || c == 0 && sp.EndIncl {
			return false
		}
		fixed = fixed || !sp.EndIncl
	}
	return fixed
}

// pastAllowed says the facts the matcher keeps for a version past every affected one hold for the line run at release x (pastGuards,
// INV-14y): a line source above NVD that names a fix above x on its own release line, a row the record reader lost or could not read, or
// a reading that may not make a finding keep x from being called past the rows, as they keep the matcher from silencing it.
func pastAllowed(a Asset, s Software, v Vuln, keyed bool, x string) bool {
	s.Version = x
	return pastGuards(s, swInfoOn(s, a), v, keyed)
}

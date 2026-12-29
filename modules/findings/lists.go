package findings

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apkver"
	"github.com/knt048/vedette/core/debver"
	"github.com/knt048/vedette/core/rpmver"
	"github.com/knt048/vedette/core/versionscheme"
)

// The Findings lists: By device and By fix are two GROUP BYs of the same open rows, so their totals are equal by construction (open
// findings = Σ by device = Σ by fix). The database groups the rows by (device, software line, fix key); the read then combines the
// fixes of one product on one line into one block, so the CVEs of one software that need different releases do not split it
// ("Update OpenSSH 10.2p1 → 10.6: fixes 25 CVEs"). An update block names the lowest release that clears every CVE it lists
// (blocktarget.go); other kinds the newest fix release of the group. Both lists, Home, the report and the handling of one fix on one
// device read the same combination.

// ListFilter is what a list of findings shows: open statuses (layers), one device or a set of devices, the ignored devices only or
// none of them, a search, one CVE.
type ListFilter struct {
	Layers  []int
	Device  string
	Devices []string // nil: every device; else only these (an empty set selects nothing)
	Ignored bool     // true: only the devices a person ignored; false: none of them
	Q       string
	CVE     string // "": every CVE; else only the findings of exactly this CVE (the blocks stay the ones the list shows without it)
	// Severity keeps only the findings of one band of Home's "By severity" ("" every one; severityfilter.go). Left out of the JSON
	// while empty: the kept lists are keyed by the filter's JSON (keptreads.go).
	Severity string          `json:",omitempty"`
	band     map[string]bool // the open CVEs in Severity's band (withBand); not set: Severity selects nothing
}

// Page is one page of a list.
type Page struct{ Offset, Limit int }

// The page sizes of the lists (contract.ts PAGE_DEFAULT, PAGE_MAX).
const (
	PageDefault = 20
	PageMax     = 100
)

type readKey struct{}

// readTx runs fn with one read transaction in its context: every read of one answer (the grouping, the rows of the page, the device
// counts) sees one state of the findings, so a write between two reads cannot leave a page without its rows.
func (s *Service) readTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if _, ok := ctx.Value(readKey{}).(*sql.Tx); ok {
		return fn(ctx)
	}
	tx, err := s.cfg.DB.Reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("findings: starting a read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	return fn(context.WithValue(ctx, readKey{}, tx))
}

// rd is the read handle of ctx: its read transaction (readTx), else the reader pool.
func (s *Service) rd(ctx context.Context) querier {
	if tx, ok := ctx.Value(readKey{}).(*sql.Tx); ok {
		return tx
	}
	return s.cfg.DB.Reader()
}

// ParsePage reads the offset and limit of a list (the API validated their shape): limit 0 is the default, above the largest the largest.
func ParsePage(offset, limit string) Page {
	p := Page{Limit: PageDefault}
	if n, err := strconv.Atoi(offset); err == nil && n > 0 {
		p.Offset = n
	}
	if n, err := strconv.Atoi(limit); err == nil && n > 0 {
		p.Limit = min(n, PageMax)
	}
	return p
}

func (p Page) cut(n int) (lo, hi int) {
	lo = min(p.Offset, n)
	return lo, min(lo+p.Limit, n)
}

// where is the condition of the rows of state that the device, ignored and search parts of f select, and the condition of the
// statuses (layers) within them ("" when none).
func (s *Service) where(ctx context.Context, state State, f ListFilter) (rows string, rowArgs []any, status string, statusArgs []any, err error) {
	ignored, err := s.cfg.Inventory.IgnoredIDs(ctx)
	if err != nil {
		return "", nil, "", nil, fmt.Errorf("findings: reading the ignored devices: %w", err)
	}
	ig, _ := json.Marshal(nonNilStrings(ignored))
	conds := []string{`state = ?`}
	rowArgs = []any{string(state)}
	if f.Ignored {
		conds = append(conds, `asset_id IN (SELECT value FROM json_each(?))`)
	} else {
		conds = append(conds, `asset_id NOT IN (SELECT value FROM json_each(?))`)
	}
	rowArgs = append(rowArgs, string(ig))
	if f.Device != "" {
		conds, rowArgs = append(conds, `asset_id = ?`), append(rowArgs, f.Device)
	}
	if f.Devices != nil {
		ds, _ := json.Marshal(nonNilStrings(f.Devices))
		conds, rowArgs = append(conds, `asset_id IN (SELECT value FROM json_each(?))`), append(rowArgs, string(ds))
	}
	rows = strings.Join(conds, " AND ")
	var sc []string
	if len(f.Layers) > 0 {
		ls, _ := json.Marshal(f.Layers)
		sc, statusArgs = append(sc, `urgency IN (SELECT value FROM json_each(?))`), append(statusArgs, string(ls))
	}
	if f.CVE != "" { // like the search: it selects rows inside the blocks, it does not change how they are combined
		sc, statusArgs = append(sc, `cve = ?`), append(statusArgs, f.CVE)
	}
	if f.Severity != "" {
		cs, _ := json.Marshal(nonNilStrings(slices.Sorted(maps.Keys(f.band))))
		sc, statusArgs = append(sc, `cve IN (SELECT value FROM json_each(?))`), append(statusArgs, string(cs))
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		cond, args, err := s.search(ctx, rows, rowArgs, q)
		if err != nil {
			return "", nil, "", nil, err
		}
		sc, statusArgs = append(sc, cond), append(statusArgs, args...)
	}
	return rows, rowArgs, strings.Join(sc, " AND "), statusArgs, nil
}

// search is the condition of a search: the CVE id, the device's name or address, or the software line's name contains q (any case).
func (s *Service) search(ctx context.Context, rows string, args []any, q string) (string, []any, error) {
	r, err := s.rd(ctx).QueryContext(ctx, `SELECT DISTINCT asset_id, ifnull(software_id, '') FROM fnd_finding WHERE `+rows, args...)
	if err != nil {
		return "", nil, fmt.Errorf("findings: search: %w", err)
	}
	assets, lines := map[string]bool{}, map[string]bool{}
	for r.Next() {
		var a, l string
		if err := r.Scan(&a, &l); err != nil {
			_ = r.Close()
			return "", nil, fmt.Errorf("findings: search: %w", err)
		}
		assets[a] = true
		if l != "" {
			lines[l] = true
		}
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return "", nil, fmt.Errorf("findings: search: %w", err)
	}
	low := strings.ToLower(q)
	var hitAssets, hitLines []string
	if len(assets) > 0 {
		as, err := s.cfg.Inventory.Assets(ctx, keys(assets))
		if err != nil {
			return "", nil, fmt.Errorf("findings: search: reading devices: %w", err)
		}
		for id, a := range as {
			a = shownAsset(a)
			if strings.Contains(strings.ToLower(a.Name), low) || a.HasIP() && strings.Contains(a.IP, low) {
				hitAssets = append(hitAssets, id)
			}
		}
	}
	if len(lines) > 0 {
		ls, err := s.cfg.Inventory.Lines(ctx, keys(lines))
		if err != nil {
			return "", nil, fmt.Errorf("findings: search: reading software lines: %w", err)
		}
		for id, l := range ls {
			if strings.Contains(strings.ToLower(l.Display), low) {
				hitLines = append(hitLines, id)
			}
		}
	}
	ha, _ := json.Marshal(nonNilStrings(hitAssets))
	hl, _ := json.Marshal(nonNilStrings(hitLines))
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToUpper(q)) + "%"
	return `(cve LIKE ? ESCAPE '\' OR asset_id IN (SELECT value FROM json_each(?)) OR software_id IN (SELECT value FROM json_each(?)))`,
		[]any{like, string(ha), string(hl)}, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// lineGroup is the open findings of one device, software line and stored fix key: all of them (for the combination) and those the
// list's statuses and search select (N, Urgency: their count and most urgent layer; 0 when none).
type lineGroup struct {
	Asset, Software, Product, Key string
	Fix                           Fix
	All, N, Urgency               int
	UAll                          int    // the most urgent layer of all its findings, whatever the list selects
	Block                         string // the combined fix key of the group: what fixes its findings (ListedFix, a handle)
	BlockFix                      Fix
	// Step is the key of the line's one step, the block the line is listed under (By fix, By device, Home): the line's main block.
	// The group's findings are part of that step even when Block is another (the step's rest).
	Step    string
	StepFix Fix
}

// lineGroups groups the open rows of f's devices by (device, line, fix key) and combines them into blocks.
func (s *Service) lineGroups(ctx context.Context, f ListFilter) ([]lineGroup, error) {
	rows, args, status, sargs, err := s.where(ctx, StateOpen, f)
	if err != nil {
		return nil, err
	}
	sel := "1"
	if status != "" {
		sel = "(" + status + ")"
	}
	q := `SELECT asset_id, ifnull(software_id, ''), fix_kind, ifnull(fix_version, ''), ifnull(fix_ref, ''), fix_channel, fix_key, count(*),
		sum(CASE WHEN ` + sel + ` THEN 1 ELSE 0 END), ifnull(min(CASE WHEN ` + sel + ` THEN urgency END), 0), min(urgency),
		count(DISTINCT fix_version)
		FROM fnd_finding WHERE ` + rows + ` GROUP BY asset_id, ifnull(software_id, ''), fix_key ORDER BY asset_id, 2, fix_key`
	all := append(append(append([]any{}, sargs...), sargs...), args...)
	r, err := s.rd(ctx).QueryContext(ctx, q, all...)
	if err != nil {
		return nil, fmt.Errorf("findings: grouping open findings: %w", err)
	}
	var out []lineGroup
	spelled := false // a group holds one release written with letters of other case (FixKey folds them)
	for r.Next() {
		var g lineGroup
		var kind, channel string
		var spellings int
		if err := r.Scan(&g.Asset, &g.Software, &kind, &g.Fix.Version, &g.Fix.Ref, &channel, &g.Key, &g.All, &g.N, &g.Urgency, &g.UAll, &spellings); err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("findings: grouping open findings: %w", err)
		}
		g.Fix.Kind = FixKind(kind)
		if FixChannel(channel) != ChannelPublic {
			g.Fix.Channel = FixChannel(channel)
		}
		g.Product = productPart(Finding{FixKey: g.Key, Fix: g.Fix})
		spelled = spelled || spellings > 1
		out = append(out, g)
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return nil, fmt.Errorf("findings: grouping open findings: %w", err)
	}
	if spelled {
		if err := s.vendorSpelling(ctx, out, rows, args); err != nil {
			return nil, err
		}
	}
	steps, err := s.displaySteps(ctx, out, f) // a read that only shows them (displaykept.go)
	if err != nil {
		return nil, err
	}
	if !steps {
		j, err := s.releaseJudge(ctx, out, rows, args)
		if err != nil {
			return nil, err
		}
		combine(out, j)
		assignSteps(out)
	}
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	pub := ps.lineGroups(f) // the public targets' groups, combined apart (each is its own device)
	assignSteps(pub)
	return append(out, pub...), nil
}

// fixFamily is what a fix kind installs: a package release of the distribution (package), a release of the product itself (release),
// or "" for a kind without a release to install. Fixes of one family on one line are one order, so they combine whatever their kind
// (Windows' update to a build and its cumulative update to a later build are one step).
func fixFamily(k FixKind) string {
	switch k {
	case FixDistroUpdate, FixRestart:
		return "package"
	case FixUpdate, FixOSUpdate, FixFeatureUpdate:
		return "release"
	}
	return ""
}

// familyKind is the kind compareFix orders a family's versions as.
func familyKind(family string) FixKind {
	if family == "package" {
		return FixDistroUpdate
	}
	return FixUpdate
}

// shownFix is the fix a block names: a package release without its zero epoch ("0:2.34-284.el9_8.4" is "2.34-284.el9_8.4"), so one
// release is one block and one By fix card whichever way the distribution's data writes it.
func shownFix(fx Fix) Fix {
	if fixFamily(fx.Kind) == "package" {
		fx.Version = strings.TrimPrefix(fx.Version, "0:")
	}
	return fx
}

// assignSteps sets each group's step: every (device, software line) is in exactly one step, its main block, so a device never shows
// two rows to update one software to two releases. The main block is the line's block of a versioned package fix (the line is the
// distribution's package: its package manager installs that, not an upstream release), else of a versioned release, else the line's
// other blocks (no fix yet, no fixed release named); inside that, the block with the most findings, then the most urgent, then its
// key. Findings are counted with every status (All), so the step a line is listed under does not change with the tab. The line's
// other blocks are its rest, said on the step's row. Findings on no line keep their own block as their step.
func assignSteps(gs []lineGroup) {
	type cand struct {
		key          string
		fx           Fix
		rank, all, u int
	}
	lines := map[[2]string]map[string]*cand{}
	for _, g := range gs {
		if g.Software == "" {
			continue
		}
		k := [2]string{g.Asset, g.Software}
		if lines[k] == nil {
			lines[k] = map[string]*cand{}
		}
		c := lines[k][g.Block]
		if c == nil {
			rank := 2
			if g.BlockFix.Version != "" {
				switch fixFamily(g.BlockFix.Kind) {
				case "package":
					rank = 0
				case "release":
					rank = 1
				}
			}
			c = &cand{key: g.Block, fx: g.BlockFix, rank: rank, u: g.UAll}
			lines[k][g.Block] = c
		}
		c.all += g.All
		if g.UAll != 0 && (c.u == 0 || g.UAll < c.u) {
			c.u = g.UAll
		}
	}
	main := make(map[[2]string]*cand, len(lines))
	for k, cs := range lines {
		for _, c := range cs {
			m := main[k]
			if m == nil || cmp.Or(cmp.Compare(c.rank, m.rank), cmp.Compare(m.all, c.all), cmp.Compare(urgencyOrder(c.u), urgencyOrder(m.u)), cmp.Compare(c.key, m.key)) < 0 {
				main[k] = c
			}
		}
	}
	for i := range gs {
		gs[i].Step, gs[i].StepFix = gs[i].Block, gs[i].BlockFix
		if m := main[[2]string{gs[i].Asset, gs[i].Software}]; m != nil && gs[i].Software != "" {
			gs[i].Step, gs[i].StepFix = m.key, m.fx
		}
	}
}

// urgencyOrder orders an urgency with 0 (no row the list selects) last.
func urgencyOrder(u int) int {
	if u == 0 {
		return 1 << 30
	}
	return u
}

// combine sets the block of each group: the groups of one device, line, product and fix kind with a version combine, except a group
// whose version does not compare with the others (orderable), which is its own block, as is a group of a kind without a version.
// Updates to different releases get the lowest release that clears every CVE (planReleases, with j's ranges; nil: each CVE cleared by
// its own fix and any later release), the other kinds the newest version of them.
func combine(gs []lineGroup, j *releaseJudge) {
	type bucket struct {
		asset, software, product string
		family                   string     // fixFamily: the kinds of one family combine
		channel                  FixChannel // a fix only a subscription carries never combines with a public one
	}
	idx := map[bucket][]int{}
	for i := range gs {
		fx := shownFix(gs[i].Fix)
		gs[i].Block, gs[i].BlockFix = blockKey(gs[i].Product, fx), fx
		fam := fixFamily(gs[i].Fix.Kind)
		if gs[i].Fix.Version == "" || fam == "" {
			continue
		}
		b := bucket{gs[i].Asset, gs[i].Software, gs[i].Product, fam, gs[i].Fix.Chan()}
		idx[b] = append(idx[b], i)
	}
	for b, is := range idx {
		kind := familyKind(b.family)
		is = orderable(gs, is, kind, b.product)
		if len(is) < 2 {
			continue
		}
		top := is[0]
		for _, i := range is[1:] {
			c, _ := compareFix(kind, b.product, gs[i].Fix.Version, gs[top].Fix.Version)
			// one release written two ways, or of two kinds: the cumulative update (its KB) names it best, then the plain text
			if c > 0 || c == 0 && (gs[i].Fix.Kind == FixOSUpdate && gs[top].Fix.Kind != FixOSUpdate || len(gs[i].Fix.Version) < len(gs[top].Fix.Version)) {
				top = i
			}
		}
		if b.family == "release" && slices.ContainsFunc(is, func(i int) bool { return !SameVersion(gs[i].Fix.Version, gs[top].Fix.Version) }) {
			planReleases(gs, is, b.product, j)
			continue
		}
		fx := shownFix(gs[top].Fix)
		key := blockKey(b.product, fx)
		for _, i := range is {
			gs[i].Block, gs[i].BlockFix = key, fx
		}
	}
}

// orderable is the groups of is whose versions all compare with one another. A version that does not compare with some others (a
// release name no order reads) is left out, the one with the most such others first, so it stays its own block while the rest still
// combine into one: one unreadable fix never splits a line into a step per CVE.
func orderable(gs []lineGroup, is []int, kind FixKind, product string) []int {
	// Each pair is compared once (a line may hold hundreds of fixes): bad[a][b] says the two do not compare, n[a] how many others a
	// does not compare with among those still in.
	bad := make([][]bool, len(is))
	n := make([]int, len(is))
	for a := range is {
		bad[a] = make([]bool, len(is))
	}
	for a := range is {
		for b := a + 1; b < len(is); b++ {
			if _, ok := compareFix(kind, product, gs[is[a]].Fix.Version, gs[is[b]].Fix.Version); !ok {
				bad[a][b], bad[b][a] = true, true
				n[a]++
				n[b]++
			}
		}
	}
	in := make([]bool, len(is))
	for a := range in {
		in[a] = true
	}
	for left := len(is); left > 1; left-- {
		worst, most := -1, 0
		for a := range is {
			if !in[a] {
				continue
			}
			if n[a] > most || n[a] == most && n[a] > 0 && gs[is[a]].Fix.Version > gs[is[worst]].Fix.Version {
				worst, most = a, n[a]
			}
		}
		if most == 0 {
			break
		}
		in[worst] = false
		for b := range is {
			if in[b] && bad[worst][b] {
				n[b]--
			}
		}
	}
	var out []int
	for a, i := range is {
		if in[a] {
			out = append(out, i)
		}
	}
	return out
}

// vendorSpelling names the fix of each group whose findings write its release with letters of other case ("20.4R3-S10" beside CISA's
// "20.4r3-s10": one group, FixKey) in one spelling: the one the vendor's own (CNA) rows gave the most findings, else the most common,
// else the first seen.
func (s *Service) vendorSpelling(ctx context.Context, gs []lineGroup, rows string, args []any) error {
	r, err := s.rd(ctx).QueryContext(ctx, `SELECT asset_id, ifnull(software_id, ''), fix_key, fix_version FROM fnd_finding
		WHERE fix_version IS NOT NULL AND `+rows+` GROUP BY asset_id, ifnull(software_id, ''), fix_key, fix_version
		ORDER BY sum(CASE WHEN range_origin = 'cna' THEN 1 ELSE 0 END) DESC, count(*) DESC, min(first_seen), fix_version`, args...)
	if err != nil {
		return fmt.Errorf("findings: spelling of fixes: %w", err)
	}
	best := map[[3]string]string{}
	for r.Next() {
		var k [3]string
		var v string
		if err := r.Scan(&k[0], &k[1], &k[2], &v); err != nil {
			_ = r.Close()
			return fmt.Errorf("findings: spelling of fixes: %w", err)
		}
		if _, ok := best[k]; !ok { // the first row of a group is its best spelling
			best[k] = v
		}
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return fmt.Errorf("findings: spelling of fixes: %w", err)
	}
	for i := range gs {
		if v, ok := best[[3]string{gs[i].Asset, gs[i].Software, gs[i].Key}]; ok && SameVersion(v, gs[i].Fix.Version) {
			gs[i].Fix.Version = v
		}
	}
	return nil
}

// blockKey is the key a block of product's fix is listed under: the fix key of the catalogue's product, so lines that name one product
// in two ways (Oracle's Java SE and Eclipse Temurin are both Java) are one row of By fix, as their one title says ("Update Java to
// 21.0.13.1"). A product the catalogue does not know keeps the line's own key.
func blockKey(product string, fx Fix) string {
	if p, ok := productOfKey(product); ok && p.Key != "" {
		product = p.Key
	}
	return FixKey(product, fx)
}

// compareFix orders two fix versions of one kind of product (a line's product key); false when they do not compare (two strings the
// order calls equal do not either: "7.0.0 build 1234" and "7.0.0" are not one release to install). An update the generic order cannot
// read is a release in the vendor's notation ("8.0 U3d (build 24585383)", "7.2.1-69057 Update 6"): the product's version scheme
// orders it (schemeOrder). Whether a later release also clears a CVE is not read from the order: the vendor's rows decide it
// (releaseJudge).
func compareFix(kind FixKind, product, a, b string) (int, bool) {
	if SameVersion(a, b) { // one release whatever the case of its letters
		return 0, true
	}
	if kind == FixDistroUpdate || kind == FixRestart {
		// A package release of the distribution: Debian's order, then Alpine's, then RPM's (a Red Hat release such as "2.34-290.el9_9.2"
		// is no Debian version: '_'). RPM's reader takes almost any text, so it comes last. Two texts of one release ("0:2.34-1.el9" and
		// "2.34-1.el9") compare equal: one release to install.
		if debver.Valid(a) && debver.Valid(b) {
			c, err := debver.Compare(a, b)
			return c, err == nil
		}
		if va, ok := apkver.Parse(a); ok {
			if vb, ok := apkver.Parse(b); ok {
				return apkver.Compare(va, vb), true
			}
		}
		if ra, ok := rpmver.Parse(a); ok {
			if rb, ok := rpmver.Parse(b); ok {
				return rpmver.Compare(ra, rb), true
			}
		}
		return 0, false
	}
	c, ok := CompareVersions(a, b)
	if (!ok || c == 0) && kind == FixUpdate {
		return schemeOrder(product, a, b)
	}
	return c, ok && c != 0
}

// schemeOrder orders two releases of product's version scheme in release order (line, train, place inside the train), read as their
// names; false without a scheme or for a name it does not read.
func schemeOrder(product, a, b string) (int, bool) {
	s := productScheme(product)
	if s == nil {
		return 0, false
	}
	va, okA := s.Release(a)
	vb, okB := s.Release(b)
	if !okA || !okB {
		return 0, false
	}
	c, ok := versionscheme.Compare(va, vb)
	return c, ok && c != 0
}

// productScheme is the version scheme the catalogue declares for a line's product key; nil when none.
func productScheme(product string) *versionscheme.Scheme {
	p, ok := productOfKey(product)
	if !ok || p.Scheme == "" {
		return nil
	}
	s, _ := versionscheme.Lookup(p.Scheme)
	return s
}

// blockOf maps a (device, line, stored fix key) to the block it is listed under and the fix the block names.
type blockOf map[[3]string]lineGroup

func blocksOf(gs []lineGroup) blockOf {
	m := blockOf{}
	for _, g := range gs {
		m[[3]string{g.Asset, g.Software, g.Key}] = g
	}
	return m
}

// of is the block of f: what fixes it.
func (m blockOf) of(f Finding) (string, Fix) {
	if g, ok := m[[3]string{f.AssetID, f.SoftwareID, f.FixKey}]; ok {
		return g.Block, g.BlockFix
	}
	return f.FixKey, f.Fix
}

// step is the step f is listed under: its line's one step (assignSteps).
func (m blockOf) step(f Finding) (string, Fix) {
	if g, ok := m[[3]string{f.AssetID, f.SoftwareID, f.FixKey}]; ok {
		return g.Step, g.StepFix
	}
	return f.FixKey, f.Fix
}

// listRows reads the open findings of f on these devices that the statuses and search select, most urgent first.
func (s *Service) listRows(ctx context.Context, f ListFilter, assets []string) ([]Finding, error) {
	rows, args, status, sargs, err := s.where(ctx, StateOpen, f)
	if err != nil {
		return nil, err
	}
	as, _ := json.Marshal(nonNilStrings(assets))
	w := rows + ` AND asset_id IN (SELECT value FROM json_each(?))`
	args = append(args, string(as))
	if status != "" {
		w += ` AND ` + status
		args = append(args, sargs...)
	}
	fs, err := selectFindings(ctx, s.rd(ctx), w+` ORDER BY urgency, cve, id`, args...)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(assets, isPublic) {
		return fs, nil
	}
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	pub := ps.rows(f, assets)
	slices.SortFunc(pub, func(a, b Finding) int { // as the LAN's rows: urgency, CVE, id
		return cmp.Or(cmp.Compare(a.Urgency, b.Urgency), strings.Compare(a.CVE, b.CVE), strings.Compare(a.ID, b.ID))
	})
	return append(fs, pub...), nil
}

// SeverityCounts is contract.ts SeverityCounts.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	None     int `json:"none"`
	Unscored int `json:"unscored"`
}

func (c *SeverityCounts) add(v View) { c.addN(v.Severity, 1) }

// addN counts n findings of a CVE scored sc in its band: unscored when the API shows no score for it (severityJS).
func (c *SeverityCounts) addN(sc *CVSS, n int) {
	switch countBand(sc) {
	case severityUnscored:
		c.Unscored += n
	case "critical":
		c.Critical += n
	case "high":
		c.High += n
	case "medium":
		c.Medium += n
	case "low":
		c.Low += n
	default:
		c.None += n
	}
}

// StatusCounts is contract.ts StatusCounts: open findings by status.
type StatusCounts struct {
	UnderAttack       int `json:"under_attack"`
	Exploited         int `json:"exploited"`
	PublicExploit     int `json:"public_exploit"`
	CriticalEdge      int `json:"critical_edge"`
	UpdateRecommended int `json:"update_recommended"`
}

func (c *StatusCounts) add(layer, n int) {
	switch layer {
	case UrgencyUnderAttack:
		c.UnderAttack += n
	case UrgencyExploited:
		c.Exploited += n
	case UrgencyPublicExploit:
		c.PublicExploit += n
	case UrgencyCriticalEdge:
		c.CriticalEdge += n
	default:
		c.UpdateRecommended += n
	}
}

// rowRank is what orders the findings of one urgency layer in the lists: evidence first, age second. EPSS, the highest first (none last),
// then the newer CVE first (no publication day last). Severity only breaks a tie (rowOrder).
type rowRank struct {
	epss      *float64
	published time.Time
}

// rankOf is the rank of a CVE from the urgency's inputs.
func rankOf(c CVEFacts) rowRank { return rowRank{epss: c.EPSS, published: c.Published} }

// compare is negative when a comes before b.
func (a rowRank) compare(b rowRank) int {
	switch {
	case a.epss != nil && b.epss == nil:
		return -1
	case a.epss == nil && b.epss != nil:
		return 1
	case a.epss != nil && *a.epss != *b.epss:
		return cmp.Compare(*b.epss, *a.epss)
	case !a.published.Equal(b.published):
		if a.published.IsZero() || b.published.IsZero() {
			return boolFirst(!a.published.IsZero(), !b.published.IsZero())
		}
		return b.published.Compare(a.published)
	}
	return 0
}

// rankAt is the order key of a group's top row (a device's or a fix step's): its layer, then its rank.
type rankAt struct {
	urgency int
	rank    rowRank
}

func (a rankAt) compare(b rankAt) int {
	return cmp.Or(cmp.Compare(a.urgency, b.urgency), a.rank.compare(b.rank))
}

// rowOrder orders the findings of a block: the most urgent first, then by rowRank (EPSS, then the newer CVE), then the most severe (no
// score last), then the CVE. The block's cause is its first row (causeOf).
func rowOrder(a, b View) int {
	return cmp.Or(cmp.Compare(a.Finding.Urgency, b.Finding.Urgency), a.rank.compare(b.rank), cmp.Compare(bandRank(a.Severity), bandRank(b.Severity)),
		cmp.Compare(score(b.Severity), score(a.Severity)), cmp.Compare(a.Finding.CVE, b.Finding.CVE), cmp.Compare(a.Finding.ID, b.Finding.ID))
}

func score(c *CVSS) float64 {
	if c == nil {
		return -1
	}
	return c.Score
}

// causeOf is the finding that gives a set its status: the most urgent, then the most severe, then the CVE.
func causeOf(vs []View) View {
	return slices.MinFunc(vs, func(a, b View) int {
		return cmp.Or(cmp.Compare(a.Finding.Urgency, b.Finding.Urgency), rowOrder(a, b))
	})
}

// FixBlockJS is contract.ts FixBlock.
type FixBlockJS struct {
	Fix      fixJS          `json:"fix"`
	Software *softwareRefJS `json:"software"`
	Status   string         `json:"status"`
	Cause    string         `json:"cause"`
	Severity SeverityCounts `json:"severity"`
	Findings []cveRowJS     `json:"findings"`
	AIFound  int            `json:"ai_found"`
	// CommunityFound is the part of AIFound that rests on the shared research feed (CveRow.community).
	CommunityFound int `json:"community_found"`
	// ReadByAI is how many of its findings rest on affected versions read by AI (CveRow.verification.read_by_ai).
	ReadByAI int `json:"read_by_ai,omitempty"`
	// Older is how many of its findings are older CVEs with no evidence of exploitation (CveRow.older).
	Older int `json:"older"`
	// Rest is the part of the step its release is not known to fix (StepRest), LineChange that the release is on another release line.
	Rest       []restJS `json:"rest"`
	LineChange bool     `json:"line_change"`
	CauseRest  bool     `json:"cause_rest"` // Cause is part of Rest: the release does not fix the CVE that makes the block this urgent
	urgency    int
	top        rowRank // the rank of its first row (Cause)
}

// restJS is contract.ts StepRest: findings of a step its release is not known to fix, under their own fix (another release, no fixed
// release named, no fix yet, the upstream release of a distribution's package, a subscription's package), and how many the list selects.
type restJS struct {
	Fix      fixJS `json:"fix"`
	Findings int   `json:"findings"`
}

// stepParts reads, for the views vs of one device line listed under the step keyed step, which are its rest (their own block is
// another) and that rest by own block, the most findings first; each rest row's own fix is set on rows by rowRest.
func stepParts(vs []View, step string, blocks blockOf) (rest []restJS, own map[string]fixJS) {
	type part struct {
		fx fixJS
		n  int
	}
	parts := map[string]*part{}
	own = map[string]fixJS{}
	for _, v := range vs {
		key, fx := blocks.of(v.Finding)
		if key == step {
			continue
		}
		p := parts[key]
		if p == nil {
			p = &part{fx: fixOf(key, fx, productName(v.Finding, v.Line))}
			parts[key] = p
		}
		p.n++
		own[v.Finding.ID] = p.fx
	}
	rest = make([]restJS, 0, len(parts))
	for _, p := range parts {
		rest = append(rest, restJS{Fix: p.fx, Findings: p.n})
	}
	slices.SortFunc(rest, func(a, b restJS) int {
		return cmp.Or(cmp.Compare(b.Findings, a.Findings), cmp.Compare(a.Fix.Key, b.Fix.Key))
	})
	return rest, own
}

// causeRest says whether c, the finding that gives a step its status, is part of the step's rest: the step is listed as urgent as its most
// urgent finding (an exploited CVE with no fix yet is never buried under a lesser update), and its row then says that this CVE is not
// one its release fixes.
func causeRest(c View, step string, blocks blockOf) bool {
	k, _ := blocks.of(c.Finding)
	return k != step
}

// lineChange reports whether fx, the step's release, is on another release line than the version line runs, for a product with a
// version scheme (the scheme's line or variant differ: Junos OS 15.1R7.9 → 23.2R2-S7.7, ESXi 7.0 → 8.0). The device may not run that
// line (old hardware stays on the last line it supports), which the row says.
func lineChange(f Finding, line *Line, fx Fix) bool {
	if line == nil || line.Version == "" || fx.Version == "" || fixFamily(fx.Kind) != "release" {
		return false
	}
	sc := productScheme(productPart(f))
	if sc == nil {
		return false
	}
	a, okA := sc.Release(line.Version)
	b, okB := sc.Release(fx.Version)
	return okA && okB && (!slices.Equal(a.Line, b.Line) || a.Variant != b.Variant)
}

// block builds one fix block from its findings (one device, one line, its step), with the step's rest (blocks: each finding's own block).
func block(key string, fx Fix, vs []View, blocks blockOf) FixBlockJS {
	slices.SortFunc(vs, rowOrder)
	c := causeOf(vs)
	rest, own := stepParts(vs, key, blocks)
	b := FixBlockJS{Fix: fixOf(key, fx, productName(c.Finding, c.Line)), Software: softwareRef(c), Status: LayerCode(c.Finding.Urgency),
		Cause: c.Finding.CVE, Findings: make([]cveRowJS, 0, len(vs)), urgency: c.Finding.Urgency, top: c.rank, Rest: rest, LineChange: lineChange(c.Finding, c.Line, fx), CauseRest: causeRest(c, key, blocks)}
	if b.Software != nil && c.Line != nil {
		if v := c.Line.Version; v != "" { // the block names the version the line runs now, each CVE row its own
			b.Software.Version = &v
		}
	}
	for _, v := range vs {
		b.Severity.add(v)
		row := cveRow(v)
		if o, ok := own[v.Finding.ID]; ok {
			row.RestFix = &o
		}
		b.Findings = append(b.Findings, row)
		if foundByAI(v.Finding) {
			b.AIFound++
		}
		if foundByCommunity(v.Finding) {
			b.CommunityFound++
		}
		if v.Finding.ReadByAI() {
			b.ReadByAI++
		}
		if v.older {
			b.Older++
		}
	}
	return b
}

// DeviceCardJS is contract.ts DeviceCard.
type DeviceCardJS struct {
	Device   deviceRefJS   `json:"device"`
	Status   *DeviceStatus `json:"status"`
	Counts   StatusCounts  `json:"counts"`
	Findings int           `json:"findings"`
	CVEs     int           `json:"cves"`
	Blocks   []FixBlockJS  `json:"blocks"`
}

// DeviceCards is contract.ts DeviceCards.
type DeviceCards struct {
	Items    []DeviceCardJS `json:"items"`
	Total    int            `json:"total"`
	Findings int            `json:"findings"`
}

// deviceAgg is one device of By device before paging.
type deviceAgg struct {
	asset      string
	n, urgency int
}

// Inside one layer a device reachable from the Internet comes first (contract.ts Urgency.internet): a public target always is. The
// LAN's devices carry no such signal yet (UrgencySources.Devices is not wired), so they keep their order among themselves.
func reachable(asset string) bool { return isPublic(asset) }

// ByDevice is the By device list: one card per device with open findings that f selects, the most urgent first, then the most
// findings, then the name; inside, one block per fix.
func (s *Service) ByDevice(ctx context.Context, f ListFilter, p Page) (DeviceCards, error) {
	var out DeviceCards
	err := s.displayTx(ctx, func(ctx context.Context) error {
		var err error
		out, err = s.byDevice(ctx, f, p)
		return err
	})
	return out, err
}

func (s *Service) byDevice(ctx context.Context, f ListFilter, p Page) (DeviceCards, error) {
	f, err := s.withBand(ctx, f)
	if err != nil {
		return DeviceCards{}, err
	}
	gs, err := s.lineGroups(ctx, f)
	if err != nil {
		return DeviceCards{}, err
	}
	byAsset := map[string]*deviceAgg{}
	out := DeviceCards{Items: []DeviceCardJS{}}
	for _, g := range gs {
		if g.N == 0 {
			continue
		}
		d := byAsset[g.Asset]
		if d == nil {
			d = &deviceAgg{asset: g.Asset, urgency: g.Urgency}
			byAsset[g.Asset] = d
		}
		d.n += g.N
		d.urgency = min(d.urgency, g.Urgency)
		out.Findings += g.N
	}
	devs := make([]*deviceAgg, 0, len(byAsset))
	for _, d := range byAsset {
		devs = append(devs, d)
	}
	out.Total = len(devs)
	if len(devs) == 0 {
		return out, nil
	}
	names, err := s.assetsOf(ctx, keysOf(byAsset))
	if err != nil {
		return DeviceCards{}, fmt.Errorf("findings: reading devices: %w", err)
	}
	_, tops, err := s.topRanks(ctx, f, blocksOf(gs))
	if err != nil {
		return DeviceCards{}, err
	}
	slices.SortFunc(devs, func(a, b *deviceAgg) int {
		na, nb := shownName(names, a.asset), shownName(names, b.asset)
		return cmp.Or(cmp.Compare(a.urgency, b.urgency), boolFirst(reachable(a.asset), reachable(b.asset)), tops[a.asset].rank.compare(tops[b.asset].rank), cmp.Compare(b.n, a.n),
			cmp.Compare(strings.ToLower(na), strings.ToLower(nb)), cmp.Compare(a.asset, b.asset))
	})
	lo, hi := p.cut(len(devs))
	page := make([]string, 0, hi-lo)
	for _, d := range devs[lo:hi] {
		page = append(page, d.asset)
	}
	cards, err := s.deviceCards(ctx, f, page, blocksOf(gs))
	if err != nil {
		return DeviceCards{}, err
	}
	out.Items = cards
	return out, nil
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func shownName(m map[string]AssetView, id string) string {
	if a, ok := m[id]; ok {
		return shownAsset(a).Name
	}
	return id
}

// deviceCards builds the cards of these devices, in this order.
func (s *Service) deviceCards(ctx context.Context, f ListFilter, assets []string, blocks blockOf) ([]DeviceCardJS, error) {
	fs, err := s.listRows(ctx, f, assets)
	if err != nil {
		return nil, err
	}
	vs, err := s.listViews(ctx, fs)
	if err != nil {
		return nil, err
	}
	s.listFacts(ctx, vs)
	statuses, err := s.deviceStatuses(ctx, assets)
	if err != nil {
		return nil, err
	}
	type bk struct{ asset, software, key string }
	groups := map[bk][]View{}
	fixes := map[bk]Fix{}
	byAsset := map[string][]bk{}
	cves := map[string]map[string]bool{}
	counts := map[string]*StatusCounts{}
	found := map[string]int{}
	devices := map[string]AssetView{}
	for _, v := range vs {
		key, fx := blocks.step(v.Finding)
		k := bk{v.Finding.AssetID, v.Finding.SoftwareID, key}
		if _, ok := groups[k]; !ok {
			byAsset[k.asset] = append(byAsset[k.asset], k)
		}
		groups[k] = append(groups[k], v)
		fixes[k] = fx
		if cves[k.asset] == nil {
			cves[k.asset], counts[k.asset] = map[string]bool{}, &StatusCounts{}
		}
		cves[k.asset][v.Finding.CVE] = true
		counts[k.asset].add(v.Finding.Urgency, 1)
		found[k.asset]++
		devices[k.asset] = v.Device
	}
	out := make([]DeviceCardJS, 0, len(assets))
	for _, a := range assets {
		if counts[a] == nil { // no row of the filter on it any more: no card rather than an empty one
			continue
		}
		c := DeviceCardJS{Device: deviceRef(devices[a]), Status: statuses[a], Counts: *counts[a], Findings: found[a], CVEs: len(cves[a])}
		for _, k := range byAsset[a] {
			c.Blocks = append(c.Blocks, block(k.key, fixes[k], groups[k], blocks))
		}
		slices.SortFunc(c.Blocks, func(x, y FixBlockJS) int {
			return cmp.Or(cmp.Compare(x.urgency, y.urgency), x.top.compare(y.top), cmp.Compare(len(y.Findings), len(x.Findings)), cmp.Compare(x.Fix.Key, y.Fix.Key))
		})
		out = append(out, c)
	}
	var fxs []*fixJS
	var causes []string
	for i := range out {
		for j := range out[i].Blocks {
			fxs, causes = append(fxs, &out[i].Blocks[j].Fix), append(causes, out[i].Blocks[j].Cause)
		}
	}
	s.linkAdvisories(ctx, fxs, causes)
	s.markRansomware(ctx, out)
	return out, nil
}

// markRansomware marks each CVE row of the cards whose exploited-list entry says ransomware campaigns use it, a LAN device's or a public
// target's alike: the same fact the finding's page shows (KevInfo.Ransomware). Best-effort: without the list no row is marked.
func (s *Service) markRansomware(ctx context.Context, cards []DeviceCardJS) {
	want := map[string]bool{}
	for _, c := range cards {
		for _, b := range c.Blocks {
			for _, r := range b.Findings {
				want[r.CVE] = true
			}
		}
	}
	if len(want) == 0 {
		return
	}
	kev, err := s.cfg.Feeds.KevInfo(ctx, keys(want))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: the ransomware marks of the exploited list could not be read", "error", err)
		return
	}
	for i := range cards {
		for j := range cards[i].Blocks {
			for k := range cards[i].Blocks[j].Findings {
				r := &cards[i].Blocks[j].Findings[k]
				r.Ransomware = kev[r.CVE].Ransomware
			}
		}
	}
}

// noFix reports whether a fix names no release to install: the block says "No fix known yet" or "See the vendor advisory", and its link is the
// vendor's advisory.
func noFix(kind string) bool {
	return kind == string(FixNoneYet) || kind == string(FixUnknown) || kind == string(FixEndOfLife)
}

// linkAdvisories gives each fix with no release and no link the vendor's advisory of its cause CVE (fixes[i] is caused by causes[i]),
// as the exploited list links it: the same advisory the finding's page links. Best-effort: without the list a fix keeps no link.
func (s *Service) linkAdvisories(ctx context.Context, fixes []*fixJS, causes []string) {
	want := map[string]bool{}
	for i, fx := range fixes {
		if noFix(fx.Kind) && fx.URL == nil {
			want[causes[i]] = true
		}
	}
	if len(want) == 0 {
		return
	}
	kev, err := s.cfg.Feeds.KevInfo(ctx, keys(want))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: the advisories of fixes could not be read", "error", err)
		return
	}
	for i, fx := range fixes {
		if !noFix(fx.Kind) || fx.URL != nil {
			continue
		}
		if u := vendorLink(kev[causes[i]].Links); u != "" {
			fx.URL = &u
		}
	}
}

// vendorLink is the first of an exploited-list entry's links that is the vendor's page: not CISA's pages and not NVD's entry.
func vendorLink(links []string) string {
	for _, l := range links {
		u, err := url.Parse(strings.TrimSpace(l))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if h == "nvd.nist.gov" || h == "cisa.gov" || strings.HasSuffix(h, ".cisa.gov") {
			continue
		}
		return u.String()
	}
	return ""
}

// FixDeviceJS is contract.ts FixDevice.
type FixDeviceJS struct {
	Device   deviceRefJS    `json:"device"`
	Software *softwareRefJS `json:"software"`
	Status   string         `json:"status"`
	Severity SeverityCounts `json:"severity"`
	Findings int            `json:"findings"`
	// Rest is the part of the step on this device its release is not known to fix (StepRest), LineChange that the release is on
	// another release line than the device runs.
	Rest       []restJS `json:"rest"`
	LineChange bool     `json:"line_change"`
	urgency    int
}

// FixCardJS is contract.ts FixCard.
type FixCardJS struct {
	Fix       fixJS          `json:"fix"`
	Status    string         `json:"status"`
	Cause     string         `json:"cause"`
	CauseRest bool           `json:"cause_rest"` // Cause is part of a device's rest: the release does not fix the CVE that makes the card this urgent
	Devices   int            `json:"devices"`
	Findings  int            `json:"findings"`
	Severity  SeverityCounts `json:"severity"`
	AIFound   int            `json:"ai_found"`
	// CommunityFound is the part of AIFound that rests on the shared research feed (CveRow.community).
	CommunityFound int `json:"community_found"`
	// ReadByAI is how many of its findings rest on affected versions read by AI, on every device.
	ReadByAI int `json:"read_by_ai,omitempty"`
	// Older is how many of its findings are older CVEs with no evidence of exploitation (CveRow.older), on every device.
	Older int           `json:"older"`
	Items []FixDeviceJS `json:"items"`
}

// FixCards is contract.ts FixCards.
type FixCards struct {
	Items    []FixCardJS `json:"items"`
	Total    int         `json:"total"`
	Findings int         `json:"findings"`
}

// ByFix is the By fix list: one card per combined fix across devices, the most urgent first, then the most findings, then the key.
func (s *Service) ByFix(ctx context.Context, f ListFilter, p Page) (FixCards, error) {
	var out FixCards
	err := s.displayTx(ctx, func(ctx context.Context) error {
		var err error
		out, err = s.byFix(ctx, f, p)
		return err
	})
	return out, err
}

func (s *Service) byFix(ctx context.Context, f ListFilter, p Page) (FixCards, error) {
	f.Ignored = false // ignored devices are never in By fix
	f, err := s.withBand(ctx, f)
	if err != nil {
		return FixCards{}, err
	}
	gs, err := s.lineGroups(ctx, f)
	if err != nil {
		return FixCards{}, err
	}
	type agg struct {
		key        string
		n, urgency int
		assets     map[string]bool
		internet   bool // one of its devices with a finding at the card's layer is reachable from the Internet
	}
	byKey := map[string]*agg{}
	out := FixCards{Items: []FixCardJS{}}
	for _, g := range gs {
		if g.N == 0 {
			continue
		}
		a := byKey[g.Step]
		if a == nil {
			a = &agg{key: g.Step, urgency: g.Urgency, assets: map[string]bool{}}
			byKey[g.Step] = a
		}
		a.n += g.N
		a.assets[g.Asset] = true
		out.Findings += g.N
		if g.Urgency < a.urgency {
			a.internet = false
		}
		if g.Urgency <= a.urgency && reachable(g.Asset) {
			a.internet = true
		}
		a.urgency = min(a.urgency, g.Urgency)
	}
	aggs := make([]*agg, 0, len(byKey))
	for _, a := range byKey {
		aggs = append(aggs, a)
	}
	out.Total = len(aggs)
	blocks := blocksOf(gs)
	worst, err := s.stepSeverity(ctx, f, blocks)
	if err != nil {
		return FixCards{}, err
	}
	tops, _, err := s.topRanks(ctx, f, blocks)
	if err != nil {
		return FixCards{}, err
	}
	slices.SortFunc(aggs, func(a, b *agg) int {
		return cmp.Or(cmp.Compare(a.urgency, b.urgency), boolFirst(a.internet, b.internet), tops[a.key].rank.compare(tops[b.key].rank),
			cmp.Compare(worst[b.key], worst[a.key]), cmp.Compare(b.n, a.n),
			cmp.Compare(len(b.assets), len(a.assets)), cmp.Compare(a.key, b.key))
	})
	lo, hi := p.cut(len(aggs))
	if lo == hi {
		return out, nil
	}
	want, assets := map[string]bool{}, map[string]bool{}
	for _, a := range aggs[lo:hi] {
		want[a.key] = true
		for id := range a.assets {
			assets[id] = true
		}
	}
	fs, err := s.listRows(ctx, f, keys(assets))
	if err != nil {
		return FixCards{}, err
	}
	vs, err := s.views(ctx, fs)
	if err != nil {
		return FixCards{}, err
	}
	s.listFacts(ctx, vs)
	type dk struct{ asset, software string }
	per := map[string]map[dk][]View{}
	all := map[string][]View{}
	fixes := map[string]Fix{}
	for _, v := range vs {
		k, fx := blocks.step(v.Finding)
		if !want[k] {
			continue
		}
		fixes[k] = fx
		if per[k] == nil {
			per[k] = map[dk][]View{}
		}
		d := dk{v.Finding.AssetID, v.Finding.SoftwareID}
		per[k][d] = append(per[k][d], v)
		all[k] = append(all[k], v)
	}
	for _, a := range aggs[lo:hi] {
		vs := all[a.key]
		if len(vs) == 0 {
			continue
		}
		c := causeOf(vs)
		card := FixCardJS{Fix: fixOf(a.key, fixes[a.key], productName(c.Finding, c.Line)), Status: LayerCode(c.Finding.Urgency),
			Cause: c.Finding.CVE, CauseRest: causeRest(c, a.key, blocks), Devices: len(a.assets), Findings: len(vs)}
		for _, v := range vs {
			card.Severity.add(v)
			if foundByAI(v.Finding) {
				card.AIFound++
			}
			if foundByCommunity(v.Finding) {
				card.CommunityFound++
			}
			if v.Finding.ReadByAI() {
				card.ReadByAI++
			}
			if v.older {
				card.Older++
			}
		}
		for _, dvs := range per[a.key] {
			dc := causeOf(dvs)
			rest, _ := stepParts(dvs, a.key, blocks)
			d := FixDeviceJS{Device: deviceRef(dc.Device), Software: softwareRef(dc), Status: LayerCode(dc.Finding.Urgency), Findings: len(dvs), urgency: dc.Finding.Urgency,
				Rest: rest, LineChange: lineChange(dc.Finding, dc.Line, fixes[a.key])}
			if d.Software != nil && dc.Line != nil && dc.Line.Version != "" {
				v := dc.Line.Version
				d.Software.Version = &v
			}
			for _, v := range dvs {
				d.Severity.add(v)
			}
			card.Items = append(card.Items, d)
		}
		slices.SortFunc(card.Items, func(x, y FixDeviceJS) int {
			return cmp.Or(cmp.Compare(x.urgency, y.urgency), boolFirst(reachable(x.Device.ID), reachable(y.Device.ID)), cmp.Compare(y.Findings, x.Findings),
				cmp.Compare(strings.ToLower(x.Device.Name), strings.ToLower(y.Device.Name)), cmp.Compare(x.Device.ID, y.Device.ID))
		})
		out.Items = append(out.Items, card)
	}
	var fxs []*fixJS
	var causes []string
	for i := range out.Items {
		fxs, causes = append(fxs, &out.Items[i].Fix), append(causes, out.Items[i].Cause)
	}
	s.linkAdvisories(ctx, fxs, causes)
	return out, nil
}

// topRanks is, for the order of By fix and By device before their page is cut, the key of the top row (rankAt: its layer, then its EPSS
// and publication day) of the findings f selects under each step and on each device: the same key that orders the rows inside a
// block, so a card sorts by its top row. One read of the selected rows and one of the urgency's inputs; none without those inputs.
func (s *Service) topRanks(ctx context.Context, f ListFilter, blocks blockOf) (steps, devices map[string]rankAt, err error) {
	steps, devices = map[string]rankAt{}, map[string]rankAt{}
	if s.cfg.Urgency.Facts == nil {
		return steps, devices, nil
	}
	rows, args, status, sargs, err := s.where(ctx, StateOpen, f)
	if err != nil {
		return nil, nil, err
	}
	q := `SELECT DISTINCT asset_id, ifnull(software_id, ''), fix_key, cve, urgency FROM fnd_finding WHERE ` + rows
	all := slices.Clone(args)
	if status != "" {
		q += ` AND (` + status + `)`
		all = append(all, sargs...)
	}
	r, err := s.rd(ctx).QueryContext(ctx, q, all...)
	if err != nil {
		return nil, nil, fmt.Errorf("findings: reading the order of the lists: %w", err)
	}
	var got []Finding
	for r.Next() {
		var fd Finding
		if err := r.Scan(&fd.AssetID, &fd.SoftwareID, &fd.FixKey, &fd.CVE, &fd.Urgency); err != nil {
			_ = r.Close()
			return nil, nil, fmt.Errorf("findings: reading the order of the lists: %w", err)
		}
		got = append(got, fd)
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return nil, nil, fmt.Errorf("findings: reading the order of the lists: %w", err)
	}
	ps, err := s.public(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, u := range ps.open() {
		if ps.rowsSelect(f, u) && ps.statusSelects(f, u) {
			got = append(got, u.f)
		}
	}
	if len(got) == 0 {
		return steps, devices, nil
	}
	cves := make([]string, 0, len(got))
	for _, fd := range got {
		cves = append(cves, fd.CVE)
	}
	facts, err := s.cfg.Urgency.Facts(ctx, uniqueIDs(cves))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: the EPSS and publication days of the lists could not be read; the cards keep their layer's order", "error", err)
		return steps, devices, nil
	}
	better := func(m map[string]rankAt, k string, x rankAt) {
		if cur, ok := m[k]; !ok || x.compare(cur) < 0 {
			m[k] = x
		}
	}
	for _, fd := range got {
		x := rankAt{urgency: fd.Urgency, rank: rankOf(facts[fd.CVE])}
		k, _ := blocks.step(fd)
		better(steps, k, x)
		better(devices, fd.AssetID, x)
	}
	return steps, devices, nil
}

// stepSeverity is the worst severity band (4 critical … 0 none, -1 unscored) of the findings f selects under each step, for the
// order of By fix before its page is cut: the CVEs of the selected rows and one read of their scores (as openBySeverity).
func (s *Service) stepSeverity(ctx context.Context, f ListFilter, blocks blockOf) (map[string]int, error) {
	rows, args, status, sargs, err := s.where(ctx, StateOpen, f)
	if err != nil {
		return nil, err
	}
	q := `SELECT DISTINCT asset_id, ifnull(software_id, ''), fix_key, cve FROM fnd_finding WHERE ` + rows
	all := slices.Clone(args)
	if status != "" {
		q += ` AND (` + status + `)`
		all = append(all, sargs...)
	}
	r, err := s.rd(ctx).QueryContext(ctx, q, all...)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the severity of fix steps: %w", err)
	}
	type row struct{ step, cve string }
	var got []row
	cves := map[string]bool{}
	for r.Next() {
		var fd Finding
		var cve string
		if err := r.Scan(&fd.AssetID, &fd.SoftwareID, &fd.FixKey, &cve); err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("findings: reading the severity of fix steps: %w", err)
		}
		k, _ := blocks.step(fd)
		got = append(got, row{k, cve})
		cves[cve] = true
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return nil, fmt.Errorf("findings: reading the severity of fix steps: %w", err)
	}
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range ps.open() {
		if ps.rowsSelect(f, u) && ps.statusSelects(f, u) {
			k, _ := blocks.step(u.f)
			got = append(got, row{k, u.f.CVE})
			cves[u.f.CVE] = true
		}
	}
	out := map[string]int{}
	if len(cves) == 0 {
		return out, nil
	}
	scores, err := s.cfg.Feeds.CVSS(ctx, keys(cves))
	if err != nil {
		return nil, fmt.Errorf("findings: reading the severity of fix steps: %w", err)
	}
	for _, g := range got {
		band := -1
		if sc, ok := scores[g.cve]; ok && severityJS(&sc) != nil {
			band = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}[SeverityBand(sc)]
		}
		if b, ok := out[g.step]; !ok || band > b {
			out[g.step] = band
		}
	}
	return out, nil
}

// FixFindings are the open findings of one device listed under one fix on one software line ("" for the block on no line): its block
// in By device, or its row in By fix. What POST /findings/handle with a device and a fix acts on. Two lines of one product can share a
// fix key (no fix known yet, or the same release), so the line is part of the handle: handling Java 21's block never touches Java 8's.
func (s *Service) FixFindings(ctx context.Context, device, software, key string) ([]string, error) {
	var ids []string
	err := s.readTx(ctx, func(ctx context.Context) error {
		var err error
		ids, err = s.fixFindings(ctx, device, software, key)
		return err
	})
	return ids, err
}

func (s *Service) fixFindings(ctx context.Context, device, software, key string) ([]string, error) {
	gs, err := s.lineGroups(ctx, ListFilter{Device: device})
	if err != nil {
		return nil, err
	}
	ig, err := s.lineGroups(ctx, ListFilter{Device: device, Ignored: true}) // a device a person ignored is still handled from its tab
	if err != nil {
		return nil, err
	}
	gs = append(gs, ig...)
	if isPublic(device) { // a public target's findings are exposure's: their ids, read from the same groups
		ps, err := s.public(ctx)
		if err != nil {
			return nil, err
		}
		keys := map[string]bool{}
		for _, g := range gs {
			if g.Block == key && g.Software == software {
				keys[g.Key] = true
			}
		}
		var ids []string
		for _, u := range ps.open() {
			if u.f.AssetID == device && u.f.SoftwareID == software && keys[u.f.FixKey] {
				ids = append(ids, u.f.ID)
			}
		}
		return ids, nil
	}
	var conds []string
	var args []any
	for _, g := range gs {
		if g.Block == key && g.Software == software {
			conds = append(conds, `(ifnull(software_id, '') = ? AND fix_key = ?)`)
			args = append(args, g.Software, g.Key)
		}
	}
	if len(conds) == 0 {
		return nil, nil
	}
	fs, err := selectFindings(ctx, s.rd(ctx), `state = 'open' AND asset_id = ? AND (`+strings.Join(conds, " OR ")+`) ORDER BY id`,
		append([]any{device}, args...)...)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(fs))
	for i, f := range fs {
		ids[i] = f.ID
	}
	return ids, nil
}

// deviceStatuses is the status of these devices (every device with open findings or open questions when assets is nil), from one
// grouped read of the findings and one of the questions: DeviceStatusOf on each device's counts.
func (s *Service) deviceStatuses(ctx context.Context, assets []string) (map[string]*DeviceStatus, error) {
	counts, err := s.deviceCounts(ctx, assets)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*DeviceStatus, len(counts))
	for id, c := range counts {
		if st := DeviceStatusOf(*c); st != nil {
			out[id] = st
		}
	}
	return out, nil
}

// deviceCounts reads, per device, its open findings at each layer and its possible CVEs.
func (s *Service) deviceCounts(ctx context.Context, assets []string) (map[string]*DeviceCounts, error) {
	filter, args := "", []any{}
	if assets != nil {
		as, _ := json.Marshal(nonNilStrings(assets))
		filter, args = ` AND asset_id IN (SELECT value FROM json_each(?))`, []any{string(as)}
	}
	q := s.rd(ctx)
	out := map[string]*DeviceCounts{}
	get := func(id string) *DeviceCounts {
		c := out[id]
		if c == nil {
			c = &DeviceCounts{}
			out[id] = c
		}
		return c
	}
	r, err := q.QueryContext(ctx, `SELECT asset_id, urgency, count(*) FROM fnd_finding WHERE state = 'open'`+filter+` GROUP BY asset_id, urgency`, args...)
	if err != nil {
		return nil, fmt.Errorf("findings: counting device findings: %w", err)
	}
	for r.Next() {
		var id string
		var layer, n int
		if err := r.Scan(&id, &layer, &n); err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("findings: counting device findings: %w", err)
		}
		if layer >= UrgencyUnderAttack && layer <= UrgencyUpdate {
			get(id).Findings[layer] += n
		}
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return nil, fmt.Errorf("findings: counting device findings: %w", err)
	}
	if assets == nil || slices.ContainsFunc(assets, isPublic) { // a public target's open findings, as a device's
		ps, err := s.public(ctx)
		if err != nil {
			return nil, err
		}
		for _, u := range ps.open() {
			if assets == nil || slices.Contains(assets, u.f.AssetID) {
				get(u.f.AssetID).Findings[u.f.Urgency]++
			}
		}
	}
	// the possible CVEs (open questions about a CVE that no finding of the same line has, less the ones an advisory settled): the badge
	// counts them when nothing open is more urgent
	items, err := s.possibleItems(ctx, "")
	if err != nil {
		return nil, err
	}
	s.markOlderBuilds(ctx, items, s.ReadState(ctx))
	var only map[string]bool
	if assets != nil {
		only = make(map[string]bool, len(assets))
		for _, id := range assets {
			only[id] = true
		}
	}
	skipped, err := s.skippedLines(ctx, items)
	if err != nil {
		return nil, err
	}
	main, older, waiting := possibleByDevice(items, skipped)
	ended, err := s.supportEnded(ctx, items)
	if err != nil {
		return nil, err
	}
	for id, n := range endedByDevice(ended) {
		if only == nil || only[id] {
			get(id).SupportEnded += n
		}
	}
	for id, n := range waiting {
		if only == nil || only[id] {
			get(id).VersionWaiting += n
		}
	}
	for id, n := range main {
		if only == nil || only[id] {
			get(id).Possible += n
		}
	}
	for id, n := range older {
		if only == nil || only[id] {
			get(id).OlderBuild += n
		}
	}
	return out, nil
}

// deviceBadges is the badge of every device that has one, the check states of the devices a person added included (DeviceStatusOf's
// order), and those check states.
func (s *Service) deviceBadges(ctx context.Context, only []string) (map[string]*DeviceStatus, map[string]DeviceCheck, error) {
	counts, err := s.deviceCounts(ctx, only)
	if err != nil {
		return nil, nil, err
	}
	checks, err := s.deviceChecks(ctx, only)
	if err != nil {
		return nil, nil, err
	}
	for id, ck := range checks {
		c := counts[id]
		if c == nil {
			c = &DeviceCounts{}
			counts[id] = c
		}
		c.Checking = ck.State == CheckChecking || ck.State == CheckWaitingData
		c.CannotCheck = ck.State == CheckCannotCheck && !ck.Muted
		if ck.State == CheckCannotCheck { // nothing of it was matched: the waiting line is why (its check state), not an item beside it
			c.VersionWaiting = 0
		}
	}
	out := make(map[string]*DeviceStatus, len(counts))
	for id, c := range counts {
		if st := DeviceStatusOf(*c); st != nil {
			out[id] = st
		}
	}
	return out, checks, nil
}

// DeviceBadges is the badge and the check state of the devices in only (every device when nil) from one read of them: the Devices
// list asks for all, the device page for its own device. A device with no badge, or no check state, is absent.
func (s *Service) DeviceBadges(ctx context.Context, only []string) (map[string]DeviceStatus, map[string]DeviceCheck, error) {
	var m map[string]*DeviceStatus
	var checks map[string]DeviceCheck
	err := s.displayTx(ctx, func(ctx context.Context) (err error) {
		m, checks, err = s.deviceBadges(ctx, only)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	out := make(map[string]DeviceStatus, len(m))
	for id, st := range m {
		out[id] = *st
	}
	return out, checks, nil
}

// DeviceStatuses is the badge of every device that has one (open findings, or questions waiting for a person): what the Devices list,
// the device page and Home show. A device absent from the map has none.
func (s *Service) DeviceStatuses(ctx context.Context) (map[string]DeviceStatus, error) {
	var m map[string]*DeviceStatus
	err := s.displayTx(ctx, func(ctx context.Context) (err error) {
		m, _, err = s.deviceBadges(ctx, nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]DeviceStatus, len(m))
	for id, st := range m {
		out[id] = *st
	}
	return out, nil
}

// ExploitedFindings is how many open findings of the devices assets are exploited or under attack (layers 1 and 2), ignored devices
// included: the number a merge of those devices carries over, in the unit of the badge and the lists. Its rows are deviceCounts'
// (open, layers 1 and 2): keep the two conditions alike.
func (s *Service) ExploitedFindings(ctx context.Context, assets []string) (int, error) {
	ids, _ := json.Marshal(nonNilStrings(assets))
	var n int
	if err := s.rd(ctx).QueryRowContext(ctx, `SELECT count(*) FROM fnd_finding WHERE state = 'open' AND urgency BETWEEN ? AND ?
		AND asset_id IN (SELECT value FROM json_each(?))`, UrgencyUnderAttack, UrgencyExploited, string(ids)).Scan(&n); err != nil {
		return 0, fmt.Errorf("findings: counting exploited findings: %w", err)
	}
	return n, nil
}

// ListedFix is the fix an open finding is listed under in By device and By fix: its block's combined release (the lowest release of
// its product that clears every CVE of the block on its line), which can be newer than the finding's own stored fix ("Update to
// 9.0.2.0200: fixes 3 CVEs", not 9.0.2.0100 for one of them). A reader that lists fixes (the report's "Do these first" and "Still open") uses it, so it names the fix the
// Findings lists name.
type ListedFix struct {
	Key string // the block key, By fix's group
	Fix Fix
	// Step and StepFix are the step the finding is listed under in By device and Home: its device's one update of the software line
	// (assignSteps), the same release for every finding of the line. They differ from Key and Fix when the finding's own block is
	// the step's rest (the step's release is not known to fix it).
	Step    string
	StepFix Fix
}

// listedOf is the listed fix of f: its block and its step.
func (m blockOf) listedOf(f Finding) ListedFix {
	key, fx := m.of(f)
	step, sfx := m.step(f)
	return ListedFix{Key: clipBytes(key, 400), Fix: fx, Step: clipBytes(step, 400), StepFix: sfx}
}

// ListedFixes are the listed fixes of every open finding by its id (ignored devices left out, as in the lists), the public targets'
// open findings too with a read of the public issues in ctx (WithPublic).
func (s *Service) ListedFixes(ctx context.Context) (map[string]ListedFix, error) {
	out := map[string]ListedFix{}
	err := s.displayTx(ctx, func(ctx context.Context) error {
		gs, err := s.lineGroups(ctx, ListFilter{})
		if err != nil {
			return err
		}
		rows, args, _, _, err := s.where(ctx, StateOpen, ListFilter{})
		if err != nil {
			return err
		}
		fs, err := selectFindings(ctx, s.rd(ctx), rows+` ORDER BY id`, args...)
		if err != nil {
			return err
		}
		ps, err := s.public(ctx) // the public targets' open findings of ctx's read (WithPublic), in the blocks lineGroups combined
		if err != nil {
			return err
		}
		for _, u := range ps.open() {
			fs = append(fs, u.f)
		}
		blocks := blocksOf(gs)
		for _, f := range fs {
			out[f.ID] = blocks.listedOf(f)
		}
		return nil
	})
	return out, err
}

// ListedFix is the listed fix of one open finding (its block's release, as By device and By fix name it), read from its device's
// groups only, so the finding's own page can name the release the lists name; ok is false for a finding that is not open or is on a
// device a person ignored.
func (s *Service) ListedFix(ctx context.Context, id string) (lf ListedFix, ok bool, err error) {
	err = s.displayTx(ctx, func(ctx context.Context) error {
		fs, err := selectFindings(ctx, s.rd(ctx), `id = ? AND state = 'open'`, id)
		if err != nil || len(fs) == 0 {
			return err
		}
		f := fs[0]
		gs, err := s.lineGroups(ctx, ListFilter{Device: f.AssetID})
		if err != nil {
			return err
		}
		m := blocksOf(gs)
		if _, in := m[[3]string{f.AssetID, f.SoftwareID, f.FixKey}]; !in { // an ignored device: no list names it
			return nil
		}
		lf, ok = m.listedOf(f), true
		return nil
	})
	return lf, ok, err
}

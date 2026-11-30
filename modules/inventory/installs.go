package inventory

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

	"github.com/knt048/vedette/core/lifecycle"
	"github.com/knt048/vedette/core/observe"
)

// One software line per installation (INV-54).
//
// A line is one installation of a product and release train on a device: two builds of one product and train (the distribution's own
// package and a vendor repository's, a package and a copy installed outside any package) are two lines, each with its own readings,
// findings, history and fix. inv_software.install holds which installation a line is (installOf); the version is never part of it, so
// an upgrade keeps the line, its id and its findings.
//
// Every place that looks a line up by device, product and train goes through one rule (lineOf, pickLine):
//  0. in an agent's list, a build keeps its line by what it is, not by its release: an item goes to the line where the same source's
//     stored reading of the same build sits (buildKey: the package or program it names; a package manager installs one version of one
//     package name at a time), whatever its installation ('' included: a package whose origin is no longer stated, an old agent, a
//     hand-installed .deb), while no item of another installation of the same list took that line;
//  1. the line of the same product and train with the reading's installation;
//  2. a reading whose installation is not known (a scan, a sensor, a person's entry, an agent that does not say who built its
//     packages) joins the line whose effective version or package release is the reading's, else the oldest present line, else the
//     oldest line. In an agent's list it joins only a line no item of another installation took, else a line of no installation, else
//     a new one (two items of one list are two installations), and it is placed before a known newcomer (placeOrder);
//  3. an agent's reading of a known installation claims a free line: one no other item of the same write landed on, whose other
//     readings (those the write does not replace) are of no other known installation. A single build whose key changes (another
//     mirror, an agent that stops saying who built it) so keeps its line: a line is made only when two builds are read at the same time;
//  4. else a new line, with the history row "split" when the write's source read the build on another line before.
// A person's entry never claims or makes an installation.
//
// Lines stored before (two builds on one line, the second a reading with its release as instance, installInstance) are settled by
// splitInstalls, over the stored readings and their pkg_meta: at start (splitStoredInstalls, idempotent) and before an agent's list
// lands, for the lines its source reads (splitBefore). The group holding the line's installation, else the effective reading, keeps the
// line's id; every other installation moves to its own line with its readings and what they keep, and the lifecycle's LineSplit lets
// findings move the findings of the build that moved.

// Installation keys (installOf): the distribution's own build, a program read outside any package. A vendor's build is "repo:<host>",
// "vendor:<name>" or installVendor. A package whose builder is not stated is "package:<source package>" (installPackage).
const (
	installDistro   = "distro"
	installUpstream = "upstream"
	installVendor   = "vendor"
	installPackage  = "package:"
	maxInstall      = 120
)

// installOf is the installation a reading is of, from what the reading stores: its source, whether it was read from a package
// database, its source package and who built the package (pkg_meta). Only an agent tells installations apart; any other reading is ""
// (not known: it attaches by version, pickLine rule 2). A dist-upgrade does not change "distro" (one device runs one distribution), and
// the version is never part of the key.
//
// An agent's package whose builder is not stated is the installation of its source package ("package:openjdk-17"). Who built a deb
// is known only from the apt archive that holds its version, which osquery's deb_packages does not read, so on such an agent a
// distribution's package and a vendor repository's (openjdk-17 and temurin-17-jre) say nothing of who built them. They are still two
// installations: a package manager installs one version of one package name at a time, and the binaries of one source are joined
// into one item (agent-intake mapPackages). A source package says nothing of who built it either: a vendor's rebuild under the
// distribution's name replaces the distribution's package, so it is one installation, as it is on the machine. A package whose
// source is not kept (a release no package database row stated well) is "".
func installOf(source string, packaged bool, pkgSource, meta string) string {
	if !agentSource(source) {
		return ""
	}
	if !packaged {
		return installUpstream
	}
	m := metaOf(meta)
	switch m.Origin {
	case observe.OriginDistribution:
		return installDistro
	case observe.OriginVendor:
		if m.Repo != "" {
			return clip("repo:"+m.Repo, maxInstall)
		}
		if who := cmp.Or(m.Maint, strings.ToLower(m.Vendor), m.Home); who != "" {
			return clip("vendor:"+who, maxInstall)
		}
		return installVendor
	}
	if pkgSource != "" {
		return clip(installPackage+pkgSource, maxInstall)
	}
	return ""
}

// settlePackages settles the source-package installations of an agent's list ("package:<source>", installOf) before it is placed:
//   - packages of one product and train at one version are one installation, the smallest key: one product's binaries built from two
//     sources of the distribution at one release (grub2 and grub2-unsigned), which the agent's mapper already sends as one item;
//   - a packaged item whose source package is not kept ("": a row whose release the package database did not state well) is the
//     one package of its product and train the list names: one of that package's binaries. Beside two such packages, or beside a
//     build whose builder is stated, it stays "" (pickLine rule 2).
func settlePackages(list []listed) {
	type group struct{ key, line, version string }
	same := map[group]string{}
	for _, l := range list {
		if strings.HasPrefix(l.id.install, installPackage) {
			g := group{l.id.productKey, l.id.line, l.reading.Version}
			if k, ok := same[g]; !ok || l.id.install < k {
				same[g] = l.id.install
			}
		}
	}
	keys := map[group]map[string]bool{}
	for i, l := range list {
		if strings.HasPrefix(l.id.install, installPackage) {
			list[i].id.install = same[group{l.id.productKey, l.id.line, l.reading.Version}]
		}
		if k := list[i].id.install; k != "" {
			g := group{l.id.productKey, l.id.line, ""}
			if keys[g] == nil {
				keys[g] = map[string]bool{}
			}
			keys[g][k] = true
		}
	}
	for i, l := range list {
		if l.id.install != "" || !l.reading.Packaged || !agentSource(l.reading.Source) {
			continue
		}
		if ks := keys[group{l.id.productKey, l.id.line, ""}]; len(ks) == 1 {
			if k := slices.Collect(maps.Keys(ks))[0]; strings.HasPrefix(k, installPackage) {
				list[i].id.install = k
			}
		}
	}
}

// settleKeys settles the installations of one line's readings: keys[i] is the installation of the reading of source package
// pkgSources[i] at version versions[i].
//   - A source package whose builder another reading of the line states is that builder's installation, whatever the release each
//     read: a device installs one version of one package name, whoever reads it. The box's own list reads the apt archive and osquery
//     on the box does not, so the two name one package `distro` and `package:<source>`.
//   - Source packages of one version are one installation, the smallest key (settlePackages).
func settleKeys(keys, pkgSources, versions []string) {
	builder := map[string]string{}
	for i, k := range keys {
		if pkgSources[i] != "" && stated(k) {
			if have, ok := builder[pkgSources[i]]; !ok || k < have {
				builder[pkgSources[i]] = k
			}
		}
	}
	least := map[string]string{}
	for i, k := range keys {
		if !strings.HasPrefix(k, installPackage) {
			continue
		}
		if b, ok := builder[pkgSources[i]]; ok {
			keys[i] = b
			continue
		}
		if have, ok := least[versions[i]]; !ok || k < have {
			least[versions[i]] = k
		}
	}
	for i, k := range keys {
		if strings.HasPrefix(k, installPackage) {
			keys[i] = least[versions[i]]
		}
	}
}

// stated says whether installation key k names who built the build (distro, repo:, vendor), not only its source package.
func stated(k string) bool {
	return k != "" && k != installUpstream && !strings.HasPrefix(k, installPackage)
}

// weaker says whether installation key k says less than a line's key have: a source package ("package:x") against who built the
// build (distro, repo:, vendor). A build whose builder is no longer stated (its version left the apt lists, a hand-installed upgrade)
// keeps the line's key; a stated builder replaces a source package.
func weaker(k, have string) bool {
	return strings.HasPrefix(k, installPackage) && stated(have)
}

// installOfLine is the installation of line id among cands, "" when it is not one of them.
func installOfLine(cands []lineCand, id string) string {
	if i := slices.IndexFunc(cands, func(c lineCand) bool { return c.id == id }); i >= 0 {
		return cands[i].install
	}
	return ""
}

// installKind is the kind of an installation key ("repo" of "repo:pkg.acme.example"): a free line of the same kind is the better
// claim when a key changes (pickLine rule 3).
func installKind(k string) string {
	kind, _, _ := strings.Cut(k, ":")
	return kind
}

// lineCand is a stored line of a device's product and train as the line choice reads it.
type lineCand struct {
	id, install, version, pkgVersion, state, firstSeen string
}

// linesOf reads a device's lines of one product and train, oldest first.
func linesOf(ctx context.Context, q querier, assetID, productKey, train string) ([]lineCand, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, install, ifnull(version, ''), ifnull(pkg_version, ''), state, first_seen FROM inv_software
		WHERE asset_id = ? AND product_key = ? AND line = ? ORDER BY first_seen, id`, assetID, productKey, train)
	if err != nil {
		return nil, fmt.Errorf("inventory: read software line: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []lineCand
	for rows.Next() {
		var c lineCand
		if err := rows.Scan(&c.id, &c.install, &c.version, &c.pkgVersion, &c.state, &c.firstSeen); err != nil {
			return nil, fmt.Errorf("inventory: read software line: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// sameRelease says whether a reading reads a line's effective version or package release.
func (c lineCand) sameRelease(r Reading) bool {
	return r.Version != "" && r.Version == c.version || r.PkgVersion != "" && r.PkgVersion == c.pkgVersion
}

// pickLine is the line choice (the rules at the top of this file) over a device's lines of the reading's product and train, oldest
// first: the line the reading of installation k goes to, "" for a new line, and claim when the line takes k as its installation.
// free says whether a line may take k (rule 3); it is asked only when k is known and no line has it. avail, when set, is the lines a
// reading of no known installation may join (rule 2; nil: every line).
func pickLine(cands []lineCand, k string, r Reading, free, avail func(lineCand) bool) (id string, claim bool) {
	if k != "" {
		if i := slices.IndexFunc(cands, func(c lineCand) bool { return c.install == k }); i >= 0 {
			return cands[i].id, false
		}
	}
	keep := avail
	if k != "" {
		keep = free
	}
	pool := cands
	if keep != nil {
		pool = nil
		for _, c := range cands {
			if keep(c) {
				pool = append(pool, c)
			}
		}
	}
	if len(pool) == 0 {
		return "", false
	}
	score := func(c lineCand) int {
		n := 0
		if c.sameRelease(r) {
			n += 4
		}
		if k != "" && c.install != "" && installKind(c.install) == installKind(k) {
			n += 2
		}
		if c.state == statePresent {
			n++
		}
		return n
	}
	best := pool[0]
	for _, c := range pool[1:] {
		if score(c) > score(best) { // pool is oldest first: of equals the oldest stays
			best = c
		}
	}
	return best.id, k != ""
}

// placing is what one write of a list knows while it places the list's readings (nil for a write of one reading).
type placing struct {
	// agent: the list is an agent's, whose items are installations (a package, a program); a scan's items are not, and take their line
	// by release alone
	agent    bool
	takenBy  map[string]map[string]bool               // line -> the installations of the items of this write that landed on it
	replaces func(source, instance, addr string) bool // stored readings this write replaces (they do not hold a line)
	// home is the line the item being placed was read on before (its build: the same source's stored reading of the same package or
	// program, buildKey), "" when none or when that cannot be told
	home string
	// before says on which of lines the write's source read reading r's release before it (a build stored on another build's line)
	before func(r Reading, lines []string) []string
	split  map[string]splitFrom // lines this write made for a build read before on another line
}

// splitFrom is a line a write split off: the reading placed there, its installation and the lines the build was read on before.
type splitFrom struct {
	reading Reading
	install string
	from    []string
}

func newPlacing(agent bool, replaces func(source, instance, addr string) bool, before func(r Reading, lines []string) []string) *placing {
	return &placing{agent: agent, takenBy: map[string]map[string]bool{}, replaces: replaces, before: before, split: map[string]splitFrom{}}
}

// take records that an item of installation k landed on line id.
func (pl *placing) take(id, k string) {
	if pl == nil {
		return
	}
	if pl.takenBy[id] == nil {
		pl.takenBy[id] = map[string]bool{}
	}
	pl.takenBy[id][k] = true
}

// open says whether an item of installation k may land on line id beside the items of this write already there: none, or only items
// of the same installation.
func (pl *placing) open(id, k string) bool {
	if pl == nil {
		return true
	}
	for t := range pl.takenBy[id] {
		if t != k {
			return false
		}
	}
	return true
}

// freeFor is pickLine's free for reading r of installation k: no item of this write landed on the line, and every reading on it the
// write does not replace is of installation k, of none known, or of r's source package with no builder stated (osquery's reading of
// the package the box's list states the builder of: one installation, settleKeys). It reads the readings of the candidate lines once.
func freeFor(ctx context.Context, tx *sql.Tx, cands []lineCand, k string, r Reading, pl *placing) (func(lineCand) bool, error) {
	held, err := installsOn(ctx, tx, candIDs(cands), pl)
	if err != nil {
		return nil, err
	}
	return func(c lineCand) bool {
		if pl != nil && len(pl.takenBy[c.id]) > 0 {
			return false
		}
		return !slices.ContainsFunc(held[c.id], func(h heldInstall) bool {
			sameSource := stated(k) && r.PkgSource != "" && h.install == installPackage+r.PkgSource
			return h.install != "" && h.install != k && !sameSource
		})
	}, nil
}

// builderLine is the line among cands whose readings state who built r's source package (the box's list beside osquery on the box),
// with that installation; "" when none does or r keeps no source package. The write's own readings it replaces do not count.
func builderLine(ctx context.Context, tx *sql.Tx, cands []lineCand, r Reading, pl *placing) (line, k string, err error) {
	if r.PkgSource == "" {
		return "", "", nil
	}
	held, err := installsOn(ctx, tx, candIDs(cands), pl)
	if err != nil {
		return "", "", err
	}
	for _, c := range cands { // oldest first
		if slices.ContainsFunc(held[c.id], func(h heldInstall) bool { return stated(h.install) && h.pkgSource == r.PkgSource }) {
			for _, h := range held[c.id] {
				if stated(h.install) && h.pkgSource == r.PkgSource {
					return c.id, h.install, nil
				}
			}
		}
	}
	return "", "", nil
}

func candIDs(cands []lineCand) []string {
	ids := make([]string, len(cands))
	for i, c := range cands {
		ids[i] = c.id
	}
	return ids
}

// buildKey is what identifies one installation of an agent's list across its lists: the package or program the item names (its
// vendor and product names, the source package, whether it is a package) and its instance. A package manager installs one version of
// one package name at a time, so two builds of one product read at once differ here; "" when the reading keeps no item.
func buildKey(packaged bool, pkgSource string, ev itemEvidence) string {
	if !ev.ok {
		return ""
	}
	return fmt.Sprint(packaged, "\x00", pkgSource, "\x00", strings.ToLower(ev.vendor), "\x00", strings.ToLower(ev.product), "\x00", ev.instance)
}

// heldInstall is a stored reading's installation (settled over its line, settleKeys) and source package.
type heldInstall struct{ install, pkgSource string }

// installsOn is the installation of every reading on lines, line by line, but those pl's write replaces.
func installsOn(ctx context.Context, tx *sql.Tx, lines []string, pl *placing) (map[string][]heldInstall, error) {
	list, err := json.Marshal(lines)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.software_id, r.source, r.instance, r.addr_id, r.packaged, ifnull(r.pkg_source, ''), ifnull(r.pkg_meta, ''), ifnull(r.version, '') FROM inv_software_reading r
		WHERE r.software_id IN (SELECT value FROM json_each(?))`, string(list))
	if err != nil {
		return nil, fmt.Errorf("inventory: read software readings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	keys, sources, versions := map[string][]string{}, map[string][]string{}, map[string][]string{}
	for rows.Next() {
		var line, source, inst, addr, pkgSource, meta, version string
		var packaged bool
		if err := rows.Scan(&line, &source, &inst, &addr, &packaged, &pkgSource, &meta, &version); err != nil {
			return nil, fmt.Errorf("inventory: read software readings: %w", err)
		}
		if pl != nil && pl.replaces != nil && pl.replaces(source, inst, addr) {
			continue
		}
		keys[line] = append(keys[line], installOf(source, packaged, pkgSource, meta))
		sources[line] = append(sources[line], pkgSource)
		versions[line] = append(versions[line], version)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string][]heldInstall{}
	for line, ks := range keys {
		settleKeys(ks, sources[line], versions[line])
		for i, k := range ks {
			out[line] = append(out[line], heldInstall{install: k, pkgSource: sources[line][i]})
		}
	}
	return out, nil
}

// splitStoredInstalls gives every installation the stored readings tell apart its own line (splitInstalls), device by device: lines
// stored before a line was one installation hold a second build as a reading with its release as instance. A device is read without
// the write lock and written only when one of its lines changes, so a second run changes nothing. Each changed device is announced as
// on a source's read (inventory.software.changed and the match events). A device that fails is logged and skipped.
func (s *Service) splitStoredInstalls(ctx context.Context) error {
	ids, err := devicesToSplit(ctx, s.db.Reader())
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		lines, err := installLines(ctx, s.db.Reader(), id, nil)
		if err != nil {
			s.log.ErrorContext(ctx, "inventory: a device's software installations could not be read", "asset", id, "error", err)
			continue
		}
		if !slices.ContainsFunc(lines, func(l installLine) bool { return l.plan(takenIn(lines, l)).changes() }) {
			continue // most devices: read, nothing to write
		}
		err = s.write(ctx, func(tx *sql.Tx, o *outbox) error {
			before, err := deviceKeys(ctx, tx, id)
			if err != nil {
				return err
			}
			now := s.now()
			touched, err := s.splitInstalls(ctx, tx, id, nil)
			if err != nil || len(touched) == 0 {
				return err
			}
			for _, l := range touched {
				if _, err := s.settleLine(ctx, tx, l, now, nil); err != nil {
					return err
				}
			}
			if err := s.auditTx(ctx, tx, systemActor, "inventory.software_sync", deviceName(ctx, tx, id),
				fmt.Sprintf("installations told apart: %d software lines", len(touched))); err != nil {
				return err
			}
			return s.announceSoftware(ctx, tx, o, id, before, true)
		})
		if err != nil {
			s.log.ErrorContext(ctx, "inventory: a device's software installations could not be told apart", "asset", id, "error", err)
		}
	}
	return nil
}

// devicesToSplit lists the devices with a line splitInstalls may change: a line without an installation that holds an agent's reading of
// a known one, or a line with two or more agent readings.
func devicesToSplit(ctx context.Context, q querier) ([]string, error) {
	agents, err := json.Marshal(agentSources)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT s.asset_id FROM inv_software s JOIN inv_software_reading r ON r.software_id = s.id
		WHERE r.source IN (SELECT value FROM json_each(?1)) AND (s.install = '' AND (r.packaged = 0 OR r.pkg_meta IS NOT NULL OR r.pkg_source IS NOT NULL)
			OR EXISTS (SELECT 1 FROM inv_software_reading g WHERE g.software_id = s.id AND g.source IN (SELECT value FROM json_each(?1))
				AND (g.source, g.instance, g.addr_id) <> (r.source, r.instance, r.addr_id)))
		ORDER BY s.asset_id`, string(agents))
	if err != nil {
		return nil, fmt.Errorf("inventory: list devices to split: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("inventory: list devices to split: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// installLine is a stored line with its readings, as splitInstalls reads it.
type installLine struct {
	id, key, train, install, state, marked, version, pkgVersion, vendor, product, firstSeen string
	readings                                                                                []installReading
}

type installReading struct {
	r       Reading
	ev      itemEvidence
	install string
}

// installLines reads a device's lines (only ids when set) with their readings and what they keep.
func installLines(ctx context.Context, q querier, assetID string, ids []string) ([]installLine, error) {
	only, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	all := ids == nil
	rows, err := q.QueryContext(ctx, `SELECT id, product_key, line, install, state, ifnull(not_installed_at, ''), ifnull(version, ''), ifnull(pkg_version, ''),
		vendor, product, first_seen FROM inv_software WHERE asset_id = ?1 AND (?2 OR id IN (SELECT value FROM json_each(?3))) ORDER BY id`, assetID, all, string(only))
	if err != nil {
		return nil, fmt.Errorf("inventory: read software lines: %w", err)
	}
	var lines []installLine
	at := map[string]int{}
	for rows.Next() {
		var l installLine
		if err := rows.Scan(&l.id, &l.key, &l.train, &l.install, &l.state, &l.marked, &l.version, &l.pkgVersion, &l.vendor, &l.product, &l.firstSeen); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read software lines: %w", err)
		}
		at[l.id] = len(lines)
		lines = append(lines, l)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read software lines: %w", err)
	}
	rows, err = q.QueryContext(ctx, `SELECT `+readingCols+`, r.software_id, ifnull(r.pkg_meta, ''), `+evidenceCols+` FROM inv_software_reading r JOIN inv_software w ON w.id = r.software_id
		WHERE w.asset_id = ?1 AND (?2 OR w.id IN (SELECT value FROM json_each(?3))) ORDER BY r.software_id, r.source, r.instance, r.addr_id`, assetID, all, string(only))
	if err != nil {
		return nil, fmt.Errorf("inventory: read software readings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var line, meta string // pkg_meta apart from the item: a reading that keeps no item may still say who built it
		evDst, ev := evidenceDest()
		r, err := scanReading(rows, append([]any{&line, &meta}, evDst...)...)
		if err != nil {
			return nil, fmt.Errorf("inventory: read software readings: %w", err)
		}
		if i, ok := at[line]; ok {
			lines[i].readings = append(lines[i].readings, installReading{r: r, ev: ev(), install: installOf(r.Source, r.Packaged, r.PkgSource, meta)})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, l := range lines {
		keys, sources, versions := make([]string, len(l.readings)), make([]string, len(l.readings)), make([]string, len(l.readings))
		for j, hr := range l.readings {
			keys[j], sources[j], versions[j] = hr.install, hr.r.PkgSource, hr.r.Version
		}
		settleKeys(keys, sources, versions)
		for j := range l.readings {
			l.readings[j].install = keys[j]
		}
	}
	return lines, nil
}

// splitPlan is what splitInstalls does to one line: the installation it takes ("" leaves it), and the readings of each other
// installation, which move to that installation's line.
type splitPlan struct {
	install string
	moves   map[string][]installReading
}

func (p splitPlan) changes() bool { return p.install != "" || len(p.moves) > 0 }

// takenIn is plan's taken for line l over the device's lines: another line of l's product and train has installation k.
func takenIn(lines []installLine, l installLine) func(k string) bool {
	return func(k string) bool {
		return slices.ContainsFunc(lines, func(o installLine) bool {
			return o.id != l.id && o.key == l.key && o.train == l.train && o.install == k
		})
	}
}

// plan is what splitInstalls does to line l. taken says another line of its product and train has installation k: that installation
// goes there, and the line does not take it.
func (l installLine) plan(taken func(k string) bool) splitPlan {
	groups := map[string][]installReading{}
	for _, hr := range l.readings {
		if hr.install != "" {
			groups[hr.install] = append(groups[hr.install], hr)
		}
	}
	switch len(groups) {
	case 0:
		return splitPlan{}
	case 1:
		k := slices.Collect(maps.Keys(groups))[0]
		switch {
		case l.install != "":
			return splitPlan{}
		case taken(k): // a line of no installation holds readings of one another line is: they go to it
			return splitPlan{moves: groups}
		}
		return splitPlan{install: k}
	}
	keep := l.keeper(groups)
	p := splitPlan{moves: map[string][]installReading{}}
	switch {
	case l.install == keep:
	case !taken(keep):
		p.install = keep
	case l.install == "": // the keeper's installation has a line already: every known installation goes to its own
		p.moves[keep] = groups[keep]
	}
	for k, g := range groups {
		if k != keep {
			p.moves[k] = g
		}
	}
	return p
}

// keeper is the installation that keeps line l's id when its readings are of several: the line's own, else the effective reading's,
// else the one whose release the line shows, else the one read first.
func (l installLine) keeper(groups map[string][]installReading) string {
	if _, ok := groups[l.install]; ok && l.install != "" {
		return l.install
	}
	rs := make([]Reading, len(l.readings))
	for i, hr := range l.readings {
		rs[i] = hr.r
	}
	eff := Resolve(LineState{State: l.state, NotInstalledAt: l.marked}, rs).Effective
	for _, hr := range l.readings {
		if hr.install != "" && hr.r.Source == eff.Source && hr.r.Instance == eff.Instance && hr.r.Addr == eff.Addr {
			return hr.install
		}
	}
	shown := lineCand{version: l.version, pkgVersion: l.pkgVersion}
	keys := slices.Sorted(maps.Keys(groups))
	for _, k := range keys {
		if slices.ContainsFunc(groups[k], func(hr installReading) bool { return shown.sameRelease(hr.r) }) {
			return k
		}
	}
	first := keys[0]
	for _, k := range keys[1:] {
		if oldest(groups[k]) < oldest(groups[first]) {
			first = k
		}
	}
	return first
}

func oldest(g []installReading) string {
	out := g[0].r.FirstSeen
	for _, hr := range g[1:] {
		out = min(out, hr.r.FirstSeen)
	}
	return out
}

// splitInstalls settles the installations of a device's lines (only ids when set) over their stored readings (the rules at the top of
// this file): a line whose readings are of one installation takes it; of a line whose readings are of several, every installation but
// the keeper's moves with its readings (and what they keep) to the line of the same product, train and installation, made when there is
// none (history "split"), and the lifecycle's LineSplit names the releases that left the line. A reading takes back the instance its
// source sent when no other reading of its line holds it (the release that told two builds apart on one line). It returns every
// line whose readings changed, for the caller to settle (a line that only takes its installation is not one).
func (s *Service) splitInstalls(ctx context.Context, tx *sql.Tx, assetID string, ids []string) ([]string, error) {
	if ids != nil && len(ids) == 0 {
		return nil, nil
	}
	lines, err := installLines(ctx, tx, assetID, ids)
	if err != nil {
		return nil, err
	}
	touched := map[string]bool{}
	for _, l := range lines {
		var cands []lineCand
		read := false
		var readErr error
		p := l.plan(func(k string) bool {
			if !read {
				read = true
				cands, readErr = linesOf(ctx, tx, assetID, l.key, l.train)
			}
			return slices.ContainsFunc(cands, func(c lineCand) bool { return c.id != l.id && c.install == k })
		})
		if readErr != nil {
			return nil, readErr
		}
		if !p.changes() {
			continue
		}
		if p.install != "" { // naming the installation moves no reading: nothing to settle or announce
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET install = ? WHERE id = ?`, p.install, l.id); err != nil {
				return nil, fmt.Errorf("inventory: name a software line's installation: %w", err)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(p.moves)) {
			into, err := s.moveInstall(ctx, tx, assetID, l, k, p.moves[k])
			if err != nil {
				return nil, err
			}
			touched[l.id], touched[into] = true, true
		}
		if len(p.moves) > 0 {
			if err := restoreInstances(ctx, tx, l.id); err != nil {
				return nil, err
			}
		}
	}
	return slices.Sorted(maps.Keys(touched)), nil
}

// moveInstall moves the readings g of installation k from line l to the line of l's product and train with installation k (made when
// there is none, history "split"), keeping their first-seen time and what they keep; of two readings of one source, instance and
// address there the newer stays. The lifecycle's LineSplit names the releases that left l. It returns the line they went to.
func (s *Service) moveInstall(ctx context.Context, tx *sql.Tx, assetID string, l installLine, k string, g []installReading) (string, error) {
	cands, err := linesOf(ctx, tx, assetID, l.key, l.train)
	if err != nil {
		return "", err
	}
	into := ""
	if i := slices.IndexFunc(cands, func(c lineCand) bool { return c.install == k && c.id != l.id }); i >= 0 {
		into = cands[i].id
	} else {
		first := g[0].r
		for _, hr := range g[1:] {
			first.FirstSeen = min(first.FirstSeen, hr.r.FirstSeen)
		}
		id := lineIdentity{productKey: l.key, line: l.train, install: k, vendor: l.vendor, product: l.product}
		if into, err = insertLine(ctx, tx, assetID, id, first, "split", first.FirstSeen); err != nil {
			return "", err
		}
	}
	var moved []lifecycle.LineBuild
	for _, hr := range g {
		r := hr.r
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_software_reading WHERE software_id = ?1 AND source = ?2 AND instance = ?3 AND addr_id = ?4
			AND seen_at <= ?5`, into, r.Source, r.Instance, r.Addr, r.SeenAt); err != nil {
			return "", fmt.Errorf("inventory: move a software reading: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE OR IGNORE inv_software_reading SET software_id = ?1 WHERE software_id = ?2 AND source = ?3 AND instance = ?4 AND addr_id = ?5`,
			into, l.id, r.Source, r.Instance, r.Addr); err != nil {
			return "", fmt.Errorf("inventory: move a software reading: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_software_reading WHERE software_id = ?1 AND source = ?2 AND instance = ?3 AND addr_id = ?4`,
			l.id, r.Source, r.Instance, r.Addr); err != nil { // a newer reading of the same source was there already
			return "", fmt.Errorf("inventory: move a software reading: %w", err)
		}
		moved = append(moved, lineBuild(r, hr.install))
	}
	if err := restoreInstances(ctx, tx, into); err != nil {
		return "", err
	}
	return into, s.splitLine(ctx, tx, assetID, l.id, into, moved)
}

// splitLine tells the lifecycle participants that the readings moved went from line from to line into of the same device
// (lifecycle.LineSplit), with the readings still on from: what follows a release only the moved build reads, or what its own evidence
// says it read of that build, follows it.
func (s *Service) splitLine(ctx context.Context, tx *sql.Tx, assetID, from, into string, moved []lifecycle.LineBuild) error {
	left, err := buildsOn(ctx, tx, from)
	if err != nil {
		return err
	}
	return s.lifecycle.LineSplit(ctx, tx, lifecycle.LineSplit{Device: assetID, From: from, Into: into, Moved: moved, Left: left})
}

// lineBuild is reading r of installation install as a LineSplit names it.
func lineBuild(r Reading, install string) lifecycle.LineBuild {
	return lifecycle.LineBuild{Source: sourceClass(r.Source), Version: r.Version, Pkg: r.PkgVersion, Distro: install == installDistro}
}

// buildsOn is every reading of a line as a LineSplit names it.
func buildsOn(ctx context.Context, tx *sql.Tx, lineID string) ([]lifecycle.LineBuild, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.source, ifnull(r.version, ''), ifnull(r.pkg_version, ''), r.packaged, ifnull(r.pkg_source, ''), ifnull(r.pkg_meta, '') FROM inv_software_reading r
		WHERE r.software_id = ? ORDER BY r.source, r.instance, r.addr_id`, lineID)
	if err != nil {
		return nil, fmt.Errorf("inventory: read software readings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []lifecycle.LineBuild
	for rows.Next() {
		var r Reading
		var meta string
		if err := rows.Scan(&r.Source, &r.Version, &r.PkgVersion, &r.Packaged, &r.PkgSource, &meta); err != nil {
			return nil, fmt.Errorf("inventory: read software readings: %w", err)
		}
		out = append(out, lineBuild(r, installOf(r.Source, r.Packaged, r.PkgSource, meta)))
	}
	return out, rows.Err()
}

// splitBefore tells apart the installations stored on the lines that hold readings of source at addr and may hold two (no installation
// yet, or more than one reading), before a list of source lands (splitInstalls): what the stored readings and their pkg_meta say
// decides, not the list. It returns the lines whose readings changed.
func (s *Service) splitBefore(ctx context.Context, tx *sql.Tx, assetID, source, addr string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT s.id FROM inv_software s JOIN inv_software_reading r ON r.software_id = s.id
		WHERE s.asset_id = ? AND r.source = ? AND r.addr_id = ? AND (s.install = '' OR (SELECT count(*) FROM inv_software_reading g WHERE g.software_id = s.id) > 1)
		ORDER BY s.id`, assetID, source, addr)
	if err != nil {
		return nil, fmt.Errorf("inventory: read software lines: %w", err)
	}
	ids := []string{} // never nil: nil is every line of the device
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read software lines: %w", err)
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read software lines: %w", err)
	}
	return s.splitInstalls(ctx, tx, assetID, ids)
}

// restoreInstances gives each reading of a line that keeps its source's instance (item_instance) and holds another one (the
// release that told two installations apart on one line) the source's instance back, when no other reading of the line holds it.
func restoreInstances(ctx context.Context, tx *sql.Tx, lineID string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE OR IGNORE inv_software_reading SET instance = item_instance
		WHERE software_id = ?1 AND item_instance IS NOT NULL AND instance <> item_instance
			AND (SELECT count(*) FROM inv_software_reading g WHERE g.software_id = ?1 AND g.source = inv_software_reading.source
				AND g.addr_id = inv_software_reading.addr_id AND ifnull(g.item_instance, g.instance) = inv_software_reading.item_instance) = 1`, lineID); err != nil {
		return fmt.Errorf("inventory: name a software reading's instance: %w", err)
	}
	return nil
}

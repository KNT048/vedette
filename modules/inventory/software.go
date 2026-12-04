package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/knt048/vedette/core/apkver"
	"github.com/knt048/vedette/core/debver"
	"github.com/knt048/vedette/core/lifecycle"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/rpmver"
)

// hintConfidence is the confidence of the MAC an agent gave to find its device.
const hintConfidence = 0.9

const (
	maxItems   = 5000
	maxKeys    = 64
	maxCPE     = 500
	maxSwField = 200
	maxSwVer   = 100
)

// checkItems validates software that comes from an agent (SYS-6) and fills in the defaults. An item that does not pass (a name with an
// invisible character, L12) is dropped and logged on its own: one such name must not reject the rest of a device's list. Any other bad
// item is still refused (PRE-2).
func (s *Service) checkItems(ctx context.Context, items []SoftwareItem) ([]SoftwareItem, error) {
	if len(items) > maxItems {
		return nil, invalid("a software list has at most %d items", maxItems)
	}
	out := make([]SoftwareItem, 0, len(items))
	for i, it := range items {
		it, err := checkItem(i, it)
		if err != nil {
			if !hasInvisible(it.Vendor, it.Product, it.Display, it.Version) {
				return nil, err
			}
			s.log.WarnContext(ctx, "inventory: a software item with an invisible character was dropped", "index", i)
			continue
		}
		out = append(out, it)
	}
	return out, nil
}

// hasInvisible says whether a text holds a character cleanText refuses as invisible (not a C0 control: those stay a refusal).
func hasInvisible(texts ...string) bool {
	for _, t := range texts {
		if strings.ContainsFunc(t, invisible) {
			return true
		}
	}
	return false
}

// checkItem validates one item.
func checkItem(i int, it SoftwareItem) (SoftwareItem, error) {
	{
		it.Vendor, it.Product, it.Display, it.Version = stripIgnorable(it.Vendor), stripIgnorable(it.Product), stripIgnorable(it.Display), stripIgnorable(it.Version)
		if !cleanText(it.Vendor) || !cleanText(it.Product) {
			return it, invalid("software %d: vendor and product must be 1 to %d printable characters", i, maxSwField)
		}
		if it.Display == "" {
			it.Display = it.Vendor + " " + it.Product
		}
		if !cleanText(it.Display) {
			return it, invalid("software %d: display must be 1 to %d printable characters", i, maxSwField)
		}
		if it.Version != "" && (!cleanText(it.Version) || utf8.RuneCountInString(it.Version) > maxSwVer) {
			return it, invalid("software %d: version must be at most %d printable characters", i, maxSwVer)
		}
		if !instanceOK(it.Instance) {
			return it, invalid("software %d: instance must be at most 120 printable characters", i)
		}
		if utf8.RuneCountInString(it.CPE) > maxCPE || strings.ContainsFunc(it.CPE, func(r rune) bool { return r < 0x20 }) {
			return it, invalid("software %d: cpe is not valid", i)
		}
		if it.Confidence < 0 || it.Confidence > 1 || it.Confidence != it.Confidence {
			return it, invalid("software %d: confidence must be between 0 and 1", i)
		}
		if !fullVersion(it.PkgVersion) || !pkgSourceRE.MatchString(it.PkgSource) || !it.Packaged {
			it.PkgVersion, it.PkgSource = "", "" // Only a well-formed pair of a package database row is kept
		}
		it.Meta = it.Meta.Clean() // evidence of who built it: a field that does not fit is dropped, the item stays
		if len(it.KevKeys) > maxKeys {
			return it, invalid("software %d: at most %d match keys", i, maxKeys)
		}
		keys := make([]string, 0, len(it.KevKeys))
		for _, k := range it.KevKeys {
			k = strings.ToLower(strings.TrimSpace(k))
			if !cleanText(k) || len(k) > 400 {
				return it, invalid("software %d: a match key is not valid", i)
			}
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
		if it.Guess { // a guess is never matched: it waits for a person to add the software with its version
			keys = nil
		}
		it.KevKeys = keys
	}
	return it, nil
}

// pkgSourceRE is a Debian source package name (Policy §5.6.1).
// pkgSourceRE is a package name: a Debian source package (lowercase), an Alpine origin or an rpm binary package (NetworkManager).
var pkgSourceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$`)

// fullVersion says v is a package database's full version: Debian's or Alpine's, or rpm's "epoch:version-release" as agent-intake
// writes it (the epoch always named, so a version with no ':' is never read as rpm's).
func fullVersion(v string) bool {
	if debver.Valid(v) || apkver.Valid(v) {
		return true
	}
	e, ok := rpmver.Parse(v)
	return ok && e.Release != "" && strings.HasPrefix(v, e.Epoch+":")
}

// deviceKeys lists the distinct match keys of the software of a device that counts for matching (matchedLine): present, not a guess
// the device does not show.
func deviceKeys(ctx context.Context, q querier, assetID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT s.product_key, `+guessLine+` FROM inv_software s WHERE s.asset_id = ? AND `+liveSW, assetID)
	if err != nil {
		return nil, fmt.Errorf("inventory: read match keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var keys []string
	for rows.Next() {
		var k string
		var guess bool
		if err := rows.Scan(&k, &guess); err != nil {
			return nil, fmt.Errorf("inventory: read match keys: %w", err)
		}
		keys = append(keys, matchKeys(k, guess)...)
	}
	slices.Sort(keys)
	return slices.Compact(keys), rows.Err()
}

// packaged is the stored flag of a reading (MK-2): only an agent reads a package database; a sensor's claim is not stored.
func packaged(it SoftwareItem, source string) bool {
	return it.Packaged && agentSource(source)
}

// pkgOf is the stored full version and source package of a reading: only with packaged, both or neither.
func pkgOf(it SoftwareItem, source string) (version, src string) {
	if !packaged(it, source) || it.PkgVersion == "" || it.PkgSource == "" {
		return "", ""
	}
	return it.PkgVersion, it.PkgSource
}

// matchEvents is run after the commit: the CVEs of the keys after the change that were not matched before
// become inventory.match.changed events, basis "product" (KEV has no affected ranges, and only a scan confirms).
func (s *Service) matchEvents(assetID string, before, after []string) func(context.Context) []Event {
	return s.matchAfter(assetID, before, after, false)
}

// matchAfter is matchEvents; with rematch it adds one match event naming the device's first CVE after the change, for a device whose
// versions changed (a package update, a person's version): findings matches the whole device again on it. The exploited lists are
// read once for both.
func (s *Service) matchAfter(assetID string, before, after []string, rematch bool) func(context.Context) []Event {
	return func(ctx context.Context) []Event {
		changed := !slices.Equal(before, after)
		if s.kev == nil || !changed && !rematch {
			return nil
		}
		cves, err := s.kevIndex(ctx)
		if err != nil {
			s.log.WarnContext(ctx, "inventory: KEV match failed", "asset", assetID, "error", err)
			return nil
		}
		now := cves(after)
		var out []Event
		if changed {
			was := cves(before)
			for _, cve := range slices.Compact(slices.Sorted(slices.Values(now))) {
				if !slices.Contains(was, cve) {
					out = append(out, Event{Name: EventMatchChanged, Data: MatchEvent{AssetID: assetID, CVE: cve, Basis: "product"}})
				}
			}
		}
		if rematch && len(now) > 0 {
			out = append(out, Event{Name: EventMatchChanged, Data: MatchEvent{AssetID: assetID, CVE: slices.Min(now), Basis: "product"}})
		}
		return out
	}
}

// listed is one item of a list as it lands: its line, its reading and what the source sent of it; for an agent's list, its build
// (buildKey) and the line the source read that build on before (home, "" when none or when that cannot be told).
type listed struct {
	id          lineIdentity
	reading     Reading
	ev          itemEvidence
	build, home string
}

// readingsOfList turns a validated list into readings, one per line, installation and instance. Each item carries its installation
// (installOf: the agent's word on who built it); two installations of one product and train are two lines (lineOf) and keep their
// instance. An item without an instance that shares its product, train and installation with another item of the list at another
// version (two installs the source does not tell apart), or whose installation is not known beside an item of another one, gets its
// version as instance; the same product at the same version twice is one reading.
func readingsOfList(ident identifier, items []SoftwareItem, source, seenAt string) []listed {
	out := make([]listed, 0, len(items))
	for _, it := range items {
		id, version := ident(it, source)
		version, display := statedRelease(id.productKey, version, it.Display)
		if source == string(observe.Nmap) || source == string(observe.Scan) {
			display = bannerName(display, version, it.Version)
		}
		pv, ps := pkgOf(it, source)
		inst := it.Instance
		if it.Guess && inst == "" {
			inst = instanceOSGuess
		}
		ev := evidenceOf(it, inst)
		if agentSource(source) {
			ev.meta = metaJSON(it.Meta)
		}
		id.install = installOf(source, packaged(it, source), ps, ev.meta)
		out = append(out, listed{id: id, reading: Reading{Source: source, Instance: inst, Display: display, Version: version, PkgVersion: pv, PkgSource: ps,
			CPE: it.CPE, Packaged: packaged(it, source), Confidence: it.Confidence, FirstSeen: seenAt, SeenAt: seenAt}, ev: ev})
	}
	settlePackages(out)
	type slot struct{ key, line, inst, install string }
	versions := map[slot]map[string]bool{}
	installs := map[slot]map[string]bool{} // product, train and instance -> the installations the list reads of it
	for _, l := range out {
		k := slot{l.id.productKey, l.id.line, l.reading.Instance, l.id.install}
		if versions[k] == nil {
			versions[k] = map[string]bool{}
		}
		versions[k][l.reading.Version+"\x00"+l.reading.PkgVersion] = true
		g := slot{l.id.productKey, l.id.line, l.reading.Instance, ""}
		if installs[g] == nil {
			installs[g] = map[string]bool{}
		}
		installs[g][l.id.install] = true
	}
	seen := map[slot]bool{}
	kept := out[:0]
	for _, l := range out {
		k := slot{l.id.productKey, l.id.line, l.reading.Instance, l.id.install}
		// an item of no known installation may land on another installation's line (pickLine rule 2): its release tells it apart there
		if len(versions[k]) > 1 || l.id.install == "" && len(installs[slot{l.id.productKey, l.id.line, l.reading.Instance, ""}]) > 1 {
			l.reading.Instance = installInstance(l.reading.Instance, l.reading)
		}
		k.inst = l.reading.Instance
		if seen[k] {
			continue
		}
		seen[k] = true
		kept = append(kept, l)
	}
	return kept
}

// placeOrder is the order an agent list's readings take their lines in (lineOf): a reading whose build has a line (home) first, the
// one at the release that line shows before the others (the build a line shows keeps its id when two builds stored on one line become
// two); then a reading of a known installation one of the device's lines already has; then a reading of no known installation at the
// release a line shows (it keeps that line, so a newcomer of a known installation gets a line of its own); then a known one at the
// release a line shows; then the other known ones; then the other unknown ones.
func (s *Service) placeOrder(ctx context.Context, tx *sql.Tx, assetID string, list []listed) ([]listed, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, product_key, line, install, ifnull(version, ''), ifnull(pkg_version, '') FROM inv_software WHERE asset_id = ?`, assetID)
	if err != nil {
		return nil, fmt.Errorf("inventory: read software lines: %w", err)
	}
	held := map[[2]string][]lineCand{}
	for rows.Next() {
		var key, train string
		var c lineCand
		if err := rows.Scan(&c.id, &key, &train, &c.install, &c.version, &c.pkgVersion); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read software lines: %w", err)
		}
		held[[2]string{key, train}] = append(held[[2]string{key, train}], c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read software lines: %w", err)
	}
	rank := func(l listed) int {
		cands := held[[2]string{l.id.productKey, l.id.line}]
		atRelease := slices.ContainsFunc(cands, func(c lineCand) bool { return c.sameRelease(l.reading) })
		known := l.id.install != ""
		switch {
		case l.home != "" && slices.ContainsFunc(cands, func(c lineCand) bool { return c.id == l.home && c.sameRelease(l.reading) }):
			return 0
		case l.home != "" && slices.ContainsFunc(cands, func(c lineCand) bool { return c.id == l.home }):
			return 1
		case known && slices.ContainsFunc(cands, func(c lineCand) bool { return c.install == l.id.install }):
			return 2
		case !known && atRelease:
			return 3
		case known && atRelease:
			return 4
		case known:
			return 5
		}
		return 6
	}
	slices.SortStableFunc(list, func(a, b listed) int { return rank(a) - rank(b) })
	return list, nil
}

// installInstance is the instance of one of two installs of one line that one source reads at different releases and does not tell
// apart itself: its own instance with its release ("@1.8.0_491", "tcp/8080@2.4.58").
func installInstance(inst string, r Reading) string {
	out := clip(strings.TrimPrefix(inst+"@"+cmpOr(r.PkgVersion, r.Version), "@"), maxInstance)
	if out == "" {
		return "@"
	}
	return out
}

// replaceSoftwareTx makes what a source reads of a device equal to items: the readings of that source (of the instances scope
// names, all of them when scope is nil) that are not in the list go, new ones come, the rest are refreshed; then every line the
// change touched is settled. Readings of other sources are not touched, nor those the source read at another address of the device
// (addr: "" for the main address, else the id of the other address a scan read, INV-57).
func (s *Service) replaceSoftwareTx(ctx context.Context, tx *sql.Tx, o *outbox, assetID string, items []SoftwareItem, source string, scope []string, seenAt, addr string) error {
	before, err := deviceKeys(ctx, tx, assetID)
	if err != nil {
		return err
	}
	touched := map[string]bool{}
	agent := agentSource(source)
	changed, released := false, false
	if agent { // lines stored with two installations are told apart first, over what they store, so the list lands on settled lines
		split, err := s.splitBefore(ctx, tx, assetID, source, addr)
		if err != nil {
			return err
		}
		for _, id := range split {
			touched[id], changed = true, true
		}
	}
	type have struct {
		line, version, pkg, first, build string
		view                             readView // what findings read of it (Reading.view)
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.software_id, r.instance, ifnull(r.version, ''), ifnull(r.pkg_version, ''), r.first_seen, r.packaged, ifnull(r.pkg_source, ''),
		r.display, ifnull(r.cpe, ''), ifnull(r.set_by, ''), r.confidence,
		`+evidenceCols+` FROM inv_software_reading r JOIN inv_software s ON s.id = r.software_id WHERE s.asset_id = ? AND r.source = ? AND r.addr_id = ?`, assetID, source, addr)
	if err != nil {
		return fmt.Errorf("inventory: read software: %w", err)
	}
	old := map[[2]string]have{} // line, instance -> what it read
	for rows.Next() {
		var h have
		var inst, pkgSource string
		var packaged bool
		var r Reading
		evDst, ev := evidenceDest()
		if err := rows.Scan(append([]any{&h.line, &inst, &h.version, &h.pkg, &h.first, &packaged, &pkgSource, &r.Display, &r.CPE, &r.SetBy, &r.Confidence},
			evDst...)...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("inventory: read software: %w", err)
		}
		e := ev()
		r.Version, r.PkgVersion, r.PkgSource, r.Packaged = h.version, h.pkg, pkgSource, packaged
		h.view = r.view(metaOf(e.meta))
		if agent {
			h.build = buildKey(packaged, pkgSource, e)
		}
		old[[2]string{h.line, inst}] = h
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("inventory: read software: %w", err)
	}
	firstOf := map[[2]string]string{} // release -> when this source first read it, on any line
	for _, h := range old {
		if f, ok := firstOf[[2]string{h.version, h.pkg}]; !ok || h.first < f {
			firstOf[[2]string{h.version, h.pkg}] = h.first
		}
	}
	inScope := func(inst string) bool { return scope == nil || slices.Contains(scope, inst) }
	names := map[string]map[[2]string][2]string{} // line -> the names its readings of this list carry
	kept := map[[2]string]bool{}
	pl := newPlacing(agent, func(src, inst, at string) bool { return src == source && at == addr && inScope(inst) },
		func(r Reading, lines []string) []string {
			var from []string
			for _, h := range old {
				if h.version == r.Version && h.pkg == r.PkgVersion && slices.Contains(lines, h.line) && !slices.Contains(from, h.line) {
					from = append(from, h.line)
				}
			}
			slices.Sort(from)
			return from
		})
	list := readingsOfList(s.ident, items, source, seenAt)
	if agent { // each item's build was read on its line before: it goes there first (continuity by build, not by release)
		stored, listedN := map[string][]string{}, map[string]int{}
		for _, h := range old {
			if h.build != "" {
				stored[h.build] = append(stored[h.build], h.line)
			}
		}
		for i := range list {
			list[i].build = buildKey(list[i].reading.Packaged, list[i].reading.PkgSource, list[i].ev)
			listedN[list[i].build]++
		}
		for i := range list {
			if b := list[i].build; b != "" && listedN[b] == 1 && len(stored[b]) == 1 { // one reading of the build on each side: told apart
				list[i].home = stored[b][0]
			}
		}
		if list, err = s.placeOrder(ctx, tx, assetID, list); err != nil {
			return err
		}
	}
	for _, l := range list {
		l.reading.Addr = addr
		if !inScope(l.reading.Instance) {
			continue // a list covers only the instances of its scope
		}
		// the same release this source read before on another line or instance (a build given its own line) is no new reading
		if f, ok := firstOf[[2]string{l.reading.Version, l.reading.PkgVersion}]; ok && f < l.reading.FirstSeen {
			l.reading.FirstSeen = f
		}
		pl.home = l.home
		lineID, err := s.lineOf(ctx, tx, assetID, l.id, l.reading, pl)
		if err != nil {
			return err
		}
		k := [2]string{lineID, l.reading.Instance}
		if kept[k] {
			continue
		}
		kept[k] = true
		h, had := old[k]
		if !had { // the line's own release read again (after a removal, or by another instance) is no new reading
			var v, pv, first string
			if err := tx.QueryRowContext(ctx, `SELECT ifnull(version, ''), ifnull(pkg_version, ''), first_seen FROM inv_software WHERE id = ?`, lineID).Scan(&v, &pv, &first); err != nil {
				return fmt.Errorf("inventory: read software line: %w", err)
			}
			if v == l.reading.Version && pv == l.reading.PkgVersion && first < l.reading.FirstSeen {
				l.reading.FirstSeen = first
			}
		}
		var meta string // the pkg_meta putReading keeps: only with the item's evidence
		if l.ev.ok {
			meta = l.ev.meta
		}
		switch {
		case !had:
			changed = true
		case h.view != l.reading.view(metaOf(meta)):
			// a new release, or the same one read otherwise: another builder (findings judges a vendor's build by its upstream ranges,
			// INV-29), source package, CPE or rank. The keys did not change, so the device is matched again (matchAfter)
			released = true
		}
		if err := putReading(ctx, tx, lineID, l.reading, l.ev); err != nil {
			return err
		}
		touched[lineID] = true
		if names[lineID] == nil {
			names[lineID] = map[[2]string][2]string{}
		}
		names[lineID][[2]string{source, l.reading.Instance}] = [2]string{l.id.vendor, l.id.product}
	}
	for k, h := range old {
		if kept[k] || !inScope(k[1]) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_software_reading WHERE software_id = ? AND source = ? AND instance = ? AND addr_id = ?`, h.line, source, k[1], addr); err != nil {
			return fmt.Errorf("inventory: remove software reading: %w", err)
		}
		touched[h.line] = true
		changed = true
	}
	// a build this source read on another line before that has its own line now: the lifecycle moves what follows its releases
	for _, into := range slices.Sorted(maps.Keys(pl.split)) {
		sp := pl.split[into]
		for _, f := range sp.from {
			if err := s.splitLine(ctx, tx, assetID, f, into, []lifecycle.LineBuild{lineBuild(sp.reading, sp.install)}); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET last_seen = max(last_seen, ?) WHERE id = ?`, seenAt, assetID); err != nil {
		return fmt.Errorf("inventory: touch device: %w", err)
	}
	if err := s.earnReview(ctx, tx, o, assetID, false); err != nil { // the sync moved last_seen (INV-49)
		return err
	}
	var lapsed, keptEntries []string
	for _, id := range slices.Sorted(maps.Keys(touched)) {
		st, err := s.settleLine(ctx, tx, id, seenAt, names[id])
		if err != nil {
			return err
		}
		if st.lapsed != "" {
			lapsed = append(lapsed, st.lapsed)
		}
		if st.kept != "" {
			keptEntries = append(keptEntries, st.kept)
		}
		changed = changed || st.changed
	}
	for _, d := range lapsed {
		if err := s.auditTx(ctx, tx, systemActor, "inventory.software_correction_lapsed", deviceName(ctx, tx, assetID), d); err != nil {
			return err
		}
	}
	for _, d := range keptEntries {
		if err := s.auditTx(ctx, tx, systemActor, "inventory.software_correction_kept", deviceName(ctx, tx, assetID), d); err != nil {
			return err
		}
	}
	if !changed && !released {
		return nil
	}
	lines := map[string]bool{} // two items of one product and train are one line of the Software tab
	for k := range kept {
		lines[k[0]] = true
	}
	detail := fmt.Sprintf("%s: %d items", source, len(items))
	if len(lines) != len(items) {
		detail = fmt.Sprintf("%s: %d items, %d software lines", source, len(items), len(lines))
	}
	if err := s.auditTx(ctx, tx, systemActor, "inventory.software_sync", deviceName(ctx, tx, assetID), detail); err != nil {
		return err
	}
	moved, err := s.RecomputeAsset(ctx, tx, assetID) // a source that outranks a declared OS row may have come or gone
	if err != nil {
		return err
	}
	if moved {
		o.add(EventAssetUpdated, AssetEvent{AssetID: assetID})
	}
	after, err := deviceKeys(ctx, tx, assetID)
	if err != nil {
		return err
	}
	o.add(EventSoftwareChanged, AssetEvent{AssetID: assetID})
	// the keys did not change but a version did: matchEvents says nothing, so the device is matched again
	o.after = append(o.after, s.matchAfter(assetID, before, after, released && slices.Equal(before, after)))
	return nil
}

// UpsertSoftware replaces the software a source read on a device (PRE-2, POST-2): the readings of that source not in items go,
// readings of other sources stay. "manual" and "agent" are refused: a person's entries are set one by one, and an agent list
// names the agent that read it ("box" for the box's own packages).
func (s *Service) UpsertSoftware(ctx context.Context, assetID string, items []SoftwareItem, source string) error {
	if !observe.ValidSoftwareSource(observe.Source(source)) {
		return invalid("software source %q is not allowed", source)
	}
	clean, err := s.checkItems(ctx, items)
	if err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		ok, err := assetExists(ctx, tx, assetID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		return s.replaceSoftwareTx(ctx, tx, o, assetID, clean, source, nil, s.now(), "")
	})
}

// ReplaceSoftware implements observe.SoftwareSink: the device is found by MAC or IP, or created unapproved.
func (s *Service) ReplaceSoftware(ctx context.Context, hint observe.AssetHint, source observe.Source, scope []string, items []observe.Software) error {
	ip, mac, err := checkHint(hint)
	if err != nil {
		return err
	}
	if !observe.ValidSoftwareSource(source) {
		return invalid("software source %q is not allowed", source)
	}
	class := observe.ClassOf(source)
	agent, err := checkAgent(hint, class)
	if err != nil {
		return err
	}
	from, err := checkFrom(hint)
	if err != nil {
		return err
	}
	if len(scope) > maxItems {
		return invalid("a software list has a scope of at most %d instances", maxItems)
	}
	for _, inst := range scope {
		if !instanceOK(inst) {
			return invalid("a scope instance is not valid")
		}
	}
	conv := make([]SoftwareItem, len(items))
	cat := s.cpeCatalog(ctx, items)
	for i, it := range items {
		conv[i] = SoftwareItem{Display: it.Display, Vendor: it.Vendor, Product: it.Product, Version: it.Version, CPE: it.CPE, KevKeys: it.KevKeys, Confidence: it.Confidence, Guess: it.Guess, Packaged: it.Packaged,
			PkgVersion: it.PkgVersion, PkgSource: it.PkgSource, Instance: it.Instance}
		if class == observe.Agent { // only an agent reads a package database (MK-2)
			conv[i].Meta = it.Meta
		}
		if len(it.KevKeys) == 0 && it.CPE != "" && cat != nil && !it.Guess {
			conv[i].KevKeys = cat.keysForCPE(it.CPE) // nmap's "apple:iphone_os" is CISA's "Apple|iOS"; nil keeps the vendor|product key
		}
	}
	clean, err := s.checkItems(ctx, conv)
	if err != nil {
		return err
	}
	if isBox := s.ownedFilter(ctx); isBox != nil && isBox(ip, mac) { // a box-owned address is no device (Config.BoxOwnedIPs, BoxOwnedMACs)
		s.ownedHit.Add(1)
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		now := s.seen(s.clock())
		id, err := s.deviceFor(ctx, tx, o, cleanObs{ip: ip, mac: mac, agent: agent, from: from, source: string(class), seenAt: now})
		if err != nil || id == "" { // "": no device may take the list (resolve)
			return err
		}
		if class == observe.Agent {
			if off, err := agentRefused(ctx, tx, id); err != nil || off { // a person turned the agent off for this device (ChangeSources)
				return err
			}
		}
		addr := ""
		if addressBound(string(source)) { // a scan of one of the device's other addresses replaces what it read there only
			if addr, err = addressOf(ctx, tx, id, ip); err != nil {
				return err
			}
		}
		return s.replaceSoftwareTx(ctx, tx, o, id, clean, string(source), scope, now, addr)
	})
}

// instanceOK checks an instance a source gives: at most 120 printable characters ("" is the source's only reading).
func instanceOK(inst string) bool {
	return inst == "" || cleanText(inst) && utf8.RuneCountInString(inst) <= 120
}

// cpeCatalog is the catalog when an item of the list has a CPE, for its KEV keys (keysForCPE); nil otherwise, or when it cannot
// be read: the items then keep their vendor|product key, and the failure is logged.
func (s *Service) cpeCatalog(ctx context.Context, items []observe.Software) *Catalog {
	if !slices.ContainsFunc(items, func(it observe.Software) bool { return it.CPE != "" && len(it.KevKeys) == 0 && !it.Guess }) {
		return nil
	}
	cat, err := s.Catalog(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "inventory: the catalog could not be read; software from a CPE keeps its vendor and product key", "error", err)
		return nil
	}
	return cat
}

// deviceFor finds the device of a sensor's list (software, services) by its MAC or IP, or creates it unapproved and announces it;
// "" when no device may take it (resolve: an agent's key alone that is bound to nothing, an address no sighting confirmed lately).
// Every call is a contact of the source, whether or not it creates a device.
func (s *Service) deviceFor(ctx context.Context, tx *sql.Tx, o *outbox, c cleanObs) (string, error) {
	ip, mac, source, now := c.ip, c.mac, observe.Source(c.source), c.seenAt
	learning, err := s.learning(ctx, tx, string(source))
	if err != nil {
		return "", err
	}
	find := c
	find.list = true
	find.source = ""                              // a list moves no address by its source; the agent bound to a device does, in resolve
	id, isNew, err := s.resolve(ctx, tx, o, find) // binds no agent: the observation batch of the same report does (Record)
	if err != nil || id == "" {
		return "", err
	}
	if !isNew {
		return s.settle(ctx, tx, o, id, false)
	}
	notify, err := notifyNew(ctx, tx)
	if err != nil {
		return "", err
	}
	if mac != "" {
		if err := insertObs(ctx, tx, id, "mac", mac, string(source), hintConfidence, now); err != nil {
			return "", err
		}
		if _, err := s.RecomputeAsset(ctx, tx, id); err != nil {
			return "", err
		}
	}
	target := mac
	if target == "" {
		target = ip.String()
	}
	if err := s.auditTx(ctx, tx, systemActor, "inventory.discover", target, id); err != nil {
		return "", err
	}
	kept, err := s.settle(ctx, tx, o, id, true)
	if err != nil || kept != id { // joined into a known device in the same write: never announced
		return kept, err
	}
	quiet, err := isQuiet(ctx, tx, id) // a rotating private address is announced only once it earns a look (INV-49)
	if err != nil {
		return "", err
	}
	o.add(EventAssetDiscovered, AssetEvent{AssetID: id, Notify: notify && !quiet, Learning: learning})
	return id, nil
}

// settle runs the join rules (joinSame) on the device a list reached, as Record does for its batch: finding
// the device may have taken an address from another row (claimIP), which a join then resolves. It returns the device the list
// belongs to: the one a joined row went into. A device that received another is folded again and announced updated.
func (s *Service) settle(ctx context.Context, tx *sql.Tx, o *outbox, id string, isNew bool) (string, error) {
	view, err := matchView(ctx, tx, id)
	if err != nil {
		return "", err
	}
	before := map[string]string{id: view}
	created := map[string]string{}
	if isNew {
		created[id] = "list"
	}
	gone, joined, err := s.joinSame(ctx, tx, o, []string{id}, created, before)
	if err != nil {
		return "", err
	}
	for _, j := range joined {
		if _, err := s.RecomputeAsset(ctx, tx, j); err != nil {
			return "", err
		}
		o.add(EventAssetUpdated, AssetEvent{AssetID: j, Match: true})
		if err := s.earnReview(ctx, tx, o, j, false); err != nil {
			return "", err
		}
	}
	if gone[id] && len(joined) > 0 {
		return joined[len(joined)-1], nil
	}
	return id, nil
}

// bannerName is the name of a software line a network scan read, without the version its banner repeats: nmap names the line
// "OpenSSH 9.6" for product OpenSSH at version 9.6, and the version is a column of its own (shown beside the name, asked about in a
// question). A name that does not end with one of the versions is kept as it is. Lines stored before keep theirs until
// bareBannerNames renames them (at start).
func bannerName(display string, versions ...string) string {
	d := strings.TrimSpace(display)
	for _, v := range versions {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if bare, ok := strings.CutSuffix(d, " "+v); ok && strings.TrimSpace(bare) != "" {
			return strings.TrimSpace(bare)
		}
	}
	return display
}

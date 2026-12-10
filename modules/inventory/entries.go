package inventory

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/pkgrel"
	"github.com/knt048/vedette/core/productid"
)

// A person's software entries (INV-41, INV-52): the version a person gives a line (a reading of source manual), software a person
// declares by hand (a line whose only reading is the entry), and "not installed" (a state of the line). The resolver decides what
// the line shows; these functions only write what the person said, settle the line and say so in the history and the audit trail.

// SoftwareEdit is PATCH /inventory/devices/{id}/software/{sid}: a nil field or an empty product is left as it is.
type SoftwareEdit struct {
	Version    *string // "" removes the version
	PkgVersion *string // the distribution's package release ("10.2_p1-r1"); "" removes it
	CatalogID  string  // another product, from the catalog...
	Vendor     string  // ...or typed
	Product    string
	// NotInstalled: the person says the software is not installed on the device (INV-41 (6)). It takes no other field; a later
	// version, release or product a person gives makes the line installed again (the person says what is there).
	NotInstalled bool
	// Confirm: save the version although the device's own statement reads another release (409 contradicts_device names it). A person
	// may give a wrong version; the box says so once, with the evidence, and the person decides.
	Confirm bool
	// Platform is the person's answer about the system the line runs on (INV-60, platformsaid.go); nil leaves it. It takes no other
	// field: an answer to a platform question is not a version.
	Platform *PlatformEdit
}

func (e SoftwareEdit) product() bool { return e.CatalogID != "" || e.Vendor != "" || e.Product != "" }

// swText names a value in an audit row: "OpenSSH 10.2 (package 10.2_p1-r1)".
func swText(display, version, pkg string) string {
	t := strings.TrimSpace(display + " " + version)
	if pkg != "" {
		t += " (package " + pkg + ")"
	}
	return t
}

// noSoftware is the 404 of a software line the device does not have.
func noSoftware() *apierr.Error {
	return apierr.New(404, apierr.CodeNotFound, "No such software on this device.")
}

// lineOfDevice reads a line of a device that is not removed; a 404 when there is none.
func lineOfDevice(ctx context.Context, q querier, assetID, lineID string) (lineRow, error) {
	l, err := readLine(ctx, q, lineID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (l.assetID != assetID || l.state == stateRemoved) {
		return lineRow{}, noSoftware()
	}
	if err != nil {
		return lineRow{}, fmt.Errorf("inventory: read software: %w", err)
	}
	return l, nil
}

// entryOf is the person's entry among a line's readings, nil when none.
func entryOf(rs []Reading) *Reading {
	for i := range rs {
		if rs[i].entry() {
			return &rs[i]
		}
	}
	return nil
}

// detectedOf is the strongest reading of a source (not the person's entry, not a guess) of a line, nil when none.
func detectedOf(rs []Reading) *Reading {
	var best *Reading
	for i := range rs {
		r := &rs[i]
		if r.entry() {
			continue
		}
		if best == nil || readingRank(*r) > readingRank(*best) || readingRank(*r) == readingRank(*best) && r.SeenAt > best.SeenAt {
			best = r
		}
	}
	return best
}

// trainOf is the line a version of a stored product belongs to: the catalogue's train rule, "" for a product without trains.
func trainOf(productKey, version string) string {
	if p, ok := productid.ByKey(productKey); ok {
		return p.Line(version)
	}
	return ""
}

// EditSoftware is Edit without its "changed" answer.
func (s *Service) EditSoftware(ctx context.Context, actor, assetID, softwareID string, e SoftwareEdit) error {
	_, err := s.Edit(ctx, actor, assetID, softwareID, e)
	return err
}

// Edit changes what a person says about a software line of a device (INV-41, INV-52): its version or package release (the
// person's entry, which is the line until a newer reading), another product (the entry goes to that product's line and this one is
// marked not installed), or that it is not installed. What the person does not change is kept: the CPE, the packaged flag and the
// source package, and the package release while the version stays. The device's findings are matched again after the commit.
//
// What a person gives is a claim checked against the line's evidence (packageLine, contradiction):
//   - a package release only goes on a distribution package (400 not_a_package on firmware or a plain vendor release: Junos has
//     one release string, and a second copy of it in the package field is no evidence of anything);
//   - a version the device's own statement (its agent, its SNMP answer, the OS it states over LLDP) reads as another release is
//     refused once with that evidence (409 contradicts_device) unless the person confirms it;
//   - an edit that changes nothing is no new reading: nothing is written, no event, no rematch, and changed is false.
func (s *Service) Edit(ctx context.Context, actor, assetID, softwareID string, e SoftwareEdit) (changed bool, err error) {
	if err := s.requireDevice(ctx, assetID); err != nil {
		return false, err
	}
	if e.Platform != nil {
		changed, _, err := s.EditPlatform(ctx, actor, assetID, softwareID, e)
		return changed, err
	}
	if e.Version == nil && e.PkgVersion == nil && !e.product() && !e.NotInstalled {
		return false, badRequest("bad_edit", "Say what to change: the product, the version or the package release, or that it is not installed.")
	}
	if e.NotInstalled && (e.Version != nil || e.PkgVersion != nil || e.product()) {
		return false, badRequest("bad_edit", "\"Not installed\" takes no version, package release or product: send it alone.")
	}
	if e.Version != nil {
		v := strings.TrimSpace(*e.Version)
		if v != "" && !versionRE.MatchString(v) {
			return false, badRequest("bad_version", "The version may only contain letters, digits, dots, hyphens and brackets, up to 40 characters. Example 7.2.5.")
		}
		e.Version = &v
	}
	if e.PkgVersion != nil {
		v := strings.TrimSpace(*e.PkgVersion)
		if v != "" && !pkgVersionRE.MatchString(v) {
			return false, badRequest("bad_pkg_version", badPkgVersion)
		}
		e.PkgVersion = &v
	}
	var cat *catEntry
	if e.product() {
		c, err := s.Catalog(ctx)
		if err != nil {
			return false, err
		}
		var aerr *apierr.Error
		if cat, aerr = resolveProduct(c, AddInput{CatalogID: e.CatalogID, Vendor: e.Vendor, Product: e.Product}); aerr != nil {
			return false, aerr
		}
	}
	if e.NotInstalled {
		var box bool
		if err := s.db.Reader().QueryRowContext(ctx, `SELECT is_box FROM inv_asset WHERE id = ?`, assetID).Scan(&box); err != nil {
			return false, fmt.Errorf("inventory: read device: %w", err)
		}
		if box { // the box reads its own package list: what it reports is installed
			return false, conflict("box_device", "This is the Vedette box itself: it reads its own software, so a row cannot be marked not installed.")
		}
	}
	err = s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		changed = false
		ok, err := assetExists(ctx, tx, assetID)
		if err != nil {
			return err
		}
		if !ok {
			return notFoundDevice()
		}
		l, err := lineOfDevice(ctx, tx, assetID, softwareID)
		if err != nil {
			return err
		}
		rs, err := readingsOf(ctx, tx, l.id)
		if err != nil {
			return err
		}
		if e.NotInstalled {
			changed = l.state != stateNotInstalled
			return s.markNotInstalledTx(ctx, tx, o, actor, l, rs)
		}
		if err := s.checkClaim(ctx, tx, l, rs, e, cat); err != nil {
			return err
		}
		changed, err = s.editEntryTx(ctx, tx, o, actor, l, rs, e, cat, false)
		return err
	})
	return changed, err
}

// EditPlatform is Edit of the system the line runs on (INV-60): alone, never with a version, a product or "not installed". The device's
// OS is not touched. The device's findings are matched again when the answer changed. was is the answer the line held before, for an
// Undo (PlatformEdit.Replace).
func (s *Service) EditPlatform(ctx context.Context, actor, assetID, softwareID string, e SoftwareEdit) (changed bool, was PlatformWas, err error) {
	if e.Platform == nil || e.Version != nil || e.PkgVersion != nil || e.product() || e.NotInstalled {
		return false, was, badRequest("bad_edit", "The system the software runs on takes no version, package release or product: send it alone.")
	}
	pe, err := e.Platform.check()
	if err != nil {
		return false, was, err
	}
	err = s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		changed = false
		ok, err := assetExists(ctx, tx, assetID)
		if err != nil {
			return err
		}
		if !ok {
			return notFoundDevice()
		}
		l, err := lineOfDevice(ctx, tx, assetID, softwareID)
		if err != nil {
			return err
		}
		if changed, was, err = s.setPlatformTx(ctx, tx, actor, l, pe); err != nil || !changed {
			return err
		}
		o.add(EventSoftwareChanged, AssetEvent{AssetID: assetID}) // findings matches the device again on it
		return nil
	})
	return changed, was, err
}

// checkClaim checks what a person gives a line against the line's evidence before it is written: a package release only on a
// distribution package (packageLine), and a version the device's own statement reads otherwise only when the person confirms it.
func (s *Service) checkClaim(ctx context.Context, tx *sql.Tx, l lineRow, rs []Reading, e SoftwareEdit, cat *catEntry) error {
	if cat != nil {
		return nil // another product: nothing of this line's evidence is about it
	}
	if e.PkgVersion != nil && *e.PkgVersion != "" {
		var osName string
		if err := tx.QueryRowContext(ctx, `SELECT ifnull(os, '') FROM inv_asset WHERE id = ?`, l.assetID).Scan(&osName); err != nil {
			return fmt.Errorf("inventory: read device: %w", err)
		}
		if !packageLine(osName, rs) && !pkgrel.Release(*e.PkgVersion) {
			return badRequest("not_a_package", fmt.Sprintf("%s on this device is not a distribution package, so it has no package release. Give its version as the vendor writes it instead.",
				cmp.Or(l.display, "This software")))
		}
	}
	if e.Version != nil && *e.Version == "" && (e.PkgVersion == nil || *e.PkgVersion == "") {
		return s.checkClear(ctx, rs)
	}
	if e.Confirm || e.Version == nil {
		return nil
	}
	det := detectedOf(rs)
	if det == nil || readingRank(*det) < rankDeviceStated || det.Version == "" || pkgrel.Same(det.Version, det.PkgVersion, *e.Version, "") {
		return nil
	}
	if cur := entryOf(rs); cur != nil && cur.Version == *e.Version {
		return nil // the person's entry already says it: confirmed before
	}
	return conflict("contradicts_device", fmt.Sprintf("The device itself reports %s (%s, %s), not %s. Save %s anyway if the device's own report is out of date: it is replaced when the device reports a newer release.",
		swText(det.Display, det.Version, ""), statedBy(det.Source), correctionDay(det.SeenAt, orgtime.At(ctx, s.zone)), *e.Version, *e.Version))
}

// checkClear refuses a person's clearing of a line's version when a source reads a release of it: an entry without a version never
// hides what a source reads (Resolve), so the clear would change nothing the person can see. The 409 version_read names the reading,
// who read it and when, and the ways that do change it (a typed version, the source turned off for the device).
func (s *Service) checkClear(ctx context.Context, rs []Reading) error {
	cleared := []Reading{{Source: sourceManual}}
	for _, r := range rs {
		if !r.entry() {
			cleared = append(cleared, r)
		}
	}
	res := Resolve(LineState{State: statePresent}, cleared)
	if r := res.Effective; r.entry() || !hasRelease(r) {
		return nil
	}
	r := res.Effective
	return conflict("version_read", fmt.Sprintf("%s is read by %s on %s; Vedette uses what it reads. To change it, type the version the device really runs, or turn that source off for this device.",
		swText(r.Display, r.Version, ""), readBy(r.Source), correctionDay(r.SeenAt, orgtime.At(ctx, s.zone))))
}

// readBy names who read a reading, for a person: how the device stated it (statedBy), a network scan, or network traffic.
func readBy(source string) string {
	switch source {
	case "nmap", "scan":
		return "a network scan"
	case "passive":
		return "network traffic"
	}
	return statedBy(source)
}

// rankDeviceStated is the readingRank of a reading the device itself states: its agent, its SNMP answer, the OS it states over LLDP on
// its own vendor's card. A banner or a passive guess ranks below it.
const rankDeviceStated = 5

// statedBy names how the device stated a reading, for a person.
func statedBy(source string) string {
	switch {
	case agentSource(source):
		return "its agent"
	case source == "snmp":
		return "its SNMP answer"
	case source == "passive":
		return "its LLDP announcement"
	}
	return sourceClass(source)
}

// packageLine says a line is a distribution's package, so a package release can be given for it: the device runs a Linux
// distribution (its OS names one), or a source read the line from a package database or with a package release. Firmware (Junos OS)
// and an application with only an upstream version on a device with no distribution are not: their version is the vendor's release.
// A text that is itself a distribution's package release ("10.2_p1-r1", "1:9.6p1-3ubuntu13.4") is also accepted on any line
// (pkgrel.Release): its shape says what it is. Findings reads a manual package release the same way (pkgBuilt).
func packageLine(osName string, rs []Reading) bool {
	if pkgrel.Distro(osName) != "" {
		return true
	}
	for _, r := range rs {
		if !r.entry() && (r.Packaged || r.PkgVersion != "") {
			return true
		}
	}
	return false
}

// markNotInstalledTx marks a line not installed (INV-41 (6)): it matches nothing until a source reads something new on it.
func (s *Service) markNotInstalledTx(ctx context.Context, tx *sql.Tx, o *outbox, actor string, l lineRow, rs []Reading) error {
	det := detectedOf(rs)
	if det == nil {
		return badRequest("bad_edit", "A person added this software: remove it instead (Not installed on a row a person added deletes it).")
	}
	if l.state == stateNotInstalled {
		return nil
	}
	now := s.now()
	if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET state = 'not_installed', not_installed_at = ?, not_installed_by = ? WHERE id = ?`, now, nullStr(actor), l.id); err != nil {
		return fmt.Errorf("inventory: mark not installed: %w", err)
	}
	if err := softwareEvent(ctx, tx, l.assetID, l.id, l.productKey, l.display, now, "marked_not_installed", l.version, "", "", actor); err != nil {
		return err
	}
	if err := s.settled(ctx, tx, o, l.assetID, l.id); err != nil {
		return err
	}
	from := swText(det.Display, det.Version, det.PkgVersion) + " (" + sourceClass(det.Source) + ")"
	return s.auditTx(ctx, tx, actor, "inventory.mark_not_installed", deviceName(ctx, tx, l.assetID)+": "+det.Display, from+" → not installed")
}

// settled settles the lines a person's change touched and announces it: the device's software changed, and its findings are
// matched again (a match event even when the keys stay: the version moved).
func (s *Service) settled(ctx context.Context, tx *sql.Tx, o *outbox, assetID string, lines ...string) error {
	now := s.now()
	for _, id := range lines {
		if _, err := s.settleLine(ctx, tx, id, now, nil); err != nil {
			return err
		}
	}
	return s.announceSoftware(ctx, tx, o, assetID)
}

// announceSoftware ends a change of a device's software lines: the device's fields are folded again, and findings is told to match
// the whole device again (inventory.software.changed, written with the change).
func (s *Service) announceSoftware(ctx context.Context, tx *sql.Tx, o *outbox, assetID string) error {
	moved, err := s.RecomputeAsset(ctx, tx, assetID) // a declared OS row may now be (or no longer be) the device's OS
	if err != nil {
		return err
	}
	if moved {
		o.add(EventAssetUpdated, AssetEvent{AssetID: assetID})
	}
	o.add(EventSoftwareChanged, AssetEvent{AssetID: assetID}) // findings matches the device again on it (#910)
	return nil
}

// editEntryTx writes the person's entry of a line: the version and package release they give, or another product.
// versionOnly is SetSoftwareVersion's edit: its own audit row ("7.2.5 → 7.4.8").
func (s *Service) editEntryTx(ctx context.Context, tx *sql.Tx, o *outbox, actor string, l lineRow, rs []Reading, e SoftwareEdit, cat *catEntry, versionOnly bool) (bool, error) {
	cur := entryOf(rs)
	base := Reading{}
	switch {
	case cur != nil:
		base = *cur
	default:
		if det := detectedOf(rs); det != nil {
			base = *det
		}
	}
	// the line as it reads now, for the audit trail
	var shownVersion, shownPkg, shownSource, shownDisplay string
	if err := tx.QueryRowContext(ctx, `SELECT ifnull(version, ''), ifnull(pkg_version, ''), source, display FROM inv_software WHERE id = ?`, l.id).
		Scan(&shownVersion, &shownPkg, &shownSource, &shownDisplay); err != nil {
		return false, fmt.Errorf("inventory: read software: %w", err)
	}
	next := Reading{Source: sourceManual, Display: base.Display, Version: base.Version, PkgVersion: base.PkgVersion, PkgSource: base.PkgSource, CPE: base.CPE,
		Packaged: base.Packaged, Confidence: 1, SetBy: actor}
	target := lineIdentity{productKey: l.productKey, line: l.line, install: l.install} // another train of the product: the same installation's line
	var catID lineIdentity
	if cat != nil {
		catID, _ = identify(SoftwareItem{Display: cat.display, Vendor: cat.vendor, Product: cat.product, KevKeys: cat.kev}, sourceManual)
	}
	other := cat != nil && catID.productKey != l.productKey
	if other { // another product: nothing of this one is known
		target = catID
		next.Display, next.CPE, next.Packaged, next.PkgSource, next.PkgVersion = cat.display, "", false, "", ""
	}
	if e.Version != nil && *e.Version != next.Version {
		next.Version = *e.Version
		if e.PkgVersion == nil {
			next.PkgVersion = "" // the release of another version is not known
		}
		// A name that states a release (ESXi "8.0 Update 3 (build 24022510)") must not place the person's release: the old name's
		// build would put a line typed alone ("8.0") back in the old update. When the old name reads the person's text as another
		// release than the product's own name does, the scheme names the new release from the product's own name.
		if p, ok := productid.ByKey(target.productKey); ok && p.Scheme != "" && p.Display != "" {
			byOld, _ := statedRelease(target.productKey, next.Version, next.Display)
			byOwn, _ := statedRelease(target.productKey, next.Version, p.Display)
			if byOld != byOwn {
				next.Display = p.Display
			}
		}
	}
	if e.PkgVersion != nil {
		next.PkgVersion = *e.PkgVersion
	}
	if next.PkgVersion == "" && !next.Packaged {
		next.PkgSource = ""
	}
	next.Version, next.Display = statedRelease(target.productKey, next.Version, next.Display)
	if other {
		target.line = trainOf(target.productKey, next.Version)
	} else if t := trainOf(l.productKey, next.Version); t != l.line && next.Version != "" {
		target.line = t // the person's version is another train of the product: its own line
	}
	same := cur != nil && cur.Version == next.Version && cur.PkgVersion == next.PkgVersion && cur.Display == next.Display
	if same && target.productKey == l.productKey && target.line == l.line && l.state == statePresent {
		return false, nil // nothing changes: no audit row, no rematch
	}
	now := s.now()
	next.FirstSeen, next.SeenAt = now, now
	lines := []string{l.id}
	if target.productKey == l.productKey && target.line == l.line {
		if l.state == stateNotInstalled { // the person now says what is installed
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET state = 'present', not_installed_at = NULL, not_installed_by = NULL WHERE id = ?`, l.id); err != nil {
				return false, fmt.Errorf("inventory: correct software: %w", err)
			}
		}
		if err := putReading(ctx, tx, l.id, next, itemEvidence{}); err != nil { // a person's edit: the entry follows its line
			return false, err
		}
		if err := softwareEvent(ctx, tx, l.assetID, l.id, l.productKey, next.Display, now, "entry_set", releaseText(shownVersion, shownPkg), releaseText(next.Version, next.PkgVersion), sourceManual, actor); err != nil {
			return false, err
		}
	} else {
		if target.vendor == "" { // the same product on another train keeps the line's names
			if err := tx.QueryRowContext(ctx, `SELECT vendor, product FROM inv_software WHERE id = ?`, l.id).Scan(&target.vendor, &target.product); err != nil {
				return false, fmt.Errorf("inventory: read software: %w", err)
			}
		}
		id, err := s.lineOf(ctx, tx, l.assetID, target, next, nil)
		if err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET state = 'present', not_installed_at = NULL, not_installed_by = NULL WHERE id = ? AND state = 'not_installed'`, id); err != nil {
			return false, fmt.Errorf("inventory: correct software: %w", err)
		}
		if err := putReading(ctx, tx, id, next, itemEvidence{}); err != nil {
			return false, err
		}
		if err := softwareEvent(ctx, tx, l.assetID, id, target.productKey, next.Display, now, "entry_set", "", releaseText(next.Version, next.PkgVersion), sourceManual, actor); err != nil {
			return false, err
		}
		if cur != nil && id != l.id { // the entry moved: this line is back to its sources (a line without a train that takes one stays)
			if _, err := tx.ExecContext(ctx, `DELETE FROM inv_software_reading WHERE software_id = ? AND source = 'manual'`, l.id); err != nil {
				return false, fmt.Errorf("inventory: correct software: %w", err)
			}
		}
		if other && detectedOf(rs) != nil && l.state == statePresent { // the sources' product is not what runs there
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET state = 'not_installed', not_installed_at = ?, not_installed_by = ? WHERE id = ?`, now, nullStr(actor), l.id); err != nil {
				return false, fmt.Errorf("inventory: correct software: %w", err)
			}
			if err := softwareEvent(ctx, tx, l.assetID, l.id, l.productKey, l.display, now, "marked_not_installed", l.version, "", "", actor); err != nil {
				return false, err
			}
		}
		if id != l.id {
			lines = append(lines, id)
		}
	}
	if err := s.settled(ctx, tx, o, l.assetID, lines...); err != nil {
		return false, err
	}
	if versionOnly {
		return true, s.auditTx(ctx, tx, actor, "inventory.set_software_version", deviceName(ctx, tx, l.assetID)+": "+shownDisplay,
			cmp.Or(cur.Version, "no version")+" → "+cmp.Or(next.Version, "no version"))
	}
	from := swText(shownDisplay, shownVersion, shownPkg) + " (" + sourceClass(shownSource) + ")"
	switch {
	case l.state == stateNotInstalled:
		from = "not installed"
	case cur != nil:
		from = swText(cur.Display, cur.Version, cur.PkgVersion)
	}
	return true, s.auditTx(ctx, tx, actor, "inventory.correct_software", deviceName(ctx, tx, l.assetID)+": "+shownDisplay, from+" → "+swText(next.Display, next.Version, next.PkgVersion))
}

// addEntryTx declares software on a device by hand (INV-4): the person's entry on the product's line. dup is the id of the line when
// the device already has the software from a source or a person (a guess is no duplicate: adding the product is how a person
// confirms it); the product without a version is any train of it the device has.
func (s *Service) addEntryTx(ctx context.Context, tx *sql.Tx, actor, assetID string, it SoftwareItem) (dup string, moved bool, err error) {
	id, version := s.ident(it, sourceManual)
	version, display := statedRelease(id.productKey, version, it.Display)
	now := s.now()
	r := Reading{Source: sourceManual, Display: display, Version: version, Confidence: 1, SetBy: actor, FirstSeen: now, SeenAt: now}
	var lineID, state string
	var guess bool
	cands, err := linesOf(ctx, tx, assetID, id.productKey, id.line)
	if err != nil {
		return "", false, err
	}
	other := ""
	if len(cands) > 0 { // the line a person's entry lands on (pickLine: of two installations, the one at the entry's release)
		other, _ = pickLine(cands, "", r, nil, nil)
	} else if version == "" { // the product without a version is any train of it the device has (lineOf)
		if other, err = productLine(ctx, tx, assetID, id.productKey, id.line, "", false); err != nil {
			return "", false, err
		}
	}
	err = sql.ErrNoRows
	if other != "" {
		err = tx.QueryRowContext(ctx, `SELECT s.id, s.state, `+guessLine+` FROM inv_software s WHERE s.id = ?`, other).Scan(&lineID, &state, &guess)
	}
	switch {
	case err == nil && state == statePresent && !guess:
		return lineID, false, nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return "", false, fmt.Errorf("inventory: check software: %w", err)
	}
	lineID, err = s.lineOf(ctx, tx, assetID, id, r, nil)
	if err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET state = 'present', not_installed_at = NULL, not_installed_by = NULL WHERE id = ? AND state = 'not_installed'`, lineID); err != nil {
		return "", false, fmt.Errorf("inventory: store software: %w", err)
	}
	if err := putReading(ctx, tx, lineID, r, evidenceOf(it, "")); err != nil {
		return "", false, err
	}
	if err := softwareEvent(ctx, tx, assetID, lineID, id.productKey, it.Display, now, "entry_set", "", version, sourceManual, actor); err != nil {
		return "", false, err
	}
	if _, err := s.settleLine(ctx, tx, lineID, now, map[[2]string][2]string{{sourceManual, ""}: {it.Vendor, it.Product}}); err != nil {
		return "", false, err
	}
	moved, err = s.RecomputeAsset(ctx, tx, assetID) // a declared OS row is the device's OS in the same transaction
	return "", moved, err
}

// RemoveSoftware takes back what a person said about a software line: the version they gave (the line is back to what its sources
// read; a line only the person declared is removed) or their "not installed". What a sensor or agent read is not removable.
func (s *Service) RemoveSoftware(ctx context.Context, actor, assetID, softwareID string) error {
	return s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		ok, err := assetExists(ctx, tx, assetID)
		if err != nil {
			return err
		}
		if !ok {
			return notFoundDevice()
		}
		l, err := lineOfDevice(ctx, tx, assetID, softwareID)
		if err != nil {
			return err
		}
		rs, err := readingsOf(ctx, tx, l.id)
		if err != nil {
			return err
		}
		entry := entryOf(rs)
		if entry == nil && l.state != stateNotInstalled {
			return badRequest("not_manual", "Only manually declared software can be removed. Software seen by a sensor or agent updates on the next scan.")
		}
		now := s.now()
		if l.state == stateNotInstalled { // clearing "not installed": the line is what its sources read again
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET state = 'present', not_installed_at = NULL, not_installed_by = NULL WHERE id = ?`, l.id); err != nil {
				return fmt.Errorf("inventory: clear not installed: %w", err)
			}
			if err := softwareEvent(ctx, tx, assetID, l.id, l.productKey, l.display, now, "unmarked", "", l.version, "", actor); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `DELETE FROM inv_software_reading WHERE software_id = ? AND source = 'manual'`, l.id); err != nil {
				return fmt.Errorf("inventory: remove software: %w", err)
			}
			if err := softwareEvent(ctx, tx, assetID, l.id, l.productKey, entry.Display, now, "entry_cleared", entry.Version, "", sourceManual, actor); err != nil {
				return err
			}
		}
		if err := s.settled(ctx, tx, o, assetID, l.id); err != nil {
			return err
		}
		if l.state == stateNotInstalled || detectedOf(rs) != nil { // clearing a correction (INV-41): the device is back to what its sources report
			return s.auditTx(ctx, tx, actor, "inventory.clear_software_correction", deviceName(ctx, tx, assetID)+": "+l.display, "back to detected")
		}
		return s.auditTx(ctx, tx, actor, "inventory.remove_software", deviceName(ctx, tx, assetID)+": "+l.display, "")
	})
}

// SetSoftwareVersion changes the version of a person's entry ("edit version": Accept on the device page's "the device reports X"
// hint, and findings' "I updated it"); "" removes the version. A line no person gave a version is not editable here: it changes with
// its source's next report (EditSoftware sets a version on any line). The device's findings are matched again after the commit.
func (s *Service) SetSoftwareVersion(ctx context.Context, actor, assetID, softwareID, version string) error {
	if err := s.requireDevice(ctx, assetID); err != nil { // 404 before 400, like AddSoftware
		return err
	}
	version = strings.TrimSpace(version)
	if version != "" && !versionRE.MatchString(version) {
		return badRequest("bad_version", "The version may only contain letters, digits, dots, hyphens and brackets, up to 40 characters. Example 7.2.5.")
	}
	return s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		ok, err := assetExists(ctx, tx, assetID)
		if err != nil {
			return err
		}
		if !ok {
			return notFoundDevice()
		}
		l, err := lineOfDevice(ctx, tx, assetID, softwareID)
		if err != nil {
			return err
		}
		rs, err := readingsOf(ctx, tx, l.id)
		if err != nil {
			return err
		}
		entry := entryOf(rs)
		if entry == nil {
			return badRequest("not_manual", "Only the version of manually declared software can be changed. Software seen by a sensor or agent updates on its next report.")
		}
		if entry.Version == version {
			return nil // nothing changes: no audit row, no rematch
		}
		v := version
		_, err = s.editEntryTx(ctx, tx, o, actor, l, rs, SoftwareEdit{Version: &v}, nil, true)
		return err
	})
}

// SoftwareDetected is what the sources read of a line a person gave a version or marked not installed (contract.ts
// SoftwareCorrection.detected).
type SoftwareDetected struct {
	ID         string  `json:"id"`
	Display    string  `json:"display"`
	Version    *string `json:"version"`
	PkgVersion *string `json:"pkg_version"`
	Source     string  `json:"source"`
	SeenAt     string  `json:"seen_at"`
}

// SoftwareCorrection is on a line a person gave a version or marked not installed: when, by whom, and what the sources read now.
type SoftwareCorrection struct {
	SetAt string `json:"set_at"`
	SetBy string `json:"set_by"`
	// Detected is the strongest reading of a source of the line; nil when only the person says it is there.
	Detected  *SoftwareDetected `json:"detected"`
	Disagrees bool              `json:"disagrees"` // the sources read another version or package release than the person's
	// Active: the person's value is in use. It always is: a newer reading ends an entry (it lapses), and a new reading ends a "not
	// installed" mark (the line is then shown as the sources read it, with no correction).
	Active bool `json:"active"`
	// NotInstalled: the person said the software is not installed (INV-41 (6)); it matches nothing while the mark holds.
	NotInstalled bool `json:"not_installed"`
}

// optional is a text as an optional field: nil when empty.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// correctionNote names a person's entry for the findings history: "it@acme.example corrected OpenSSH 10.2 (nmap) to OpenSSH
// 10.2p1 (package 10.2_p1-r1) on 17 Nov 2026" ("set OpenSSH to 10.2p1" when no source reads it); a "not installed" mark:
// "it@acme.example said OpenSSH 10.2 (nmap) is not installed on 17 Nov 2026".
func correctionNote(entry, det *Reading, display, setBy, setAt string, notInstalled bool, loc *time.Location) string {
	who := cmp.Or(setBy, "a person")
	if notInstalled {
		if det == nil {
			return who + " said " + display + " is not installed on " + correctionDay(setAt, loc)
		}
		return who + " said " + swText(det.Display, det.Version, "") + " (" + sourceClass(det.Source) + ") is not installed on " + correctionDay(setAt, loc)
	}
	if det == nil {
		return who + " set " + swText(entry.Display, entry.Version, entry.PkgVersion) + " on " + correctionDay(setAt, loc)
	}
	return who + " corrected " + swText(det.Display, det.Version, "") + " (" + sourceClass(det.Source) + ") to " + swText(entry.Display, entry.Version, entry.PkgVersion) +
		" on " + correctionDay(setAt, loc)
}

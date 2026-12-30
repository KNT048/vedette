package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/versionscheme"
)

// A software line (inv_software) is one installed software of a device: one product (core/productid), or one release train of a
// product whose trains install side by side. Its id never changes. Its readings (inv_software_reading) are what each source reads
// now; its effective columns are written only by settleLine, from Resolve, in the transaction that changed a reading. Its history
// is inv_software_event.

// lineIdentity is where a reading belongs: the product key, the train and the installation (installOf, "" when not known), and the
// names a new line takes.
type lineIdentity struct {
	productKey, line, install string
	vendor, product           string
}

// identify is the line of a software item a source sent and the version it reads. An agent names its products itself (it reads a
// package or program name with core/productid, and leaves a component of a product unnamed on purpose): an agent's item without a
// match key is a product of its own. Any other item is core/productid's product when the catalogue knows its name or CPE (its key,
// its train rule; a version the name states replaces one that is not the product's own release, ".NET Runtime - 6.0.25 (x64)" read
// as 48.100.4028) when its exploited-list names hold the item's first match key; else the product that first key belongs to
// (productid.ByKEV), else that key; else the key of its vendor and product. A person's entry whose own names the catalogue knows is
// that product unless its keys name another product of the catalogue (personNamed): "Red Hat" "OpenJDK" is Java whatever keys an
// older build gave it (every exploited product of the vendor), and "Eclipse Adoptium" "Temurin" is Java, not a product of its own.
func identify(it SoftwareItem, source string) (lineIdentity, string) {
	id := lineIdentity{vendor: it.Vendor, product: it.Product}
	version := releaseOf(it.Version)
	read := version
	var p productid.Product
	ok := false
	if !agentSource(source) || len(it.KevKeys) > 0 {
		p, ok = productid.ResolveStored(it.Vendor, it.Product, it.Display, it.CPE)
	}
	first := ""
	if len(it.KevKeys) > 0 {
		first = productid.NormalizeKey(it.KevKeys[0])
	}
	switch {
	case ok && p.Key != "" && (p.ID != "" || first == "") && (first == "" || slices.Contains(p.KEV, first)):
		id.productKey = p.Key
		if p.VersionNotOwn && source != sourceManual { // a person gives the product's own release ("Eclipse Temurin (OpenJDK)" 21.0.7)
			version = p.Version
		}
		id.line = p.Line(version)
	case ok && p.ID != "" && source == sourceManual && personNamed(it.KevKeys, p):
		id.productKey = p.Key
		if p.VersionNotOwn && source != sourceManual { // a person gives the product's own release ("Eclipse Temurin (OpenJDK)" 21.0.7)
			version = p.Version
		}
		id.line = p.Line(version)
	case first != "":
		// the product the item's own exploited-list name belongs to ("Edge and Internet Explorer" is Internet Explorer), else that name
		id.productKey = first
		if q, ok := productid.ByKEV(first); ok {
			id.productKey, id.line = q.Key, q.Line(version)
		}
	default:
		id.productKey = productid.Key(it.Vendor, it.Product)
		if p, ok := productid.ByKey(id.productKey); ok && agentSource(source) { // the agent's own name of a catalogue product
			id.line = p.Line(version)
		} else if agentSource(source) && !it.Packaged && !productid.SiteApp(it.Product, it.Vendor, version) {
			// a program no catalogue names: the release its name states (versionscheme.Named); a web site's title states none of its own
			version = versionscheme.Named(it.Display, version)
		}
	}
	if len(id.productKey) > 400 {
		id.productKey = id.productKey[:400]
	}
	if given := reallyRelease(it.Version); version == read && given != read {
		if _, _, ok := schemeStated(id.productKey, given, it.Display); ok {
			version = given // the product's scheme reads the text as given (statedRelease): a build that places the release stays
		}
	}
	return id, version
}

// statedRelease is the version and name a source or a person gave a line of productKey, written as every reader compares them: a
// Debian upstream version "X+reallyY" is the release Y it really is ("4.16.0-2+really2.41.3" is util-linux 2.41.3), a version with a
// token beside the release is that release (releaseOf: "v2.3.1" is 2.3.1); a product with a version scheme takes the scheme's form (core/versionscheme Stated: ESXi "8.0 U3" or "8.0.3 build 24022510" is version "8.0.3" named
// "VMware ESXi 8.0 Update 3 (build 24022510)", as the host states itself; DSM "7.2.1-69057 Update 5" is "7.2.1-69057-5"). Anything
// else is kept as given.
func statedRelease(productKey, version, display string) (string, string) {
	given := reallyRelease(version)
	// the scheme reads its own forms first: ESXi's "8.0.3 (24280767)" is Update 3b by its build, which releaseOf would drop
	v, d, ok := schemeStated(productKey, given, display)
	if !ok {
		version = releaseOf(given)
		if v, d, ok = schemeStated(productKey, version, display); !ok {
			return version, display
		}
	}
	if d == "" {
		return v, display
	}
	return v, d
}

// schemeStated is the version scheme's reading of a line of productKey (core/versionscheme Stated); ok is false when the product
// has no scheme or the scheme does not read the text.
func schemeStated(productKey, version, display string) (string, string, bool) {
	p, ok := productid.ByKey(productKey)
	if !ok || p.Scheme == "" {
		return "", "", false
	}
	sc, ok := versionscheme.Lookup(p.Scheme)
	if !ok {
		return "", "", false
	}
	return sc.Stated(version, display)
}

// releaseOf is the release a version a source or a person gave states: Debian's "X+reallyY" is Y (reallyRelease), and a version with
// a token beside the release is that release (core/versionscheme Reported: "zx 5.4.2", "v2.3.1", "4.2.9 (31207)"). The source's own
// text stays in its reading's item (itemEvidence). Anything else is returned as it is.
func releaseOf(version string) string {
	v, _ := versionscheme.Reported(reallyRelease(version))
	return v
}

// reallyRelease is the release a Debian upstream version "X+reallyY" really is: Y (the package went back to an older upstream release
// under a higher number, "4.16.0-2+really2.41.3"). Any other version is returned as it is.
func reallyRelease(version string) string {
	const really = "+really"
	if i := strings.Index(version, really); i > 0 && len(version) > i+len(really) && isDigit(version[i+len(really)]) {
		return version[i+len(really):]
	}
	return version
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// personNamed says a person's entry that the catalogue resolves to p is p: none of its match keys is an exploited-list name of another
// catalogue product (a person who picked the list's "Microsoft" "Edge and Internet Explorer" row named that list entry).
func personNamed(keys []string, p productid.Product) bool {
	for _, k := range keys {
		if q, ok := productid.ByKEV(k); ok && q.Key != p.Key {
			return false
		}
	}
	return true
}

// matchKeys are the exploited-list keys a line is matched by: the catalogue's keys of its product and its other names (an exploited
// list may name it so: "Synology" "DiskStation Manager (DSM)"), else its own key. A guess has none: it raises no finding until a
// person adds the software with its version.
func matchKeys(productKey string, guess bool) []string {
	if guess {
		return []string{}
	}
	if p, ok := productid.ByKey(productKey); ok && len(p.KEV) > 0 {
		out := slices.Clone(p.KEV)
		for _, k := range append(slices.Clone(p.Also), productKey) {
			if k = productid.NormalizeKey(k); !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
		return out
	}
	return []string{productKey}
}

// lineRow is a line as the write paths read it.
type lineRow struct {
	id, assetID, productKey, line, install, display, version, pkgVersion, source, state, notInstalledAt string
}

func readLine(ctx context.Context, q querier, id string) (lineRow, error) {
	var l lineRow
	err := q.QueryRowContext(ctx, `SELECT id, asset_id, product_key, line, install, display, ifnull(version, ''), ifnull(pkg_version, ''), source, state, ifnull(not_installed_at, '')
		FROM inv_software WHERE id = ?`, id).Scan(&l.id, &l.assetID, &l.productKey, &l.line, &l.install, &l.display, &l.version, &l.pkgVersion, &l.source, &l.state, &l.notInstalledAt)
	return l, err
}

const readingCols = `r.source, r.instance, r.display, ifnull(r.version, ''), ifnull(r.pkg_version, ''), ifnull(r.pkg_source, ''), ifnull(r.cpe, ''),
	ifnull(r.set_by, ''), r.packaged, r.confidence, r.first_seen, r.seen_at, r.addr_id`

func scanReading(sc interface{ Scan(...any) error }, extra ...any) (Reading, error) {
	var r Reading
	dst := append([]any{&r.Source, &r.Instance, &r.Display, &r.Version, &r.PkgVersion, &r.PkgSource, &r.CPE, &r.SetBy, &r.Packaged, &r.Confidence, &r.FirstSeen, &r.SeenAt, &r.Addr}, extra...)
	return r, sc.Scan(dst...)
}

// readingsOf reads the readings of one line.
func readingsOf(ctx context.Context, tx *sql.Tx, lineID string) ([]Reading, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+readingCols+` FROM inv_software_reading r WHERE r.software_id = ? ORDER BY r.source, r.instance, r.addr_id`, lineID)
	if err != nil {
		return nil, fmt.Errorf("inventory: read software readings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Reading
	for rows.Next() {
		r, err := scanReading(rows)
		if err != nil {
			return nil, fmt.Errorf("inventory: read software readings: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// lineOf finds the line of a device for an identity, or creates it (state present, its effective reading the first one, history
// "appeared", or "split" when the write's source read the build on another line before). A removed line found again comes back
// through settleLine. Of the device's lines of the identity's product and train, the one rule of installs.go chooses: in an agent's
// list, the line the item's build was read on before (pl.home) while no item of another installation took it; else pickLine: the
// line of the identity's installation (id.install, "" when not known), else a free line it claims, else a new one. Only an agent's
// reading claims an installation: another reading of a known one joins that installation's line, else it is a reading of none known.
// pl is the write of a list the reading is part of (nil for a write of one reading): the lines its other items took, the readings it
// replaces. In an agent's list a reading of no known installation joins only a line no item of another installation took, else a
// line of none known, else a new one: two items of one list are two installations.
//
// A version names a product's train; no version names the product only. So, for a product whose trains install side by side, a
// reading without a release (a person's entry without a version, a banner without one) and a train of the product are one line
// whenever the device has one of them: a reading without a release joins the device's line of the product (the newest seen), and
// the first train read of a product whose line holds only readings without a release becomes that line's train (renamed in place:
// its id, history and findings stay). A version-less line never stays beside the train a source reads, asking for a version.
func (s *Service) lineOf(ctx context.Context, tx *sql.Tx, assetID string, id lineIdentity, first Reading, pl *placing) (lineID string, err error) {
	k := id.install
	cands, err := linesOf(ctx, tx, assetID, id.productKey, id.line)
	if err != nil {
		return "", err
	}
	if k != "" && !agentSource(first.Source) && !slices.ContainsFunc(cands, func(c lineCand) bool { return c.install == k }) {
		k = "" // a person's entry names no installation of its own: it never claims or makes one
	}
	id.install = k
	agentList := pl != nil && pl.agent
	if len(cands) > 0 && strings.HasPrefix(k, installPackage) && !slices.ContainsFunc(cands, func(c lineCand) bool { return c.install == k }) {
		// a package whose builder another source on this device states (the box's list beside osquery on the box) is that installation
		line, stated, err := builderLine(ctx, tx, cands, first, pl)
		if err != nil {
			return "", err
		}
		if line != "" && pl.open(line, stated) {
			pl.take(line, stated)
			return line, nil
		}
	}
	if len(cands) > 0 {
		if agentList && pl.home != "" {
			if i := slices.IndexFunc(cands, func(c lineCand) bool { return c.id == pl.home }); i >= 0 && pl.open(pl.home, k) {
				c := cands[i]
				if k != "" && c.install != k && !weaker(k, c.install) && !slices.ContainsFunc(cands, func(o lineCand) bool { return o.install == k }) {
					// the same build under another key (another mirror, a repository it moved to): the line takes it
					if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET install = ? WHERE id = ?`, k, c.id); err != nil {
						return "", fmt.Errorf("inventory: name a software line's installation: %w", err)
					}
				}
				pl.take(c.id, k)
				return c.id, nil
			}
		}
		free := func(lineCand) bool { return false }
		if k != "" && !slices.ContainsFunc(cands, func(c lineCand) bool { return c.install == k }) {
			if free, err = freeFor(ctx, tx, cands, k, first, pl); err != nil {
				return "", err
			}
		}
		var avail func(lineCand) bool
		if agentList && k == "" {
			avail = func(c lineCand) bool { return len(pl.takenBy[c.id]) == 0 }
		}
		lineID, claim := pickLine(cands, k, first, free, avail)
		if lineID == "" && avail != nil { // every line is another item's: a line of no installation, which cannot be made twice
			var blank []lineCand
			for _, c := range cands {
				if c.install == "" {
					blank = append(blank, c)
				}
			}
			lineID, claim = pickLine(blank, "", first, nil, nil)
		}
		if claim && !weaker(k, installOfLine(cands, lineID)) {
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET install = ? WHERE id = ?`, k, lineID); err != nil {
				return "", fmt.Errorf("inventory: name a software line's installation: %w", err)
			}
		}
		if lineID != "" {
			pl.take(lineID, k)
			return lineID, nil
		}
	} else {
		switch other, err := productLine(ctx, tx, assetID, id.productKey, id.line, k, hasRelease(first)); {
		case err != nil:
			return "", err
		case other != "":
			// a line without a train takes the train read (renamed in place); either takes the installation when it has none
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET install = CASE WHEN install = '' THEN ?1 ELSE install END,
				line = CASE WHEN ?3 <> '' THEN ?3 ELSE line END WHERE id = ?2`, k, other, id.line); err != nil {
				return "", fmt.Errorf("inventory: name the software line's train: %w", err)
			}
			pl.take(other, k)
			return other, nil
		}
	}
	// a build the write's source read before on another line of the product and train (two builds stored on one line) is split off it
	var from []string
	if pl != nil && pl.before != nil && len(cands) > 0 {
		ids := make([]string, len(cands))
		for i, c := range cands {
			ids[i] = c.id
		}
		from = pl.before(first, ids)
	}
	kind, firstSeen := "appeared", first.SeenAt
	if len(from) > 0 {
		kind, firstSeen = "split", min(first.FirstSeen, first.SeenAt)
	}
	if lineID, err = insertLine(ctx, tx, assetID, id, first, kind, firstSeen); err != nil {
		return "", err
	}
	pl.take(lineID, k)
	if pl != nil && len(from) > 0 {
		pl.split[lineID] = splitFrom{reading: first, install: k, from: from}
	}
	return lineID, nil
}

// insertLine stores a new line of a device for an identity, its effective reading first, first seen at firstSeen, with the history
// row kind ("appeared", or "split" for a second installation of a product and train).
func insertLine(ctx context.Context, tx *sql.Tx, assetID string, id lineIdentity, first Reading, kind, firstSeen string) (string, error) {
	lineID := store.NewID("s")
	vendor, product := clip(id.vendor, maxSwField), clip(id.product, maxSwField)
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_software (id, asset_id, product_key, line, install, display, vendor, product, cpe, version, pkg_version, pkg_source, packaged,
		source, set_by, confidence, seen_at, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		lineID, assetID, id.productKey, id.line, clip(id.install, maxInstall), clip(first.Display, maxSwField), vendor, product, nullStr(first.CPE), nullStr(first.Version), nullStr(first.PkgVersion),
		nullStr(first.PkgSource), first.Packaged, first.Source, nullStr(first.SetBy), first.Confidence, first.SeenAt, firstSeen, first.SeenAt); err != nil {
		return "", fmt.Errorf("inventory: store software line: %w", err)
	}
	actor := first.SetBy
	if !first.entry() {
		actor = ""
	}
	if err := softwareEvent(ctx, tx, assetID, lineID, id.productKey, first.Display, first.SeenAt, kind, "", first.Version, first.Source, actor); err != nil {
		return "", err
	}
	return lineID, nil
}

// productLine is the device's other line of a product with trains that a reading of installation k belongs to (lineOf): for a train
// (train set), the product's line without a train that holds no reading with a release; for a reading without a release (train "" and
// no release), the product's line of a train, present first, the newest seen. A line of another known installation is not one when k
// is known; the line of k comes first. "" when none, or when the product has no trains.
func productLine(ctx context.Context, tx *sql.Tx, assetID, productKey, train, k string, release bool) (string, error) {
	var q string
	switch p, ok := productid.ByKey(productKey); {
	case !ok || p.Trains == productid.TrainsNone:
		return "", nil
	case train != "":
		q = `SELECT s.id FROM inv_software s WHERE s.asset_id = ?1 AND s.product_key = ?2 AND s.line = '' AND (?3 = '' OR s.install IN (?3, ''))
			AND NOT EXISTS (SELECT 1 FROM inv_software_reading r WHERE r.software_id = s.id AND (r.version IS NOT NULL OR r.pkg_version IS NOT NULL))
			ORDER BY s.install = ?3 DESC, s.first_seen, s.id LIMIT 1`
	case !release:
		q = `SELECT s.id FROM inv_software s WHERE s.asset_id = ?1 AND s.product_key = ?2 AND s.line <> '' AND (?3 = '' OR s.install IN (?3, ''))
			ORDER BY s.install = ?3 DESC, s.state = 'present' DESC, s.last_seen DESC, s.id LIMIT 1`
	default:
		return "", nil
	}
	var id string
	if err := tx.QueryRowContext(ctx, q, assetID, productKey, k).Scan(&id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("inventory: read software line: %w", err)
	}
	return id, nil
}

// itemEvidence is what a source sent of a reading as identify read it (inv_software_reading.item_*): its vendor and product names,
// its version before the catalogue read a release from its name, its first exploited-list key, and its instance before two installs
// of one train were told apart (readingsOfList). The reading keeps its name and CPE itself. It is kept so that an update of the
// product catalogue identifies the reading again without the source reading the device again (reidentify.go). ok is false when it
// is not kept: a reading written by an earlier build, a person's edit of a line, a stated OS; such a reading follows its line.
type itemEvidence struct {
	vendor, product, version, kev, instance string
	meta                                    string // pkg_meta (pkgmeta.go): who built the package, "" when not known
	ok                                      bool
}

// Bounds of the kept item: identify reads no longer name (productid), and checkItem refuses longer values.
const (
	maxEvidenceVersion = 400
	maxEvidenceKey     = 400
	maxInstance        = 120
)

// evidenceOf is the evidence of an item a source sent, with the instance the reading takes before two installs are told apart.
func evidenceOf(it SoftwareItem, instance string) itemEvidence {
	kev := ""
	if len(it.KevKeys) > 0 {
		kev = it.KevKeys[0]
	}
	return itemEvidence{vendor: clip(it.Vendor, maxSwField), product: clip(it.Product, maxSwField), version: clip(it.Version, maxEvidenceVersion),
		kev: clip(kev, maxEvidenceKey), instance: clip(instance, maxInstance), ok: true}
}

// item is the item identify reads again for reading r.
func (e itemEvidence) item(r Reading) SoftwareItem {
	it := SoftwareItem{Display: r.Display, Vendor: e.vendor, Product: e.product, Version: e.version, CPE: r.CPE}
	if e.kev != "" {
		it.KevKeys = []string{e.kev}
	}
	return it
}

// evidenceCols are the kept item of a reading r, as scanEvidence reads them.
const evidenceCols = `r.item_vendor, r.item_product, ifnull(r.item_version, ''), ifnull(r.item_kev, ''), ifnull(r.item_instance, ''), ifnull(r.pkg_meta, '')`

// evidenceDest are the scan destinations of evidenceCols; done turns what they read into the evidence.
func evidenceDest() (dst []any, done func() itemEvidence) {
	var vendor, product sql.NullString
	var e itemEvidence
	return []any{&vendor, &product, &e.version, &e.kev, &e.instance, &e.meta}, func() itemEvidence {
		e.vendor, e.product, e.ok = vendor.String, product.String, vendor.Valid && product.Valid
		if !e.ok {
			return itemEvidence{}
		}
		return e
	}
}

// putReading writes one reading of a line: a new one, or the same source and instance read again. first_seen stays while the
// release stays (version and package release); a new release is a new reading (the lapse and "not installed" rules read it). ev is
// what the source sent (itemEvidence); without it the reading keeps none.
func putReading(ctx context.Context, tx *sql.Tx, lineID string, r Reading, ev itemEvidence) error {
	var vendor, product, version, kev, inst, meta any // NULL: not kept
	if ev.ok {
		vendor, product, version, kev, inst = ev.vendor, ev.product, ev.version, ev.kev, ev.instance
		if ev.meta != "" {
			meta = ev.meta
		}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO inv_software_reading (software_id, source, instance, display, version, pkg_version, pkg_source, packaged, cpe, confidence, set_by, first_seen, seen_at, addr_id,
			item_vendor, item_product, item_version, item_kev, item_instance, pkg_meta)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
		ON CONFLICT (software_id, source, instance, addr_id) DO UPDATE SET
			first_seen = CASE WHEN ifnull(inv_software_reading.version, '') = ifnull(excluded.version, '') AND ifnull(inv_software_reading.pkg_version, '') = ifnull(excluded.pkg_version, '')
				AND excluded.source <> 'manual' THEN inv_software_reading.first_seen ELSE excluded.first_seen END,
			display = excluded.display, version = excluded.version, pkg_version = excluded.pkg_version, pkg_source = excluded.pkg_source, packaged = excluded.packaged,
			cpe = excluded.cpe, confidence = excluded.confidence, set_by = excluded.set_by, seen_at = excluded.seen_at,
			item_vendor = excluded.item_vendor, item_product = excluded.item_product, item_version = excluded.item_version, item_kev = excluded.item_kev,
			item_instance = excluded.item_instance, pkg_meta = excluded.pkg_meta`,
		lineID, r.Source, r.Instance, clip(r.Display, maxSwField), nullStr(r.Version), nullStr(r.PkgVersion), nullStr(r.PkgSource), r.Packaged, nullStr(r.CPE), r.Confidence,
		nullStr(r.SetBy), r.FirstSeen, r.SeenAt, r.Addr, vendor, product, version, kev, inst, meta)
	if err != nil {
		return fmt.Errorf("inventory: store software reading: %w", err)
	}
	return nil
}

// softwareEvent appends one row to a line's history.
func softwareEvent(ctx context.Context, tx *sql.Tx, assetID, lineID, productKey, display, ts, kind, from, to, source, actor string) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_software_event (asset_id, software_id, product_key, display, ts, kind, from_version, to_version, source, actor)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, assetID, lineID, productKey, clip(display, maxSwField), ts, kind, nullStr(from), nullStr(to), nullStr(source), nullStr(actor)); err != nil {
		return fmt.Errorf("inventory: record software history: %w", err)
	}
	return nil
}

// settled is what settleLine changed on a line.
type settled struct {
	changed bool   // the effective value or the state moved
	lapsed  string // the audit detail of a lapsed entry ("" when none)
	kept    string // the audit detail of an entry a later, other reading did not replace ("" when none)
}

// settleLine runs the resolver on one line and stores its answer, with the history of what moved. names, when set, gives the
// vendor and product the effective reading's source wrote in this transaction (they become the line's names).
func (s *Service) settleLine(ctx context.Context, tx *sql.Tx, lineID, now string, names map[[2]string][2]string) (settled, error) {
	var out settled
	l, err := readLine(ctx, tx, lineID)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	} else if err != nil {
		return out, fmt.Errorf("inventory: read software line: %w", err)
	}
	readings, err := readingsOf(ctx, tx, lineID)
	if err != nil {
		return out, err
	}
	res := Resolve(LineState{State: l.state, NotInstalledAt: l.notInstalledAt}, readings)
	if res.Lapsed != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_software_reading WHERE software_id = ? AND source = 'manual'`, lineID); err != nil {
			return out, fmt.Errorf("inventory: lapse the entry: %w", err)
		}
		e, b := res.Lapsed, res.LapsedBy
		if err := softwareEvent(ctx, tx, l.assetID, lineID, l.productKey, e.Display, now, "entry_lapsed", e.Version, b.Version, b.Source, ""); err != nil {
			return out, err
		}
		out.lapsed = swText(e.Display, e.Version, e.PkgVersion) + " → " + swText(b.Display, b.Version, b.PkgVersion) + " (" + sourceClass(b.Source) + ")"
		out.changed = true
		osEnded := false
		if e.Instance == instanceOS { // the entry was the person's OS of the device (syncStatedOS): it ends with it, or it would come back
			if osEnded, err = s.endOSCorrection(ctx, tx, l.assetID, lineID, b, now); err != nil {
				return out, err
			}
		}
		if !osEnded { // the person is told once, on the line (INV-73); the person's OS is told at the OS (endOSCorrection)
			if err := recordReplaced(ctx, tx, replacedRow{assetID: l.assetID, softwareID: lineID, field: replacedSoftware, display: e.Display,
				entered: releaseText(e.Version, e.PkgVersion), enteredBy: e.SetBy, enteredAt: e.FirstSeen, reads: releaseText(b.Version, b.PkgVersion),
				source: sourceClass(b.Source), at: now}); err != nil {
				return out, err
			}
		}
	} else if en := entryOf(readings); en != nil {
		// a person's value on the line now: the notes of an earlier lapse are answered (INV-73)
		if err := endReplacedLine(ctx, tx, lineID, en.FirstSeen, now); err != nil {
			return out, err
		}
	}
	if l.state == stateNotInstalled && l.notInstalledAt != "" {
		if err := endReplacedLine(ctx, tx, lineID, l.notInstalledAt, now); err != nil {
			return out, err
		}
	}
	if res.Unmarked {
		if err := softwareEvent(ctx, tx, l.assetID, lineID, l.productKey, l.display, now, "unmarked", "", res.Effective.Version, res.Effective.Source, ""); err != nil {
			return out, err
		}
	}
	switch {
	case res.State == stateRemoved && l.state != stateRemoved:
		if err := softwareEvent(ctx, tx, l.assetID, lineID, l.productKey, l.display, now, "removed", l.version, "", "", ""); err != nil {
			return out, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET state = 'removed', removed_at = ?, differs = 0 WHERE id = ?`, now, lineID); err != nil { // a person's mark stays
			return out, fmt.Errorf("inventory: remove software line: %w", err)
		}
		out.changed = true
		return out, nil
	case res.State == stateRemoved:
		return out, nil
	case l.state == stateRemoved:
		if err := softwareEvent(ctx, tx, l.assetID, lineID, l.productKey, res.Effective.Display, now, "reappeared", "", res.Effective.Version, res.Effective.Source, ""); err != nil {
			return out, err
		}
		out.changed = true
	}
	e := res.Effective
	if kept, err := keptEntry(ctx, tx, l, lineID, e, readings, now); err != nil {
		return out, err
	} else if kept != "" {
		out.kept = kept
	}
	if l.state != stateRemoved && (e.Version != l.version || e.PkgVersion != l.pkgVersion) {
		// the history names a release a person can read: a package release equal to the version reads as the version, so a change
		// that only adds or drops such a copy is no version change to tell ("15.1R7.9 → 15.1R7.9" says nothing)
		if from, to := releaseText(l.version, l.pkgVersion), releaseText(e.Version, e.PkgVersion); from != to {
			if err := softwareEvent(ctx, tx, l.assetID, lineID, l.productKey, e.Display, now, "version_changed", from, to, e.Source, e.SetBy); err != nil {
				return out, err
			}
		}
		out.changed = true
	}
	if e.Source != l.source || res.State != l.state || res.Unmarked {
		out.changed = true
	}
	lastSeen := ""
	for _, r := range readings {
		lastSeen = max(lastSeen, r.SeenAt)
	}
	notInstalled := "CASE WHEN ?12 = 'not_installed' THEN not_installed_at END"
	set := `UPDATE inv_software SET display = ?1, cpe = ?2, version = ?3, pkg_version = ?4, pkg_source = ?5, packaged = ?6, source = ?7, set_by = ?8, confidence = ?9,
		seen_at = ?10, differs = ?11, state = ?12, removed_at = NULL, not_installed_at = ` + notInstalled + `,
		not_installed_by = CASE WHEN ?12 = 'not_installed' THEN not_installed_by END, last_seen = max(last_seen, ?13)`
	args := []any{clip(e.Display, maxSwField), nullStr(e.CPE), nullStr(e.Version), nullStr(e.PkgVersion), nullStr(e.PkgSource), e.Packaged, e.Source, nullStr(e.SetBy), e.Confidence,
		e.SeenAt, res.Differs, res.State, cmpOr(lastSeen, now)}
	if vp, ok := names[[2]string{e.Source, e.Instance}]; ok {
		set += `, vendor = ?14, product = ?15`
		args = append(args, clip(vp[0], maxSwField), clip(vp[1], maxSwField))
	}
	if _, err := tx.ExecContext(ctx, set+` WHERE id = ?`+fmt.Sprint(len(args)+1), append(args, lineID)...); err != nil {
		return out, fmt.Errorf("inventory: store software line: %w", err)
	}
	// a person's answer about the line's system holds while the evidence it was given against does (INV-60)
	lapsed, err := lapsePlatforms(ctx, tx, l.assetID, now, lineID)
	if err != nil {
		return out, err
	}
	out.changed = out.changed || lapsed
	return out, nil
}

// keptEntry records, once per reading, that a source read the line after a person's entry and the entry stays (the reading is not newer,
// INV-52): the history line "entry_kept" (from the reading's release to the entry's, by that source) and the audit detail it returns
// ("chrony 4.9 kept: agent read 4.8"). Nothing when the effective value is no entry, when no other source read the line since the entry
// was set, when that reading says what the entry says, or when the same source's same release was already recorded as kept since then.
func keptEntry(ctx context.Context, tx *sql.Tx, l lineRow, lineID string, e Reading, readings []Reading, now string) (string, error) {
	if !e.entry() || l.state == stateRemoved {
		return "", nil
	}
	var later *Reading // the newest other reading made after the entry
	for i := range readings {
		r := &readings[i]
		if r.entry() || r.guess() || r.SeenAt <= e.SeenAt || r.Version == "" || r.Version == e.Version && r.PkgVersion == e.PkgVersion {
			continue
		}
		if newerRelease(r.Version, r.PkgVersion, e.Version, e.PkgVersion) {
			continue // a newer reading the person saw when they set their version (first seen before it): not "not newer"
		}
		if later == nil || r.SeenAt > later.SeenAt {
			later = r
		}
	}
	if later == nil {
		return "", nil
	}
	from := releaseText(later.Version, later.PkgVersion)
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM inv_software_event WHERE software_id = ? AND kind = 'entry_kept' AND source = ? AND from_version = ? AND ts >= ?`,
		lineID, later.Source, from, e.SeenAt).Scan(&n); err != nil {
		return "", fmt.Errorf("inventory: read software history: %w", err)
	}
	if n > 0 {
		return "", nil
	}
	if err := softwareEvent(ctx, tx, l.assetID, lineID, l.productKey, e.Display, now, "entry_kept", from, releaseText(e.Version, e.PkgVersion), later.Source, ""); err != nil {
		return "", err
	}
	return swText(e.Display, e.Version, e.PkgVersion) + " kept: " + sourceClass(later.Source) + " read " + swText(later.Display, later.Version, later.PkgVersion) +
		", not newer than the version a person entered", nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// releaseText is a version with its package release, as the history keeps it ("10.2p1 (1:10.2p1-2ubuntu3.8)").
func releaseText(version, pkg string) string {
	if pkg == "" || pkg == version {
		return version
	}
	return strings.TrimSpace(version + " (" + pkg + ")")
}

// endOSCorrection ends a person's OS of a device whose stated-OS line a newer reading outgrew (Resolve rule 1): the manual OS
// observation goes, the device's columns are folded again, and the audit trail says so as for lapseOS; the person is told once, at
// the device's OS (INV-73, the note keeps the line). ended is false when the device has no OS a person set.
func (s *Service) endOSCorrection(ctx context.Context, tx *sql.Tx, assetID, lineID string, by *Reading, now string) (ended bool, err error) {
	person, setAt, setBy, ok, err := manualOS(ctx, tx, assetID)
	if err != nil || !ok {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_observation WHERE asset_id = ? AND field = 'os' AND source = 'manual'`, assetID); err != nil {
		return false, fmt.Errorf("inventory: lapse the corrected OS: %w", err)
	}
	if _, err := s.recomputeColumns(ctx, tx, assetID); err != nil {
		return false, err
	}
	reads := swText(by.Display, by.Version, by.PkgVersion)
	if err := recordReplaced(ctx, tx, replacedRow{assetID: assetID, softwareID: lineID, field: replacedOS, display: person, entered: person, enteredBy: setBy,
		enteredAt: setAt, reads: reads, source: sourceClass(by.Source), at: now}); err != nil {
		return false, err
	}
	return true, s.auditTx(ctx, tx, systemActor, "inventory.os_correction_lapsed", deviceName(ctx, tx, assetID), person+" → "+reads+" ("+sourceClass(by.Source)+")")
}

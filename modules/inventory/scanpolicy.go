package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/store"
)

// ScanDecision is the answer of ScanPolicy: may the box probe this device actively, and how fast.
type ScanDecision struct {
	Allowed bool
	Rate    int    // packets per second; 1 for the one gentle scan of a fragile device
	Reason  string // see the Reason* constants
	// Careful is set by VulnScanPolicy only (false from ScanPolicy): the device is fragile or its kind is still unknown, so a caller
	// should go gently even when the decision allows the normal rate (the safe side). IP: the address the decision was made for, from
	// the same read; zero when the decision is a refusal a person's consent cannot cross. A caller compares it with the address its
	// job would use: the scope belongs to the device at that address, never to an address alone.
	Careful bool
	IP      netip.Addr
	// Scope is the device's place in the automatic scope (ScopeOf's reason: inside_network, included, outside_networks, by_hand,
	// turned_off, excluded, ...), "" from SNMPPolicy. Reason keeps the words every reader of a refusal has always shown (an address
	// outside the networks and an excluded one are both out_of_scope there); Scope tells them apart.
	Scope string
	// Consentable: the refusal is one a person's explicit pick crosses with per-device consent for that run (the device's network
	// scan turned off, added by hand, outside the automatic scope, its address in doubt), and nothing else refuses the device ("never
	// scan" set by a person, the exclusions, the box, ignored, no or a non-local address, the switches and the commitment never cross).
	// The inventory does not know about consent: the module that holds it (sensor-active for a person's check, scan for a
	// vulnerability check) decides with it.
	Consentable bool
	// Fragile, Unclassified and Never are set by ScanPolicy only, for every device that passed origin, address and scope: the device
	// is fragile, its kind is still unknown, a person set regular_scan=never. sensor-active's identification for Scan now picks its
	// scan shape from them, and refuses Never.
	Fragile, Unclassified, Never bool
	// VersionsOnly is set by ScanPolicy only, on a refusal of an unclassified device after its gentle scan (Allowed stays false): an
	// applied type that is not careful says what the device most likely is, so its services' versions may be read (-sV, no -O) at a
	// quarter of the rate (Rate), at most once a week (INV-8). Every other scan stays refused.
	VersionsOnly bool
}

// Reasons of a ScanDecision.
const (
	ReasonOK                 = "ok"
	ReasonFirstGentleScan    = "first_gentle_scan" // One scan at the lowest speed, then passive only
	ReasonDeclaredByHand     = "declared_by_hand"  // INV-5
	ReasonNoIP               = "no_ip"
	ReasonScanningOff        = "scanning_off"         // active.enabled is false
	ReasonScopeNotConfirmed  = "scope_not_confirmed"  // INV-7
	ReasonOutOfScope         = "out_of_scope"         // outside lan_ranges or in the exclusions
	ReasonFragilePassiveOnly = "fragile_passive_only" // fragile, after the first scan
	// ReasonUnclassifiedPassiveOnly: the kind is still unknown after the first scan, so the device may be
	// fragile; nothing heavier than the gentle scan until passive data, the gentle scan's results or a person
	// set its kind.
	ReasonUnclassifiedPassiveOnly = "unclassified_passive_only"
	// ReasonBox: the machine Vedette runs on is not scanned on its own: never by sensor-active (discovery, sweeps) nor by a
	// schedule or a KEV rescan; only a person's pick in Scan now scans it (VulnScanPolicy explicit).
	ReasonBox = "box"
	// ReasonRegularScanNever: a person chose "never" for this device, for any kind: after the one gentle scan
	// it is passive only (conservative, like a per-asset "do not scan" in OT scanners).
	ReasonRegularScanNever = "regular_scan_never"
	// ReasonSNMPOff: a person turned SNMP off for this device on its Sources card. SNMPPolicy only: ScanPolicy answers a
	// network scan turned off as ReasonRegularScanNever, the words every reader of a scan refusal already shows.
	ReasonSNMPOff = "snmp_off"
	// ReasonExcluded: the address is on the exclusion list, which nothing active ever touches. SNMPPolicy only: SNMP is not bound by
	// lan_ranges, so its refusal names the exclusions alone; ScanPolicy answers ReasonOutOfScope for both (Scope tells them apart).
	ReasonExcluded = "excluded"
)

// The per-device setting of one active source (inv_asset.scan_source, snmp_source). "" is the default: on for a device a sensor
// found, off for one added by hand.
const (
	SourceOn  = "on"
	SourceOff = "off"
	// SourceDefault is a person's choice to clear the stored setting (PUT /inventory/devices/{id}/sources): never stored itself.
	SourceDefault = "default"
)

// ScanPolicy decides whether sensor-active may probe a device by itself (PRE-3, POST-3; INV-5, 7, 8): only a device in the automatic
// scope (ScopeOf: inside a network, or included as a device wherever its address is now; never the box or a decoy, an ignored device,
// an excluded or non-local address, a device whose network scan a person turned off, nor one added by hand until a person turns its
// network scan on), with active scanning on and the scope commitment given. A fragile device, and one whose kind is still unknown
// (it may be fragile), gets one gentle scan when first seen and then only if regular scans are allowed for it (regular_scan "never"
// beats the type setting; an unknown kind is in no type setting); "never" means never for every kind, after the one gentle scan.
// A refusal a person's pick may cross with consent is marked Consentable, with the device's facts (Fragile, Unclassified, Never, IP)
// filled for the shape of that check. The time window is the scheduler's business, not this function's.
func (s *Service) ScanPolicy(ctx context.Context, assetID string) (ScanDecision, error) {
	f, st, err := s.scanFacts(ctx, assetID)
	if err != nil {
		return ScanDecision{}, err
	}
	box, err := s.BoxIPs(ctx)
	if err != nil {
		return ScanDecision{}, err
	}
	return decideScan(f, st, box), nil
}

// decideScan is ScanPolicy's rule over the device row f: the device's own state that no switch changes (the box, ignored, no address),
// then the box's switches, then the rest of the automatic scope, then the device's own rules (afterScope).
func decideScan(f scanFacts, st Settings, box []netip.Addr) ScanDecision {
	sc := ScopeOf(f, st, box)
	refuse := func(reason string) ScanDecision {
		d := deny(reason)
		d.Scope = sc.Reason
		d.Fragile, d.Unclassified, d.Never = f.fragile, f.kind == "unknown", f.regular == "never"
		if consentReason(sc.Reason) && !d.Never {
			d.Consentable, d.IP = true, f.addr
		}
		return d
	}
	switch {
	case sc.Reason == ScopeBox, sc.Reason == ScopeIgnored, sc.Reason == ScopeNoIP:
		return refuse(compatReason(sc.Reason))
	case !st.Active.Enabled:
		d := deny(ReasonScanningOff)
		d.Scope = sc.Reason
		return d
	case st.ScopeConfirmedAt == nil:
		d := deny(ReasonScopeNotConfirmed)
		d.Scope = sc.Reason
		return d
	case !sc.On:
		return refuse(compatReason(sc.Reason))
	}
	d := afterScope(st, f)
	d.Fragile, d.Unclassified, d.Never = f.fragile, f.kind == "unknown", f.regular == "never"
	d.Scope, d.IP = sc.Reason, f.addr
	if d.Reason == ReasonUnclassifiedPassiveOnly && !d.Never && f.likely != "" && !st.carefulType(f.likely) {
		d.VersionsOnly, d.Rate = true, max(1, st.Active.Rate/4)
	}
	return d
}

// SNMPPolicy is ScanPolicy for the SNMP reads of sensor-active: the same rules, with the device's SNMP setting in place of its
// network scan setting. SNMP off refuses with ReasonSNMPOff; a device added by hand is read only once a person turned its SNMP on. Its
// network scan setting does not matter here: a device may be read with SNMP and never port-scanned. sensor-active adds its own SNMP
// rules on top (a fragile device is read, the box never, only approved devices, the credential's own scope). Inside lan_ranges the
// credential's "Send only to" list decides, as before; outside them only a device whose SNMP a person turned on is read (the
// person administers the device); the exclusions always win (ReasonExcluded), and the scan switch and the scope
// commitment hold too.
func (s *Service) SNMPPolicy(ctx context.Context, assetID string) (ScanDecision, error) {
	f, st, err := s.scanFacts(ctx, assetID)
	if err != nil {
		return ScanDecision{}, err
	}
	if f.snmpSrc == SourceOff && !f.isBox { // an ignored device reads its SNMP as off (effectiveSNMP)
		return deny(ReasonSNMPOff), nil
	}
	return decideSNMP(f, st, f.snmpSrc), nil
}

// decideSNMP is the SNMP policy for a device whose SNMP setting is not off: src is "on" or "" (the default). Outside lan_ranges only a
// stored "on"; the exclusions always.
func decideSNMP(f scanFacts, st Settings, src string) ScanDecision {
	switch {
	case f.isBox:
		return deny(ReasonBox)
	case f.origin == "manual" && src != SourceOn:
		return deny(ReasonDeclaredByHand)
	case !f.addr.IsValid():
		return deny(ReasonNoIP)
	case !st.Active.Enabled:
		return deny(ReasonScanningOff)
	case st.ScopeConfirmedAt == nil:
		return deny(ReasonScopeNotConfirmed)
	case st.Excluded(f.addr):
		return deny(ReasonExcluded)
	// Outside lan_ranges SNMP reads only a device whose SNMP a person turned on (stored "on"): a credential's scope alone,
	// or the default "on" of a discovered device, never reaches past the LAN ranges, so no credential saved before per-device SNMP existed starts reading
	// there by itself. Inside them the credential's scope decides, as before.
	case !st.InScope(f.addr) && src != SourceOn:
		return deny(ReasonOutOfScope)
	}
	d := afterScope(st, f)
	d.Fragile, d.Unclassified, d.Never = f.fragile, f.kind == "unknown", f.regular == "never"
	return d
}

// VulnScanPolicy decides whether the vulnerability scanner (module scan) may probe a device. It is
// ScanPolicy without the sensor-active switch (scan has its own) and with two more inputs: explicit, true when a
// person picked this very device in "Scan now" (that pick is the consent, audited by the caller), and consented, true when that person
// also consented to scanning it although the automatic scope leaves it out (the consent dialog: implies explicit).
//
// Always refused: no IP, scope not confirmed, the box's decoys, an ignored device, a non-local or excluded address and
// regular_scan=never. Outside the automatic scope (a network scan turned off, a device added by hand whose network scan nobody turned
// on, outside the networks, an address in doubt: INV-5) it is refused unless consented, and the refusal says Consentable. A device
// included as one, or added by hand with its network scan on, is scanned like a discovered one inside a network.
// The box itself is refused unless explicit: a person may scan it, nothing automatic does; picked, it goes through
// the same checks as any device and runs at the normal rate.
// A fragile device and an unclassified one (kind unknown) are refused for schedules and the KEV rescan (explicit=false), and
// allowed when explicit, at a quarter of the configured rate (Active.Rate, packets per second, at least 1). regular_scan=allow,
// or a kind in regular_scan_kinds, lets a fragile or unclassified device be scanned at the normal rate without a pick (INV-8).
// It never calls MarkFirstScan: the one gentle scan belongs to discovery.
func (s *Service) VulnScanPolicy(ctx context.Context, assetID string, explicit, consented bool) (ScanDecision, error) {
	f, st, err := s.scanFacts(ctx, assetID)
	if err != nil {
		return ScanDecision{}, err
	}
	box, err := s.BoxIPs(ctx)
	if err != nil {
		return ScanDecision{}, err
	}
	return decideVuln(f, st, box, explicit, consented), nil
}

// MaxPolicyBatch is the most ids VulnScanPolicies takes; more is refused (ErrInvalid), not truncated.
const MaxPolicyBatch = 4096

// VulnScanPolicies is VulnScanPolicy for many devices with one settings read and one device query. A device
// that does not exist (deleted since the caller listed it) is absent from the map; it does not fail the batch.
func (s *Service) VulnScanPolicies(ctx context.Context, assetIDs []string, explicit, consented bool) (map[string]ScanDecision, error) {
	if len(assetIDs) > MaxPolicyBatch {
		return nil, invalid("at most %d devices per policy read, got %d", MaxPolicyBatch, len(assetIDs))
	}
	out := make(map[string]ScanDecision, len(assetIDs))
	if len(assetIDs) == 0 {
		return out, nil
	}
	db := s.db.Reader()
	st, err := loadSettings(ctx, db)
	if err != nil {
		return nil, err
	}
	box, err := s.BoxIPs(ctx)
	if err != nil {
		return nil, err
	}
	args := make([]any, 0, len(assetIDs)+1)
	args = append(args, s.doubtCutoff())
	for _, id := range assetIDs {
		args = append(args, id)
	}
	// only constants and "?" placeholders are concatenated; the ids are bound
	rows, err := db.QueryContext(ctx, `SELECT id, `+scanCols+` FROM inv_asset WHERE id IN (?`+strings.Repeat(",?", len(assetIDs)-1)+`)`, args...) //nolint:gosec // G202: see above
	if err != nil {
		return nil, fmt.Errorf("inventory: read devices: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var f scanFacts
		if err := f.scan(rows, &id); err != nil {
			return nil, fmt.Errorf("inventory: read devices: %w", err)
		}
		out[id] = decideVuln(f, st, box, explicit, consented)
	}
	return out, rows.Err()
}

// decideVuln is VulnScanPolicy's rule over the device row f. The box itself is a person's own pick (explicit): its scope is then
// decided as any device's; its decoys never are.
func decideVuln(f scanFacts, st Settings, box []netip.Addr, explicit, consented bool) ScanDecision {
	explicit = explicit || consented
	g := f
	if f.isBox && explicit {
		g.isBox = false
		box = slices.DeleteFunc(slices.Clone(box), func(a netip.Addr) bool { return a == f.addr.Unmap() })
	}
	sc := ScopeOf(g, st, box)
	refuse := func(reason string) ScanDecision {
		d := deny(reason)
		d.Scope = sc.Reason
		return d
	}
	switch {
	case sc.Reason == ScopeBox:
		return refuse(ReasonBox)
	case sc.Reason == ScopeNoIP:
		return refuse(ReasonNoIP)
	case st.ScopeConfirmedAt == nil:
		return refuse(ReasonScopeNotConfirmed)
	case sc.Reason == ScopeIgnored, sc.Reason == ScopeNotLocal, sc.Reason == ScopeExcluded:
		return refuse(compatReason(sc.Reason))
	case f.regular == "never": // "never scan" is absolute, even for a pick with consent
		return refuse(ReasonRegularScanNever)
	case f.isBox && !sc.On: // the box is a person's own pick inside the networks only: no consent takes it past them
		return refuse(compatReason(sc.Reason))
	case !sc.On && !consented:
		d := refuse(compatReason(sc.Reason))
		d.Consentable, d.IP = consentReason(sc.Reason), f.addr
		if !d.Consentable {
			d.IP = netip.Addr{}
		}
		return d
	case !sc.On && !consentReason(sc.Reason):
		return refuse(compatReason(sc.Reason))
	}
	unclassified := f.kind == "unknown"
	careful := f.fragile || unclassified
	allow := func(rate int) ScanDecision {
		return ScanDecision{Allowed: true, Rate: rate, Reason: ReasonOK, Careful: careful, IP: f.addr, Scope: sc.Reason}
	}
	permitted := f.regular == "allow" || (f.regular == "follow" && !unclassified && f.regularKind(st))
	switch {
	case !careful, permitted:
		return allow(st.Active.Rate)
	case explicit:
		return allow(max(1, st.Active.Rate/4))
	case unclassified && !f.fragile:
		return refuse(ReasonUnclassifiedPassiveOnly)
	}
	return refuse(ReasonFragilePassiveOnly)
}

func deny(reason string) ScanDecision { return ScanDecision{Reason: reason} }

// scanFacts is what the scan policies decide on besides the settings: the device row.
type scanFacts struct {
	addr                  netip.Addr // zero when the device has no valid IP
	origin, kind, regular string
	likely                string // the type an applying source gives (inv_identity_applied, the Recog layer's first), "" when none; ScanPolicy reads it while kind is unknown
	orderKind             string // the type the order by source alone picks (sourceOrderKind), as kind acts; kind when none
	// scanSrc is the stored network scan setting (SourceOn, SourceOff or "", the default), as a person left it, also while the device
	// is ignored (ignored says that); snmpSrc is the SNMP setting as the policy applies it: off while ignored.
	scanSrc, snmpSrc          string
	fragile, isBox, firstScan bool
	ignored                   bool
	// doubt: the device is known only by its address (no card, no agent) and, within ipTrust, two different cards were seen at that
	// address, or a card of a device a person kept separate from it (inv_hand_seen). agentAddr: an agent is bound to it and the address
	// was last moved there by that agent's report alone (ip_agent_at).
	doubt, agentAddr bool
}

// effectiveSNMP is a device's SNMP setting as the SNMP policy applies it: off while a person ignores the device (#945: the stored choice
// of an admin is kept and comes back when the device is watched again). The network scan's stored setting is read as it is: the scope
// says ignored first (ScopeOf), so a person's consent never crosses it.
const effectiveSNMP = `CASE WHEN ignored_at IS NOT NULL THEN 'off' ELSE coalesce(snmp_source, '') END`

// doubtSQL is scanFacts.doubt of the row of inv_asset being read; ?1 is the cutoff (doubtCutoff). A person's merge deletes the kept
// device's sightings (so it clears); keeping the two devices separate does not.
const doubtSQL = `(inv_asset.mac IS NULL AND inv_asset.agent_key IS NULL AND (
	(SELECT count(DISTINCT h.mac) FROM inv_hand_seen h WHERE h.asset_id = inv_asset.id AND h.last_seen >= ?1) >= 2
	OR EXISTS (SELECT 1 FROM inv_hand_seen h JOIN inv_separate p ON inv_asset.id IN (p.a, p.b)
		JOIN inv_asset o ON o.id = CASE WHEN p.a = inv_asset.id THEN p.b ELSE p.a END
		WHERE h.asset_id = inv_asset.id AND h.last_seen >= ?1
		AND (o.mac = h.mac OR EXISTS (SELECT 1 FROM inv_asset_address x WHERE x.asset_id = o.id AND x.mac = h.mac)))))`

// scanCols are the columns scanFacts reads. Its first bound parameter, ?1, is the cutoff of doubtSQL: a query that reads them binds it
// first (doubtCutoff), and its own "?" are numbered after it.
const scanCols = `ip, origin, kind, fragile, regular_scan, first_scan_at, is_box, coalesce(scan_source, ''), ` + effectiveSNMP +
	`, ignored_at IS NOT NULL, ` + doubtSQL + `, agent_key IS NOT NULL AND ip_agent_at IS NOT NULL, coalesce(` + sourceOrderKindSQL + `, kind), ` + likelyKindSQL

// doubtCutoff is the first parameter of scanCols: the sightings at a device's address that count for doubt are those since ipTrust.
func (s *Service) doubtCutoff() string { return store.FormatTS(s.clock().Add(-ipTrust)) }

// scan reads scanCols, after any leading destinations (the id of a batch row).
func (f *scanFacts) scan(r interface{ Scan(...any) error }, lead ...any) error {
	var ip, firstScan sql.NullString
	if err := r.Scan(append(lead, &ip, &f.origin, &f.kind, &f.fragile, &f.regular, &firstScan, &f.isBox, &f.scanSrc, &f.snmpSrc, &f.ignored, &f.doubt, &f.agentAddr, &f.orderKind, &f.likely)...); err != nil {
		return err
	}
	f.kind = devicetypes.ActsAs(f.kind) // the policies are keyed on the 13 kinds; a type acts as one of them
	f.orderKind = devicetypes.ActsAs(f.orderKind)
	f.firstScan = firstScan.Valid
	if ip.Valid {
		f.addr, _ = netip.ParseAddr(ip.String)
	}
	return nil
}

func (s *Service) scanFacts(ctx context.Context, assetID string) (scanFacts, Settings, error) {
	return s.scanFactsIn(ctx, s.db.Reader(), assetID)
}

// scanFactsIn is scanFacts read through q (a write's transaction reads what it wrote).
func (s *Service) scanFactsIn(ctx context.Context, q querier, assetID string) (scanFacts, Settings, error) {
	var f scanFacts
	err := f.scan(q.QueryRowContext(ctx, `SELECT `+scanCols+` FROM inv_asset WHERE id = ?`, s.doubtCutoff(), assetID))
	if errors.Is(err, sql.ErrNoRows) {
		return f, Settings{}, ErrNotFound
	} else if err != nil {
		return f, Settings{}, fmt.Errorf("inventory: read device: %w", err)
	}
	st, err := loadSettings(ctx, q)
	return f, st, err
}

// careful says the policies treat the device gently: it is fragile or its kind is unknown (VulnScanPolicy's Careful).
func (f scanFacts) careful() bool { return f.fragile || f.kind == devicetypes.Unknown }

// heldBack says the device, once it had its one gentle scan, is not scanned at the normal rate: no regular-scan setting lifts its
// carefulness (afterScope).
func (f scanFacts) heldBack(st Settings) bool {
	f.firstScan = true
	d := afterScope(st, f)
	return !d.Allowed || d.Rate < st.Active.Rate
}

// lessCareful says the facts after a change scan the device less carefully than before (INV-8: a change of what the device is may
// make its scanning more careful, never less). Three levels: fragile > unknown > neither, since sensor-active scans an unknown
// device less gently than a fragile one (a person's Scan now: the gentle shape at 1 packet a second for a fragile device, a version
// scan at a quarter of the rate for an unknown one). So it was fragile and is not, or careful and is not, or held back after its
// gentle scan and is not.
func lessCareful(before, after scanFacts, st Settings) bool {
	return before.fragile && !after.fragile || before.careful() && !after.careful() || before.heldBack(st) && !after.heldBack(st)
}

// sweepSkips says whether the discovery sweep leaves the device out (ProtectedIPs): the box, a device added by hand whose network scan
// nobody turned on, one whose network scan is off, one set to "never",
// and a fragile or unclassified one after its first gentle scan. f.kind is the kind it acts as. The sweep never confirms such a device at
// its address, so its silence there says nothing (resolve, #829).
func sweepSkips(st Settings, f scanFacts) bool {
	return f.isBox || f.ignored || (f.origin == "manual" && f.scanSrc != SourceOn) || f.scanSrc == SourceOff || f.regular == "never" || (f.firstScan && !afterScope(st, f).Allowed)
}

// regularKind says the regular-scan types a person picked (RegularScanKinds) hold the device's type, and also the type the order by
// source alone picks (orderKind: a network scan's guess the device's own statement outranks, INV-44, INV-8) when that one is a fragile
// kind, so the statement never lifts the carefulness the guess's type was given. A reader that did not read orderKind gets false.
func (f scanFacts) regularKind(st Settings) bool {
	if f.orderKind == "" {
		return false
	}
	return slices.Contains(st.RegularScanKinds, f.kind) && (!slices.Contains(st.FragileKinds, f.orderKind) || slices.Contains(st.RegularScanKinds, f.orderKind))
}

// afterScope is the rest of the policy once the device is known to be scannable by origin, address and scope.
func afterScope(st Settings, f scanFacts) ScanDecision {
	kind, fragile, regular, hadFirstScan := f.kind, f.fragile, f.regular, f.firstScan
	unclassified := kind == "unknown"
	if !fragile && !unclassified && regular != "never" {
		return ScanDecision{Allowed: true, Rate: st.Active.Rate, Reason: ReasonOK}
	}
	if !hadFirstScan {
		return ScanDecision{Allowed: true, Rate: 1, Reason: ReasonFirstGentleScan}
	}
	if regular == "allow" || (regular == "follow" && !unclassified && f.regularKind(st)) {
		return ScanDecision{Allowed: true, Rate: st.Active.Rate, Reason: ReasonOK}
	}
	if unclassified && !fragile {
		return ScanDecision{Reason: ReasonUnclassifiedPassiveOnly}
	}
	if fragile {
		return ScanDecision{Reason: ReasonFragilePassiveOnly}
	}
	return ScanDecision{Reason: ReasonRegularScanNever}
}

// BoxIPs lists the addresses that are the box: the IPv4 of its own device and the addresses of Config.BoxOwnedIPs (the decoys). It is
// the part of ProtectedIPs nothing may ever probe, apart from the devices discovery leaves to the passive sensors (SNMP reads
// fragile devices but never the box).
func (s *Service) BoxIPs(ctx context.Context) ([]netip.Addr, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT ip FROM inv_asset WHERE is_box = 1 AND ip IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the box addresses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []netip.Addr
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, fmt.Errorf("inventory: read the box addresses: %w", err)
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			out = append(out, a)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("inventory: read the box addresses: %w", err)
	}
	if s.boxOwned != nil {
		for _, a := range s.boxOwned(ctx) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// ProtectedIPs lists the addresses a sweep must not probe, whatever MAC shows up there: the box itself,
// devices declared by hand (unless a person turned their network scan on), devices whose network scan is off, devices with regular_scan=never, and devices that already had their gentle scan and
// are fragile or unclassified without permission for regular scans (INV-5). A fragile or
// unclassified device that has not had its gentle scan yet is not listed: its one gentle scan is the policy's. The
// addresses of Config.BoxOwnedIPs (the decoys of the honeypot) are listed too: they are the box.
func (s *Service) ProtectedIPs(ctx context.Context) ([]netip.Addr, error) {
	db := s.db.Reader()
	st, err := loadSettings(ctx, db)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT ip, origin, kind, fragile, regular_scan, first_scan_at IS NOT NULL, is_box, CASE WHEN ignored_at IS NOT NULL THEN 'off' ELSE coalesce(scan_source, '') END,
		coalesce(`+sourceOrderKindSQL+`, kind) FROM inv_asset WHERE ip IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("inventory: read protected addresses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []netip.Addr
	for rows.Next() {
		var ip, origin, kind, regular, scanSrc, orderKind string
		var fragile, hadFirst, isBox bool
		if err := rows.Scan(&ip, &origin, &kind, &fragile, &regular, &hadFirst, &isBox, &scanSrc, &orderKind); err != nil {
			return nil, fmt.Errorf("inventory: read protected addresses: %w", err)
		}
		kind, orderKind = devicetypes.ActsAs(kind), devicetypes.ActsAs(orderKind) // the order by source alone, as scanCols reads it
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		if sweepSkips(st, scanFacts{origin: origin, kind: kind, orderKind: orderKind, regular: regular, scanSrc: scanSrc, fragile: fragile, isBox: isBox, firstScan: hadFirst}) {
			out = append(out, addr)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The addresses the box answers on besides its own device (the honeypot's decoys) are the box too.
	if s.boxOwned != nil {
		for _, a := range s.boxOwned(ctx) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// MarkFirstScan records that the one gentle scan of a device happened; later calls change nothing.
func (s *Service) MarkFirstScan(ctx context.Context, assetID string) error {
	return s.write(ctx, func(tx *sql.Tx, _ *outbox) error {
		res, err := tx.ExecContext(ctx, `UPDATE inv_asset SET first_scan_at = ? WHERE id = ? AND first_scan_at IS NULL`, s.now(), assetID)
		if err != nil {
			return fmt.Errorf("inventory: mark first scan: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			ok, err := assetExists(ctx, tx, assetID)
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotFound
			}
			return nil
		}
		return s.auditTx(ctx, tx, systemActor, "inventory.first_scan", deviceName(ctx, tx, assetID), assetID)
	})
}

// PendingGentleScans lists the devices whose one gentle scan is still to come (#714): discovered
// (or added by hand with its network scan turned on, and never one whose scan is off), kind unknown, not fragile, not set to never, not the box, with an IP and no first scan,
// and inside the automatic scope (ScopeOf: the networks plus the devices included one by one, less the exclusions), as every
// automatic scan is. Migration 0004 cleared the first scan of such devices seen before, so the gentle scan with titles reaches them;
// sensor-active queues them once per start, since only a new device's inventory.asset.discovered queues one otherwise. A device
// outside the scope is not listed (its check would only be refused at its turn); once a network or its own inclusion brings it in,
// sensor-active's first check of the window reaches it (its "first_check"). Read-only.
func (s *Service) PendingGentleScans(ctx context.Context) ([]string, error) {
	db := s.db.Reader()
	rows, err := db.QueryContext(ctx, `SELECT id FROM inv_asset WHERE (origin = 'discovered' OR scan_source = 'on') AND coalesce(scan_source, '') <> 'off' AND kind = 'unknown' AND fragile = 0
		AND regular_scan <> 'never' AND is_box = 0 AND ip IS NOT NULL AND first_scan_at IS NULL AND ignored_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("inventory: read devices waiting for their gentle scan: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read devices waiting for their gentle scan: %w", err)
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read devices waiting for their gentle scan: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	scopes, err := s.scopes(ctx, db, "")
	if err != nil {
		return nil, err
	}
	out := ids[:0]
	for _, id := range ids {
		if scopes[id].On {
			out = append(out, id)
		}
	}
	return out, nil
}

// SNMPKnown lists, for the move of SNMP credentials to devices (sensor-active), the devices (not the box) an SNMP read has
// described (an snmp observation) and those whose SNMP switch a person stored on.
func (s *Service) SNMPKnown(ctx context.Context) (read, on []string, err error) {
	for _, q := range []struct {
		sql string
		out *[]string
	}{
		{`SELECT DISTINCT o.asset_id FROM inv_observation o JOIN inv_asset a ON a.id = o.asset_id WHERE o.source = 'snmp' AND a.is_box = 0 ORDER BY 1`, &read},
		{`SELECT id FROM inv_asset WHERE snmp_source = 'on' AND is_box = 0 ORDER BY 1`, &on},
	} {
		rows, err := s.db.Reader().QueryContext(ctx, q.sql)
		if err != nil {
			return nil, nil, fmt.Errorf("inventory: read the devices SNMP knows: %w", err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return nil, nil, fmt.Errorf("inventory: read the devices SNMP knows: %w", err)
			}
			*q.out = append(*q.out, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, nil, fmt.Errorf("inventory: read the devices SNMP knows: %w", err)
		}
	}
	return read, on, nil
}

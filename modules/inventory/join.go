package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/lifecycle"
	"github.com/knt048/vedette/core/store"
)

// chassisEvidence marks the mac observation a join leaves on the device it joined into: the chassis (base) MAC an LLDP
// frame names. It never becomes the device's MAC (RecomputeAsset skips it), and an observation that names only this MAC finds
// that device again instead of making a new one (resolve).
const chassisEvidence = "chassis"

// chassisBlock is how far above the base (chassis) MAC a switch numbers the MACs of its interfaces: Juniper, Cisco and HPE give
// each interface, the management port included, a MAC from a block that starts at the base MAC.
const chassisBlock = 0x7f

// netGear are the kinds an LLDP frame gives a network device that has a base MAC (capabilities Bridge, Router, WLAN AP), and a
// firewall a person or a better source named.
var netGear = []string{"switch", "router", "ap", "firewall"}

// sameDevice finds the device a device seen without an address is part of: a switch heard by LLDP under its chassis
// MAC is the device that answers ARP and scans on its management address under another MAC of the same chassis. From strongest:
// (b) the same host name (LLDP system name), not a default name, on a device whose MAC shares the first four bytes; (c) the chassis
// MAC is the base of a block that holds the other device's MAC: same first five bytes, within chassisBlock above; (a) the management
// address the device states (an LLDP management address, a CDP address: a stated claim, claimAddress) is the main address of a device
// whose card a sighting confirmed there (ip_mac), and that card has the same IEEE maker as this device's MAC (a frame can state any
// address, so a chassis mark is only ever the maker's of the device's own card). Only a discovered device with a MAC, no IP and a
// network kind joins; only into a device with an IP that is not the box, whose name, model and OS (as stated, not guessed by a scan) do
// not differ from its own, and that holds no chassis mark of another MAC (rule (a): of another MAC outside this one's block of five
// bytes, so a router heard under a port MAC first and its chassis MAC later is still one device); and only when exactly one device
// fits. "" when none fits.
func sameDevice(ctx context.Context, tx *sql.Tx, id string) (into, why string, err error) {
	var ip, mac sql.NullString
	var origin string
	var isBox bool
	if err := tx.QueryRowContext(ctx, `SELECT ip, mac, origin, is_box FROM inv_asset WHERE id = ?`, id).Scan(&ip, &mac, &origin, &isBox); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", nil
		}
		return "", "", fmt.Errorf("inventory: read device: %w", err)
	}
	if ip.Valid || !mac.Valid || origin != "discovered" || isBox || localMAC(mac.String) {
		return "", "", nil
	}
	own, err := facts(ctx, tx, id)
	if err != nil {
		return "", "", err
	}
	if !slices.Contains(netGear, devicetypes.ActsAs(own["kind"])) {
		return "", "", nil
	}
	// fits keeps the candidates that state nothing against this device and carry no other chassis (block: none outside this MAC's
	// block of five bytes).
	fits := func(block bool, q string, args ...any) ([]string, error) {
		other := `o.value <> ?`
		if block {
			other = `substr(o.value, 1, 14) <> substr(?, 1, 14)`
		}
		ids, err := candidates(ctx, tx, q+` AND ip IS NOT NULL AND is_box = 0 AND NOT EXISTS (SELECT 1 FROM inv_observation o
			WHERE o.asset_id = inv_asset.id AND o.field = 'mac' AND o.evidence = ? AND `+other+`)`, append(args, chassisEvidence, mac.String)...)
		if err != nil {
			return nil, err
		}
		ids = slices.DeleteFunc(ids, func(other string) bool {
			theirs, ferr := facts(ctx, tx, other)
			if ferr != nil {
				err = ferr
			}
			return ferr != nil || differ(own, theirs)
		})
		return ids, err
	}
	if h := own["hostname"]; h != "" && !slices.Contains(defaultNames, strings.ToLower(h)) {
		ids, err := fits(false, `SELECT id FROM inv_asset WHERE lower(hostname) = lower(?) AND substr(mac, 1, 11) = ?`, h, mac.String[:11])
		if err != nil {
			return "", "", err
		}
		if len(ids) == 1 {
			return ids[0], "the same name " + h, nil
		}
	}
	ids, err := fits(false, `SELECT id FROM inv_asset WHERE substr(mac, 1, 14) = ? AND mac <> ?`, mac.String[:14], mac.String)
	if err != nil {
		return "", "", err
	}
	base := lastByte(mac.String)
	ids = slices.DeleteFunc(ids, func(other string) bool {
		var m string
		if tx.QueryRowContext(ctx, `SELECT mac FROM inv_asset WHERE id = ?`, other).Scan(&m) != nil {
			return true
		}
		d := lastByte(m) - base
		return d <= 0 || d > chassisBlock
	})
	if len(ids) == 1 {
		return ids[0], "its chassis MAC " + mac.String + " is the base of the MAC block", nil
	}
	if ids, err = fits(true, `SELECT id FROM inv_asset WHERE ip_mac IS NOT NULL AND id <> ? AND ip IN (SELECT ip FROM inv_address_claim WHERE asset_id = ? AND kind = ?)`,
		id, id, claimStated); err != nil {
		return "", "", err
	}
	ids = slices.DeleteFunc(ids, func(other string) bool {
		var card string
		if tx.QueryRowContext(ctx, `SELECT ip_mac FROM inv_asset WHERE id = ?`, other).Scan(&card) != nil {
			return true
		}
		return !sameMaker(card, mac.String)
	})
	if len(ids) == 1 {
		var at string
		if err := tx.QueryRowContext(ctx, `SELECT ip FROM inv_asset WHERE id = ?`, ids[0]).Scan(&at); err != nil {
			return "", "", fmt.Errorf("inventory: read device: %w", err)
		}
		return ids[0], "it states its management address " + at + ", where this device answers", nil
	}
	return "", "", nil
}

// statedPassiveOS is the confidence of an OS a passive sensor read from the device's own LLDP description (sensor-passive
// ConfLLDPDesc). A lower one is the DHCP client's family guess (ConfDHCPOS, "Linux"), not something the device states.
const statedPassiveOS = 0.5

// facts is what a device says about itself: the winning kind and host name of any source, and the winning model and OS of a
// source that states them (a scan's fingerprint is a guess: a lab switch states JUNOS 15.1R7.9 while nmap guesses JUNOS 12; so
// is the OS family a DHCP request hints at).
func facts(ctx context.Context, tx *sql.Tx, id string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, field, value, source, confidence, seen_at FROM inv_observation WHERE asset_id = ?
		AND (field IN ('kind', 'hostname') OR (field IN ('model', 'os') AND source NOT IN ('nmap', 'scan', 'declared')
		AND NOT (field = 'os' AND source = 'passive' AND confidence < ?)))`, id, statedPassiveOS)
	if err != nil {
		return nil, fmt.Errorf("inventory: read observations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var list []obs
	for rows.Next() {
		var o obs
		if err := rows.Scan(&o.id, &o.field, &o.value, &o.source, &o.confidence, &o.seenAt); err != nil {
			return nil, fmt.Errorf("inventory: read observations: %w", err)
		}
		list = append(list, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("inventory: read observations: %w", err)
	}
	out := map[string]string{}
	for f, o := range winners(list) {
		out[f] = strings.TrimSpace(o.value)
	}
	return out, nil
}

// differ reports two devices that name, model or OS themselves differently: two switches, not one. Host names compare by their
// first label: reverse DNS says "ex4200.lan" where LLDP says "ex4200".
func differ(a, b map[string]string) bool {
	for _, f := range []string{"hostname", "model", "os"} {
		x, y := a[f], b[f]
		if f == "hostname" {
			x, _, _ = strings.Cut(x, ".")
			y, _, _ = strings.Cut(y, ".")
		}
		if x != "" && y != "" && !strings.EqualFold(x, y) {
			return true
		}
	}
	return false
}

// joinMode says what a join keeps of the row that goes: a chassis join keeps its MAC as a mark on the other row; a join of
// one machine's rows keeps its MACs as plain observations (the newest wins, as for any field) and its address when it is the
// newer one.
type joinMode int

const (
	joinChassis joinMode = iota
	joinMachine
	// joinCard: a card of a device with an address of its own (chassisCard). Its address and MAC stay whole as one of the kept device's
	// other addresses, and the kept device's main address stays.
	joinCard
)

// joinInto moves device from into device into and deletes from: its observations (the MAC as the chassis mark in a
// chassis join), software and open ports; the suspicious flag, the notes and the scan choices a person made on it when into has none;
// the agent bound to it when into has none. A watched, approved from carries its approval onto into, in every mode: a device a person (or
// an enrolment) added never goes back to Not added because a rule found its other card. It gives a forger nothing new: a MAC heard on the
// wire is the approved row's identity already, so sending that MAC from an address reaches the approved row with no join
// (TestClaims_TheApprovedRowsOwnMACAlreadyReachesIt). It never carries when a mark makes the joined row suspicious (a person decides),
// from an ignored row (a device a person stopped watching approves nothing) or onto the box. One audit row inventory.merge. into keeps
// its id; in a chassis join also its address and MAC; in a machine join it takes from's address when from was seen later and into is
// a discovered device (a person's address and the box's stay). The fields are folded again by the usual rules (RecomputeAsset).
// A join never changes whether into is watched: into keeps its own ignored_at. When the two rows
// differ the audit row says so and the caller publishes watchEvent for into. The findings moved from from follow into's state with no
// event of their own: on an ignored into the lists leave them out and the urgency pass does not rate them; on a watched into they are
// listed and rated (the merge's inventory.asset.updated with match).
// Nothing is dropped: a software row or an open port both rows hold is folded into into's (foldSoftware, foldServices), and every
// module that keeps rows about a device moves them in this same transaction (core/lifecycle, before from's row goes); an error of
// any of them rolls the whole write back.
func (s *Service) joinInto(ctx context.Context, tx *sql.Tx, o *outbox, from, into, why string, mode joinMode) (string, error) {
	return s.joinAs(ctx, tx, o, from, into, why, mode, systemActor, false)
}

// joinAs is joinInto with the audit row written as actor: systemActor for the join rules, the person who merged two rows. It
// returns the event the caller publishes for into after the merge events when the two rows differed in being ignored: ""
// when they did not.
//
// Addresses (INV-57): from's other addresses always become into's. With keep (a person's merge: the rows are interfaces of one
// machine, not one card seen twice) from's main address becomes one of into's too, and what a scan read there stays bound to it, so
// into keeps its own main address and the next scan of either address reaches the same device without replacing the other's
// readings. Without keep (the join rules: a rotated private address, an agent's orphan row) from's main address is an old one: it
// moves to into only as the machine join's address rule says, as before. A device with no main address at all takes from's as its main.
func (s *Service) joinAs(ctx context.Context, tx *sql.Tx, o *outbox, from, into, why string, mode joinMode, actor string, keep bool) (watchEvent string, err error) {
	fromName, intoName := deviceName(ctx, tx, from), deviceName(ctx, tx, into)
	var fromIgnored, intoIgnored, fromApproved, carry bool
	var fromApprovedAt sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT f.ignored_at IS NOT NULL, i.ignored_at IS NOT NULL, f.approved, f.approved_at,
		f.approved = 1 AND f.ignored_at IS NULL AND i.approved = 0 AND i.is_box = 0 FROM inv_asset f, inv_asset i WHERE f.id = ? AND i.id = ?`, from, into).
		Scan(&fromIgnored, &intoIgnored, &fromApproved, &fromApprovedAt, &carry); err != nil {
		return "", fmt.Errorf("inventory: read devices: %w", err)
	}
	watch := ""
	switch {
	case intoIgnored && !fromIgnored && fromApproved:
		// review r2 N2 of #945: an approved device a person watches is never hidden by a join with an ignored row (a join whose
		// direction is fixed, a chassis or hand-added one, or a person's Merge): the kept row is watched again and its findings
		// are back in the lists
		if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET ignored_at = NULL WHERE id = ?`, into); err != nil {
			return "", fmt.Errorf("inventory: watch the joined device: %w", err)
		}
		watchEvent, watch = EventAssetUnignored, "; "+fromName+" is an approved device that is watched, so "+intoName+" is watched again"
	case intoIgnored && !fromIgnored:
		watchEvent, watch = EventAssetIgnored, "; "+intoName+" is ignored, so it stays ignored and the findings of "+fromName+" are left out of the lists"
	case fromIgnored && !intoIgnored:
		watchEvent, watch = EventAssetUnignored, "; "+fromName+" was ignored and "+intoName+" is watched, so it stays watched"
	}
	// The stored declared-OS decision (source declared) belongs to its device's software lines and stays out of the move: a person's typed
	// OS (manual) never folds into it, and the recompute after the join decides it again.
	rows, err := tx.QueryContext(ctx, `SELECT field, value, source, confidence, seen_at, evidence FROM inv_observation WHERE asset_id = ? AND source <> 'declared'`, from)
	if err != nil {
		return "", fmt.Errorf("inventory: read observations: %w", err)
	}
	type moved struct {
		obs
		evidence sql.NullString
	}
	var list []moved
	for rows.Next() {
		var m moved
		if err := rows.Scan(&m.field, &m.value, &m.source, &m.confidence, &m.seenAt, &m.evidence); err != nil {
			_ = rows.Close()
			return "", fmt.Errorf("inventory: read observations: %w", err)
		}
		list = append(list, m)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return "", fmt.Errorf("inventory: read observations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return "", err
	}
	for _, m := range list {
		if m.field == "mac" && mode == joinChassis { // the chassis MAC becomes a mark; every other observation moves as it is, its evidence included
			m.evidence = sql.NullString{String: chassisEvidence, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_observation (id, asset_id, field, value, source, confidence, seen_at, evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (asset_id, field, source, value) DO UPDATE SET seen_at = max(seen_at, excluded.seen_at), confidence = max(confidence, excluded.confidence)`,
			store.NewID("o"), into, m.field, m.value, m.source, m.confidence, m.seenAt, m.evidence); err != nil {
			return "", fmt.Errorf("inventory: move an observation: %w", err)
		}
		if err := pruneObs(ctx, tx, into, m.field, m.source); err != nil {
			return "", err
		}
	}
	var fromIP, fromSeen, fromAgent, fromAgentIP, fromConfirmed, fromAgentAt sql.NullString
	var newer bool // from was seen after into (before the join folds their times)
	if err := tx.QueryRowContext(ctx, `SELECT f.ip, f.last_seen, f.agent_key, f.agent_ip, f.ip_confirmed_at, f.ip_agent_at, f.last_seen >= i.last_seen FROM inv_asset f, inv_asset i WHERE f.id = ? AND i.id = ?`,
		from, into).Scan(&fromIP, &fromSeen, &fromAgent, &fromAgentIP, &fromConfirmed, &fromAgentAt, &newer); err != nil {
		return "", fmt.Errorf("inventory: read device: %w", err)
	}
	placed, err := s.moveAddresses(ctx, tx, from, into, keep && mode == joinMachine || mode == joinCard, mode == joinCard)
	if err != nil {
		return "", err
	}
	if err := shareMergedReadings(ctx, tx, from, into); err != nil {
		return "", err
	}
	software, err := foldSoftware(ctx, tx, s, from, into)
	if err != nil {
		return "", err
	}
	if err := foldServices(ctx, tx, from, into); err != nil {
		return "", err
	}
	m := lifecycle.Merge{From: from, Into: into, FromName: fromName, IntoName: intoName, Software: software}
	if actor != systemActor {
		m.Actor = actor
	}
	if err := s.lifecycle.DeviceMerged(ctx, tx, m); err != nil {
		return "", err
	}
	if err := dropFoldedLines(ctx, tx, software); err != nil {
		return "", err
	}
	if o != nil {
		o.after = append(o.after, func(ctx context.Context) { s.lifecycle.MergeCommitted(ctx, m) })
	}
	// The network scan: off on either row wins (the safe side). A person's merge carries the other row's "on" (their act on the two
	// rows they saw); a join rule keeps the kept row's own setting (a wrong bind would send scans to another machine), and says so when
	// it drops a person's "on". A kept row whose scan was never set has the default of an added device once the rule carries the
	// approval to it (INV-75, INV-5): the person added this machine, and an address only an agent reported stays marked.
	var intoScan, fromScan string
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(i.scan_source, ''), coalesce(f.scan_source, '') FROM inv_asset i, inv_asset f WHERE i.id = ? AND f.id = ?`, into, from).Scan(&intoScan, &fromScan); err != nil {
		return "", fmt.Errorf("inventory: read device: %w", err)
	}
	// Asking the device (INV-70): off on either row wins; on stays only when the kept row had it (an admin's consent is for the device
	// they saw, it never travels from a row that goes).
	var intoAsk, fromAsk string
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(i.ask_source, ''), coalesce(f.ask_source, '') FROM inv_asset i, inv_asset f WHERE i.id = ? AND f.id = ?`, into, from).Scan(&intoAsk, &fromAsk); err != nil {
		return "", fmt.Errorf("inventory: read device: %w", err)
	}
	askSrc := intoAsk
	if fromAsk == SourceOff {
		askSrc = SourceOff
	}
	person := actor != systemActor
	scanSrc := intoScan
	switch {
	case intoScan == SourceOff || fromScan == SourceOff:
		scanSrc = SourceOff
	case person && intoScan == "":
		scanSrc = fromScan
	}
	droppedOn := !person && fromScan == SourceOn && scanSrc != SourceOn
	if err := joinFloors(ctx, tx, from, into); err != nil { // the guard of announced OS lines: the later refusal, the lower floors
		return "", err
	}
	if err := s.joinSays(ctx, tx, o, from, into); err != nil { // the texts it said and what was read of them follow it (a suggestion, never a fact)
		return "", err
	}
	if err := rememberMoved(ctx, tx, from, into, s.now()); err != nil {
		return "", err
	}
	for _, q := range []string{
		`UPDATE inv_asset SET agent_key = NULL, agent_ip = NULL WHERE id = ?2`, // the key is unique: free it before into takes it
		// what earlier merges into from kept follows it (their readings with them); what from was before them is not into's to get back
		`UPDATE OR IGNORE inv_merged_from SET asset_id = ?1, facts = json_remove(facts, '$.kept', '$.took_name') WHERE asset_id = ?2`,
		`UPDATE inv_software SET asset_id = ?1 WHERE asset_id = ?2`,       // the rows both held are folded already
		`UPDATE inv_software_event SET asset_id = ?1 WHERE asset_id = ?2`, // the software history follows the device
		`UPDATE inv_replaced SET asset_id = ?1 WHERE asset_id = ?2`,       // and what a person entered that a newer reading replaced (INV-73)
		`UPDATE inv_service SET asset_id = ?1 WHERE asset_id = ?2`,
		// the addresses it states are the kept device's (one row each: into's own stays, the rest go with from)
		`UPDATE OR IGNORE inv_address_claim SET asset_id = ?1 WHERE asset_id = ?2`,
		// a notice a person dismissed stays dismissed (INV-47); one both dismissed is the same decision, into's row stays
		`UPDATE OR IGNORE inv_detected_keep SET asset_id = ?1 WHERE asset_id = ?2`,
		`UPDATE inv_asset SET
			suspicious = max(suspicious, (SELECT suspicious FROM inv_asset WHERE id = ?2)),
			notes = coalesce(notes, (SELECT notes FROM inv_asset WHERE id = ?2)),
			user_name = coalesce(user_name, (SELECT user_name FROM inv_asset WHERE id = ?2)),
			regular_scan = CASE WHEN regular_scan = 'follow' THEN (SELECT regular_scan FROM inv_asset WHERE id = ?2) ELSE regular_scan END,
			snmp_source = CASE WHEN 'off' IN (coalesce(snmp_source, ''), (SELECT coalesce(snmp_source, '') FROM inv_asset WHERE id = ?2)) THEN 'off'
				ELSE coalesce(snmp_source, (SELECT snmp_source FROM inv_asset WHERE id = ?2)) END,
			agent_source = CASE WHEN 'off' IN (coalesce(agent_source, ''), (SELECT coalesce(agent_source, '') FROM inv_asset WHERE id = ?2)) THEN 'off'
				ELSE coalesce(agent_source, (SELECT agent_source FROM inv_asset WHERE id = ?2)) END,
			fragile = CASE WHEN fragile_manual = 0 AND (SELECT fragile_manual FROM inv_asset WHERE id = ?2) = 1 THEN (SELECT fragile FROM inv_asset WHERE id = ?2) ELSE fragile END,
			fragile_manual = max(fragile_manual, (SELECT fragile_manual FROM inv_asset WHERE id = ?2)),
			review_earned_at = coalesce(review_earned_at, (SELECT review_earned_at FROM inv_asset WHERE id = ?2)),
			first_seen = min(first_seen, (SELECT first_seen FROM inv_asset WHERE id = ?2)),
			last_seen = max(last_seen, (SELECT last_seen FROM inv_asset WHERE id = ?2))
			WHERE id = ?1`,
		`DELETE FROM inv_asset WHERE id = ?2`,
	} {
		if _, err := tx.ExecContext(ctx, q, into, from); err != nil {
			return "", fmt.Errorf("inventory: join devices: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET scan_source = NULLIF(?1, ''), ask_source = NULLIF(?2, '') WHERE id = ?3`, scanSrc, askSrc, into); err != nil {
		return "", fmt.Errorf("inventory: join devices: %w", err)
	}
	if droppedOn {
		if err := s.auditTx(ctx, tx, systemActor, "inventory.set_source", intoName, "network scan of "+fromName+" was on; joined by a rule, "+intoName+" keeps its own setting"); err != nil {
			return "", err
		}
	}
	if person { // the person said the rows are one machine: the cards seen at the kept row's address no longer put it in doubt
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_hand_seen WHERE asset_id = ?`, into); err != nil {
			return "", fmt.Errorf("inventory: join devices: %w", err)
		}
	}
	if carry { // after the flags fold: a suspicious mark on either row keeps it waiting for a person, as ApproveEnrolled does
		at := fromApprovedAt.String
		if at == "" {
			at = s.now()
		}
		res, err := tx.ExecContext(ctx, `UPDATE inv_asset SET approved = 1, approved_at = ? WHERE id = ? AND suspicious = 0`, at, into)
		if err != nil {
			return "", fmt.Errorf("inventory: keep the approval: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return "", fmt.Errorf("inventory: keep the approval: %w", err)
		} else if n > 0 {
			watch += "; " + fromName + " was approved, so " + intoName + " is approved"
		}
	}
	if fromAgent.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET agent_key = ?, agent_ip = ? WHERE id = ? AND agent_key IS NULL`, fromAgent.String, fromAgentIP, into); err != nil {
			return "", fmt.Errorf("inventory: move the agent: %w", err)
		}
	}
	// from is deleted: its address is free. A hand-added row bound to a MAC or an agent moves like a discovered one (#829).
	if mode == joinMachine && fromIP.Valid && !placed {
		if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET ip = ?, ip_confirmed_at = ?, ip_agent_at = ? WHERE id = ? AND is_box = 0
			AND (origin = 'discovered' OR mac IS NOT NULL OR agent_key IS NOT NULL) AND (ip IS NULL OR ?)`,
			fromIP.String, fromConfirmed, fromAgentAt, into, newer); err != nil {
			return "", fmt.Errorf("inventory: move the address: %w", err)
		}
	}
	// either row's agent was off, so the kept device's is: what the agents read on either row stops counting (ChangeSources)
	if off, err := agentRefused(ctx, tx, into); err != nil {
		return "", err
	} else if off {
		if err := s.dropAgentData(ctx, tx, o, into); err != nil {
			return "", err
		}
	}
	return watchEvent, s.auditTx(ctx, tx, actor, "inventory.merge", intoName, fromName+" is the same device: "+why+watch)
}

// moveAddresses gives into the other addresses of from (INV-57) and, with keep (a person's merge, a card's join), from's main address too,
// so every address of both stays the device's. The main address follows the machine join's rule (with intoMain, a card's join, into's
// stays): from's when from was seen later and into may lose its address (a discovered device, or one bound to a MAC or an agent: claimIP's rule); into's main address is then one of its
// others. Each interface stays whole (its IP and MAC together): the halves of one (an address known without its MAC, a MAC seen without
// an address) make into's main address; two whole interfaces stay two, the one with an IP the main one. What a scan read at an address
// that becomes a row is bound to that row (addr_id), so it stays apart from what was read at the other. It reports whether it placed the addresses itself: the machine join's own address
// move is then skipped.
func (s *Service) moveAddresses(ctx context.Context, tx *sql.Tx, from, into string, keep, intoMain bool) (placed bool, err error) {
	// a row from's main card answered at is not into's main card's: it is a plain other address of into
	if _, err := tx.ExecContext(ctx, `UPDATE inv_asset_address SET asset_id = ?, main_card = 0 WHERE asset_id = ?`, into, from); err != nil {
		return false, fmt.Errorf("inventory: move the addresses: %w", err)
	}
	if !keep {
		return false, nil
	}
	type side struct {
		ip, mac, confirmed sql.NullString
		agentAt            sql.NullString // ip_agent_at: only an agent's report put the address there; it goes where the address goes
		first, last        string
	}
	var f, i side
	var newer, movable, unconfirmed bool
	if err := tx.QueryRowContext(ctx, `SELECT f.ip, f.mac, f.ip_confirmed_at, f.ip_agent_at, f.first_seen, coalesce(f.ip_confirmed_at, f.last_seen),
		i.ip, i.mac, i.ip_confirmed_at, i.ip_agent_at, i.first_seen, coalesce(i.ip_confirmed_at, i.last_seen),
		f.last_seen >= i.last_seen, i.is_box = 0 AND (i.origin = 'discovered' OR i.mac IS NOT NULL OR i.agent_key IS NOT NULL),
		i.origin = 'manual' AND i.mac IS NULL AND i.agent_key IS NULL AND i.is_box = 0 AND coalesce(i.ip_confirmed_at, '') <= i.first_seen
			AND f.ip IS NOT NULL AND f.ip_confirmed_at IS NOT NULL AND (f.origin = 'discovered' OR f.mac IS NOT NULL OR f.agent_key IS NOT NULL)
		FROM inv_asset f, inv_asset i WHERE f.id = ? AND i.id = ?`,
		from, into).Scan(&f.ip, &f.mac, &f.confirmed, &f.agentAt, &f.first, &f.last, &i.ip, &i.mac, &i.confirmed, &i.agentAt, &i.first, &i.last, &newer, &movable, &unconfirmed); err != nil {
		return false, fmt.Errorf("inventory: read devices: %w", err)
	}
	// an address has one home: from's main address leaves from before it is anyone else's
	if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET ip = NULL, ip_confirmed_at = NULL, mac = NULL WHERE id = ?`, from); err != nil {
		return false, fmt.Errorf("inventory: move the addresses: %w", err)
	}
	// A hand-added row whose address no sensor confirmed gives its main address to the one a sensor did: the typed address stays as one
	// of its other addresses (nothing is lost), the found one is where the machine answers now.
	if unconfirmed {
		newer, movable = true, true
	}
	// row is the interface that becomes one of into's other addresses; main the one that is into's main address
	row, main, rowOf := f, i, from
	if newer && movable && f.ip.Valid && !intoMain {
		row, main, rowOf = i, f, into
		if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET ip = NULL, ip_confirmed_at = NULL, mac = NULL WHERE id = ?`, into); err != nil {
			return false, fmt.Errorf("inventory: move the addresses: %w", err)
		}
	}
	// An interface stays whole, its IP and MAC together: one IP with another interface's MAC would make a later sighting of that MAC
	// move the main address (claimIP) and a split take the wrong pair.
	switch {
	case !main.ip.Valid && main.mac.Valid && row.ip.Valid && row.mac.Valid: // two whole interfaces: the one with an IP is the main one
		row, main = main, row
		if rowOf == from {
			rowOf = into
		} else {
			rowOf = from
		}
	case !main.ip.Valid && row.ip.Valid, !main.mac.Valid && !row.ip.Valid: // two halves of one interface: they are into's main address
		if !main.ip.Valid {
			main.ip, main.confirmed, main.agentAt, row.ip = row.ip, row.confirmed, row.agentAt, sql.NullString{}
		}
		if !main.mac.Valid {
			main.mac, row.mac = row.mac, sql.NullString{}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET ip = ?, ip_confirmed_at = ?, ip_agent_at = ?, mac = ? WHERE id = ?`, main.ip, main.confirmed, main.agentAt, main.mac, into); err != nil {
		return false, fmt.Errorf("inventory: move the addresses: %w", err)
	}
	src := addrMerge
	if intoMain { // a join rule, not a person, tied the card to into: the row says what saw it last
		if err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT source FROM inv_observation WHERE asset_id = ? AND field = 'mac' AND source NOT IN ('manual', 'declared')
			ORDER BY seen_at DESC, id DESC LIMIT 1), ?)`, from, addrMerge).Scan(&src); err != nil {
			return false, fmt.Errorf("inventory: read observations: %w", err)
		}
	}
	id, err := addExtra(ctx, tx, into, row.ip, row.mac, src, row.first, row.last)
	if err != nil {
		return false, err
	}
	if id != "" && row.ip.Valid { // what a scan read at that address is the row's
		for _, q := range []string{
			`UPDATE inv_software_reading SET addr_id = ?1 WHERE addr_id = '' AND source IN ('nmap', 'scan') AND software_id IN (SELECT id FROM inv_software WHERE asset_id = ?2)`,
			`UPDATE inv_service SET addr_id = ?1 WHERE addr_id = '' AND source IN ('nmap', 'scan') AND asset_id = ?2`,
		} {
			if _, err := tx.ExecContext(ctx, q, id, rowOf); err != nil {
				return false, fmt.Errorf("inventory: move what was read at an address: %w", err)
			}
		}
	}
	return true, nil
}

// chassisCard finds the device a device with an address is a network card of: its MAC is the chassis MAC a join left as a mark on
// another device that has an address (sameDevice: the LLDP frames of a router or switch name it as the base of the block its cards are
// numbered from). A router whose base card answers at an address of its own (a second LAN address, a bridge) would otherwise be two
// devices of one name, each with its own address. Only a discovered device that is not the box, has no agent bound, and states no other
// name, model or OS; only into a device that is not the box; only when exactly one device holds the mark. "" when none fits.
func chassisCard(ctx context.Context, tx *sql.Tx, id string) (into, why string, err error) {
	var ip, mac sql.NullString
	var origin string
	var isBox, agent bool
	if err := tx.QueryRowContext(ctx, `SELECT ip, mac, origin, is_box, agent_key IS NOT NULL FROM inv_asset WHERE id = ?`, id).Scan(&ip, &mac, &origin, &isBox, &agent); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", nil
		}
		return "", "", fmt.Errorf("inventory: read device: %w", err)
	}
	if !ip.Valid || !mac.Valid || origin != "discovered" || isBox || agent || localMAC(mac.String) {
		return "", "", nil
	}
	owners, err := candidates(ctx, tx, `SELECT DISTINCT o.asset_id FROM inv_observation o JOIN inv_asset a ON a.id = o.asset_id
		WHERE o.field = 'mac' AND o.value = ? AND o.evidence = ? AND o.asset_id <> ? AND a.ip IS NOT NULL AND a.is_box = 0`, mac.String, chassisEvidence, id)
	if err != nil || len(owners) != 1 {
		return "", "", err
	}
	own, err := facts(ctx, tx, id)
	if err != nil {
		return "", "", err
	}
	theirs, err := facts(ctx, tx, owners[0])
	if err != nil || differ(own, theirs) {
		return "", "", err
	}
	return owners[0], "its network card " + mac.String + " is the chassis MAC of the device's LLDP frames", nil
}

// chassisOwner is the device a join left the chassis MAC mac on, when it still has an address: an observation that names only that
// MAC (an LLDP frame) is about it.
func chassisOwner(ctx context.Context, tx *sql.Tx, mac string) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT o.asset_id FROM inv_observation o JOIN inv_asset a ON a.id = o.asset_id
		WHERE o.field = 'mac' AND o.value = ? AND o.evidence = ? AND a.ip IS NOT NULL ORDER BY o.asset_id LIMIT 1`, mac, chassisEvidence).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inventory: find the chassis MAC: %w", err)
	}
	return id, nil
}

func candidates(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("inventory: find the same device: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("inventory: find the same device: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// localMAC reports a locally administered MAC (a random or virtual one): its first bytes name no maker, so no block can be read.
func localMAC(mac string) bool {
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	return err != nil || b&0x02 != 0
}

// lastByte is the last byte of a normalised MAC.
func lastByte(mac string) int {
	b, err := strconv.ParseUint(mac[strings.LastIndexByte(mac, ':')+1:], 16, 8)
	if err != nil {
		return -1 << 10
	}
	return int(b)
}

// joinSame runs the join rules on every device a Record batch touched and joins each pair that fits: sameDevice (the touched
// row goes), agentOrphan and sameMachine (either row may go). It returns the devices that are gone and those that received
// one. A joined device created in this very batch was never announced; an older one is announced merged (findings moves its findings,
// with their status and history, to the device that received it; review H2 of #722) and then deleted (the other listeners drop it,
// notify closes its new-device incident; findings has nothing left to delete). The device that received it is matched again.
func (s *Service) joinSame(ctx context.Context, tx *sql.Tx, o *outbox, touched []string, created map[string]string, before map[string]deviceView) (map[string]bool, []string, error) {
	gone := map[string]bool{}
	var joined []string
	for _, id := range touched {
		if gone[id] {
			continue
		}
		from, into, why, mode, err := sameAs(ctx, tx, id, s.clock())
		if err != nil {
			return nil, nil, err
		}
		if from == "" {
			continue
		}
		if _, ok := before[into]; !ok {
			if before[into], err = matchView(ctx, tx, into); err != nil {
				return nil, nil, err
			}
		}
		watch, err := s.joinInto(ctx, tx, o, from, into, why, mode)
		if err != nil {
			return nil, nil, err
		}
		gone[from] = true
		joined = slices.DeleteFunc(joined, func(x string) bool { return x == from })
		if !slices.Contains(joined, into) {
			joined = append(joined, into)
		}
		if created[from] == "" {
			o.add(EventAssetDeleted, AssetEvent{AssetID: from})
			if watch != "" { // The moved findings follow into's watch state
				o.add(watch, AssetEvent{AssetID: into})
			}
		}
	}
	return gone, joined, nil
}

// sameAs finds the pair of rows a touched row is part of: from goes into into. "" when none fits. A pair a person kept separate
// (inv_separate) is never joined by any rule.
func sameAs(ctx context.Context, tx *sql.Tx, id string, now time.Time) (from, into, why string, mode joinMode, err error) {
	if into, why, err = sameDevice(ctx, tx, id); err != nil {
		return "", "", "", 0, err
	}
	if into != "" {
		if apart, err := keptApart(ctx, tx, id, into); err != nil || !apart {
			return id, into, why, joinChassis, err
		}
	}
	if into, why, err = chassisCard(ctx, tx, id); err != nil {
		return "", "", "", 0, err
	}
	if into != "" {
		if apart, err := keptApart(ctx, tx, id, into); err != nil || !apart {
			return id, into, why, joinCard, err
		}
	}
	if into, why, err = claimCard(ctx, tx, id); err != nil {
		return "", "", "", 0, err
	}
	if into != "" {
		if apart, err := keptApart(ctx, tx, id, into); err != nil || !apart {
			return id, into, why, joinCard, err
		}
	}
	if from, why, err = handBound(ctx, tx, id); err != nil {
		return "", "", "", 0, err
	}
	if from != "" { // #829 C1: the hand-added device keeps its id
		if apart, err := keptApart(ctx, tx, from, id); err != nil || !apart {
			return from, id, why, joinMachine, err
		}
	}
	var orphan string
	if orphan, why, err = agentOrphan(ctx, tx, id); err != nil {
		return "", "", "", 0, err
	} else if orphan != "" {
		if apart, err := keptApart(ctx, tx, orphan, id); err != nil {
			return "", "", "", 0, err
		} else if !apart {
			from, into, err = keptOrder(ctx, tx, orphan, id) // an approval the enrolment gave the orphan stays (review #831 L5)
			return from, into, why, joinMachine, err
		}
	}
	if from, into, why, err = sameMAC(ctx, tx, id, now); err != nil {
		return "", "", "", 0, err
	}
	if from != "" {
		if apart, err := keptApart(ctx, tx, from, into); err != nil || !apart {
			return from, into, why, joinMachine, err
		}
	}
	from, into, why, err = sameMachine(ctx, tx, id, now)
	return from, into, why, joinMachine, err
}

// universalMAC is the SQL test of a normalised MAC that a maker burned in: the locally administered bit (0x02 of the first byte, the
// second hex digit 2, 3, 6, 7, a, b, e or f) is clear.
const universalMAC = `substr(%s, 2, 1) IN ('0', '1', '4', '5', '8', '9', 'c', 'd')`

// macKinds reports whether a device has a MAC its maker burned in, and whether it has a locally administered (private) one: as its
// MAC, or as any MAC observation but a chassis mark.
func macKinds(ctx context.Context, tx *sql.Tx, id string) (burned, private bool, err error) {
	var b, p int
	err = tx.QueryRowContext(ctx, `SELECT coalesce(sum(`+fmt.Sprintf(universalMAC, "m")+`), 0), coalesce(sum(NOT `+fmt.Sprintf(universalMAC, "m")+`), 0)
		FROM (SELECT mac AS m FROM inv_asset WHERE id = ?1 AND mac IS NOT NULL
			UNION SELECT value FROM inv_observation WHERE asset_id = ?1 AND field = 'mac' AND evidence IS NOT ?2)`, id, chassisEvidence).Scan(&b, &p)
	if err != nil {
		return false, false, fmt.Errorf("inventory: read the MACs: %w", err)
	}
	return b > 0, p > 0, nil
}

// rotationQuiet is how long the row a private address left must have been silent before another row of its name joins it:
// a rotation never shows the old and the new address at once, two machines of one name do. It is longer than the
// passive sensor's 15 minutes between two sends of the same observation (sensor-passive repeatAfter), so a phone that is online but
// says nothing new is not taken for gone.
const rotationQuiet = 20 * time.Minute

// sameMachine finds the other row of a machine whose Wi-Fi address is private: macOS, iOS, Android and Windows pick a locally
// administered MAC per network or per day, DHCP then gives a new address, and every new MAC made a new row. Two rows are one machine
// when **both** carry a private MAC and neither a burned-in one (a row known only by address, a declared row without a MAC, a server:
// never; review #831 H1), they carry the same host name (machineName: first label, any case; not generic or system-made) and state
// no other model or OS (facts, differ), exactly one other row carries that name, and they were not online at once (onlineTogether,
// on times alone: two phones of one name, cloned VMs; review #831 M2, N1, N5). Never the box, never two rows a person declared. The
// row that stays: keptOrder.
func sameMachine(ctx context.Context, tx *sql.Tx, id string, now time.Time) (from, into, why string, err error) {
	var isBox bool
	if err := tx.QueryRowContext(ctx, `SELECT is_box FROM inv_asset WHERE id = ?`, id).Scan(&isBox); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", "", nil
		}
		return "", "", "", fmt.Errorf("inventory: read device: %w", err)
	}
	if isBox {
		return "", "", "", nil
	}
	own, err := facts(ctx, tx, id)
	if err != nil {
		return "", "", "", err
	}
	name := machineName(own["hostname"])
	if name == "" {
		return "", "", "", nil
	}
	if burned, private, err := macKinds(ctx, tx, id); burned || !private || err != nil {
		return "", "", "", err
	}
	ownKind, err := statedKindOf(ctx, tx, id)
	if err != nil {
		return "", "", "", err
	}
	ids, err := candidates(ctx, tx, `SELECT id FROM inv_asset WHERE id <> ? AND is_box = 0 AND (lower(hostname) = ? OR (lower(hostname) >= ? AND lower(hostname) < ?))`,
		id, name, name+".", name+"/")
	if err != nil {
		return "", "", "", err
	}
	var fits []string
	for _, other := range ids {
		theirs, err := facts(ctx, tx, other)
		if err != nil {
			return "", "", "", err
		}
		if machineName(theirs["hostname"]) != name || differ(own, theirs) {
			continue
		}
		if kind, err := statedKindOf(ctx, tx, other); err != nil {
			return "", "", "", err
		} else if kindsClash(ownKind, kind) {
			continue
		}
		b, p, err := macKinds(ctx, tx, other)
		if err != nil {
			return "", "", "", err
		}
		if !b && p {
			fits = append(fits, other)
		}
	}
	if len(fits) != 1 {
		return "", "", "", nil
	}
	// A pair a person kept separate still counts above: it keeps the name ambiguous for any third row (review r2 of #871 M1).
	if apart, err := keptApart(ctx, tx, id, fits[0]); apart || err != nil {
		return "", "", "", err
	}
	if together, err := onlineTogether(ctx, tx, id, fits[0], now); together || err != nil {
		return "", "", "", err
	}
	if from, into, err = keptOrder(ctx, tx, id, fits[0]); from == "" || err != nil {
		return "", "", "", err
	}
	return from, into, "the same host name " + name + " and a private Wi-Fi address", nil
}

// onlineTogether reports whether two rows of one name may be two machines online at the same time, on their times alone, whatever
// their addresses (review #831 N1: a lease that moved to a printer, or an intruder taking the address of a phone seen seconds ago, says
// nothing): either one of them was seen less than rotationQuiet ago while the other was seen since (it may still answer), or they
// were both seen over a stretch of at least rotationQuiet (lifetimes that overlap that long are two machines). A single late sighting
// of the old row just after the new one appeared (a queued scan result) overlaps for less than rotationQuiet and is not enough
// (review #831 N5). A rotation to the same address joins once the old row has been quiet for rotationQuiet.
func onlineTogether(ctx context.Context, tx *sql.Tx, a, b string, now time.Time) (bool, error) {
	var firstA, lastA, firstB, lastB string
	if err := tx.QueryRowContext(ctx, `SELECT x.first_seen, x.last_seen, y.first_seen, y.last_seen FROM inv_asset x, inv_asset y WHERE x.id = ? AND y.id = ?`,
		a, b).Scan(&firstA, &lastA, &firstB, &lastB); err != nil {
		return false, fmt.Errorf("inventory: read devices: %w", err)
	}
	ts := func(v string) (time.Time, bool) {
		t, err := time.Parse(time.RFC3339Nano, v)
		return t, err == nil
	}
	fa, ok1 := ts(firstA)
	la, ok2 := ts(lastA)
	fb, ok3 := ts(firstB)
	lb, ok4 := ts(lastB)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return true, nil // an unreadable time: do not join
	}
	earlier := la
	if lb.Before(la) {
		earlier = lb
	}
	if now.Sub(earlier) < rotationQuiet {
		return true, nil
	}
	start := fa
	if fb.After(fa) {
		start = fb
	}
	return earlier.Sub(start) >= rotationQuiet, nil
}

// macMemory bounds how old the other row's sighting of the shared MAC may be: past 30 days a MAC is a stranger's again.
const macMemory = 30 * 24 * time.Hour

// wireMAC selects the mac observations a sensor made on the wire: not the agent's own claim, not a chassis mark.
const wireMAC = `field = 'mac' AND source <> 'agent' AND evidence IS NOT '` + chassisEvidence + `'`

// macHolders lists the devices but except and the box that a sensor saw with mac since. The partial index inv_observation_mac_ix
// (migration 0010) serves the lookup.
func macHolders(ctx context.Context, tx *sql.Tx, mac, except, since string) ([]string, error) {
	return candidates(ctx, tx, `SELECT DISTINCT asset_id FROM inv_observation WHERE `+wireMAC+` AND value = ? AND seen_at >= ? AND asset_id <> ?
		AND asset_id NOT IN (SELECT id FROM inv_asset WHERE is_box = 1)`, mac, since, except)
}

// newestWireMAC is the wire MAC a sensor saw last on a device: the MAC its column holds by INV-1, unless another row owns it. "" when none.
func newestWireMAC(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	var m string
	err := tx.QueryRowContext(ctx, `SELECT value FROM inv_observation WHERE asset_id = ? AND `+wireMAC+` ORDER BY seen_at DESC, id DESC LIMIT 1`, id).Scan(&m)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	} else if err != nil {
		return "", fmt.Errorf("inventory: read the newest MAC: %w", err)
	}
	return m, nil
}

// agentCardIs reports whether a row may join on mac as far as its agent goes (review r2 of #862 L1): a row with no agent bound, or one
// whose bound agent last reported mac as its card. On an agent-bound laptop the column holds the agent's card; a MAC only sensors saw
// there (a range extender's rewritten client MAC) is no key, so a machine that copies it while the laptop is away stays a new device.
func agentCardIs(ctx context.Context, tx *sql.Tx, id, mac string) (bool, error) {
	var card sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT (SELECT o.value FROM inv_observation o WHERE o.asset_id = a.id AND o.field = 'mac' AND o.source = 'agent'
		ORDER BY o.seen_at DESC, o.id DESC LIMIT 1) FROM inv_asset a WHERE a.id = ? AND a.agent_key IS NOT NULL`, id).Scan(&card)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("inventory: read the agent's card: %w", err)
	}
	return card.Valid && card.String == mac, nil
}

// sameMAC finds the other row of a machine whose newest MAC another row already owned. resolve finds a device by its
// MAC column, and RecomputeAsset never gives a row a MAC another row owns: so when a device's newest MAC was blocked (an older build kept
// a scan's two-day-old MAC as the device's MAC while the name rule had joined the new private MAC into it), the next sighting of that
// MAC made a second row. Two rows are joined only when the MAC a sensor saw **last** on each is the same locally administered MAC, the
// other row's sighting of it is within macMemory, and no other row holds it; neither row carries a burned-in MAC (a private MAC
// never joins a burned-in-MAC device); they state no other name, model or OS (facts, differ); they were not online together
// (onlineTogether); never the box. An older MAC of a device is no key (review r1 of #862 H1): a machine that takes one while the device
// is away is a device of its own and is announced, as on main; a device that goes back to an older MAC is joined by the name rule
// (sameMachine) when it carries its name. A row an agent is bound to joins only on the card its agent reports (agentCardIs). The row
// that stays: keptOrder.
func sameMAC(ctx context.Context, tx *sql.Tx, id string, now time.Time) (from, into, why string, err error) {
	var isBox bool
	if err := tx.QueryRowContext(ctx, `SELECT is_box FROM inv_asset WHERE id = ?`, id).Scan(&isBox); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", "", nil
		}
		return "", "", "", fmt.Errorf("inventory: read device: %w", err)
	}
	if isBox {
		return "", "", "", nil
	}
	shared, err := newestWireMAC(ctx, tx, id)
	if err != nil || shared == "" {
		return "", "", "", err
	}
	others, err := macHolders(ctx, tx, shared, id, store.FormatTS(now.Add(-macMemory)))
	if err != nil || len(others) != 1 {
		return "", "", "", err
	}
	other := others[0]
	if theirs, err := newestWireMAC(ctx, tx, other); err != nil || theirs != shared {
		return "", "", "", err
	}
	for _, x := range []string{id, other} { // a burned-in MAC (shared or not) is a switch, a proxy or a server, never a rotation
		if burned, _, err := macKinds(ctx, tx, x); burned || err != nil {
			return "", "", "", err
		}
	}
	for _, x := range []string{id, other} {
		if ok, err := agentCardIs(ctx, tx, x, shared); !ok || err != nil {
			return "", "", "", err
		}
	}
	own, err := facts(ctx, tx, id)
	if err != nil {
		return "", "", "", err
	}
	theirs, err := facts(ctx, tx, other)
	if err != nil || differ(own, theirs) {
		return "", "", "", err
	}
	if together, err := onlineTogether(ctx, tx, id, other, now); together || err != nil {
		return "", "", "", err
	}
	if from, into, err = keptOrder(ctx, tx, id, other); from == "" || err != nil {
		return "", "", "", err
	}
	return from, into, "a sensor saw both last with the MAC " + shared, nil
}

// keptOrder orders two rows of one machine: the row that stays is one a person declared, else an approved row a person
// watches when the other is ignored (a join never hides a watched server's findings behind an ignored
// duplicate; a declared row that is ignored stays and joinAs watches it again, review r1 L1 of #948), else an approved one, else the
// older one (first_seen, then the smaller id); so a person's approval, an enrolment's and a declared address stay where they are. ""
// when both were declared (a person keeps them apart).
func keptOrder(ctx context.Context, tx *sql.Tx, x, y string) (from, into string, err error) {
	type row struct {
		id, origin, first string
		approved, ignored bool
	}
	read := func(id string) (row, error) {
		r := row{id: id}
		err := tx.QueryRowContext(ctx, `SELECT origin, approved, first_seen, ignored_at IS NOT NULL FROM inv_asset WHERE id = ?`, id).Scan(&r.origin, &r.approved, &r.first, &r.ignored)
		if err != nil {
			err = fmt.Errorf("inventory: read device: %w", err)
		}
		return r, err
	}
	a, err := read(x)
	if err != nil {
		return "", "", err
	}
	b, err := read(y)
	if err != nil {
		return "", "", err
	}
	if a.origin == "manual" && b.origin == "manual" {
		return "", "", nil
	}
	stays := func(p, q row) bool { // p is kept over q
		switch {
		case (p.origin == "manual") != (q.origin == "manual"): // a declared row first: it keeps its origin and typed address; joinAs
			return p.origin == "manual" // watches it again when the other row is approved and watched, and carries that approval
		case p.ignored != q.ignored && (!p.ignored && p.approved || !q.ignored && q.approved): // a watched, approved row over an ignored one
			return !p.ignored
		case p.approved != q.approved:
			return p.approved
		case p.first != q.first:
			return p.first < q.first
		}
		return p.id < q.id
	}
	if stays(a, b) {
		return b.id, a.id, nil
	}
	return a.id, b.id, nil
}

// agentOrphan finds the row an agent made at an address no device held yet, which has since lost that address: the agent
// connected from the address and said its card there has MAC M (agent-intake INV-12 checks the address against the agent's own
// interfaces); M could not become the row's MAC because this device owns it; and a sensor that saw a known MAC at the address took
// the address away (claimIP: a sensor's MAC outranks an address-only row). Such a row has no address and no MAC, only the agent's
// mac observation M, and joins the device that owns M. A row that still has its address is left alone: an agent's MAC claim on its
// own never moves a report (INV-12). Exactly one such row; never the box. Also the other way round: a row with no address
// whose MAC is the card this device's bound agent reports now (see below).
func agentOrphan(ctx context.Context, tx *sql.Tx, id string) (string, string, error) {
	var mac sql.NullString
	var isBox bool
	if err := tx.QueryRowContext(ctx, `SELECT mac, is_box FROM inv_asset WHERE id = ?`, id).Scan(&mac, &isBox); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", nil
		}
		return "", "", fmt.Errorf("inventory: read device: %w", err)
	}
	if isBox {
		return "", "", nil
	}
	if mac.Valid {
		ids, err := candidates(ctx, tx, `SELECT a.id FROM inv_asset a WHERE a.id <> ? AND a.ip IS NULL AND a.mac IS NULL AND a.is_box = 0 AND a.origin = 'discovered'
		AND EXISTS (SELECT 1 FROM inv_observation o WHERE o.asset_id = a.id AND o.field = 'mac' AND o.source = 'agent' AND o.value = ?)`, id, mac.String)
		if err != nil {
			return "", "", err
		}
		if len(ids) == 1 {
			return ids[0], "its agent reported the MAC " + mac.String + " of this device and its address went to this device", nil
		}
	}
	// The other way round (review #831 N3): this device's bound agent now reports a card a sensor found first (a laptop off its dock,
	// on Wi-Fi). The sensor's row for that card lost its address to this device when the node reported from it (keyHit, claimIP), so it
	// has a MAC and no address: it is this machine's card.
	var card sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT o.value FROM inv_observation o JOIN inv_asset d ON d.id = o.asset_id
		WHERE o.asset_id = ? AND o.field = 'mac' AND o.source = 'agent' AND d.agent_key IS NOT NULL ORDER BY o.seen_at DESC, o.id DESC LIMIT 1`, id).Scan(&card)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (!card.Valid || card.String == mac.String) {
		return "", "", nil
	} else if err != nil {
		return "", "", fmt.Errorf("inventory: read the agent's card: %w", err)
	}
	ids, err := candidates(ctx, tx, `SELECT id FROM inv_asset WHERE id <> ? AND ip IS NULL AND mac = ? AND is_box = 0 AND origin = 'discovered' AND agent_key IS NULL`, id, card.String)
	if err != nil || len(ids) != 1 {
		return "", "", err
	}
	return ids[0], "the agent bound to this device reports the card " + card.String + " and its address went to this device", nil
}

// foldSoftware folds each software line device from holds that device into holds too (the same product, train and installation) into
// into's line, before from's lines move. A line pairs with into's line of the same installation, else a line whose installation is not
// known pairs with one line of the other (the one at the same release first); each line folds at most once, so two installations of one
// device never fold together (INV-54), and a kept line of no known installation takes the folded line's: every reading of from's line moves to into's line, and of two readings of the same source and instance
// the newer one stays (a person's entry included). into's line is settled again. It returns the id of every line it removed mapped
// to the line that stays (lifecycle.Merge.Software), so the modules that point at a software line follow it; the folded lines are
// deleted after the participants ran (dropFoldedLines). Nothing else is removed: the lines left on from move with their ids.
func foldSoftware(ctx context.Context, tx *sql.Tx, s *Service, from, into string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.id, i.id, f.state, i.state, ifnull(f.not_installed_at, ''), ifnull(f.not_installed_by, ''), f.install, i.install,
		(ifnull(f.version, '') <> '' AND f.version = i.version) OR (ifnull(f.pkg_version, '') <> '' AND f.pkg_version = i.pkg_version)
		FROM inv_software f JOIN inv_software i ON i.asset_id = ?2 AND i.product_key = f.product_key AND i.line = f.line WHERE f.asset_id = ?1
		ORDER BY f.id, i.first_seen, i.id`, from, into)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the software both devices hold: %w", err)
	}
	type fold struct {
		gone, kept, goneState, keptState, markedAt, markedBy, goneInstall, keptInstall string
		sameRelease                                                                    bool
	}
	var pairs []fold
	for rows.Next() {
		var f fold
		if err := rows.Scan(&f.gone, &f.kept, &f.goneState, &f.keptState, &f.markedAt, &f.markedBy, &f.goneInstall, &f.keptInstall, &f.sameRelease); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the software both devices hold: %w", err)
		}
		pairs = append(pairs, f)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the software both devices hold: %w", err)
	}
	var folds []fold
	used := map[string]bool{} // line ids are unique across devices
	take := func(ok func(f fold) bool) {
		for _, f := range pairs {
			if !used[f.gone] && !used[f.kept] && ok(f) {
				used[f.gone], used[f.kept] = true, true
				folds = append(folds, f)
			}
		}
	}
	unknown := func(f fold) bool { return f.goneInstall == "" || f.keptInstall == "" }
	take(func(f fold) bool { return f.goneInstall == f.keptInstall })
	take(func(f fold) bool { return unknown(f) && f.sameRelease })
	take(unknown)
	slices.SortFunc(folds, func(a, b fold) int { return strings.Compare(a.gone, b.gone) })
	var out map[string]string
	now := s.now()
	for _, f := range folds {
		for _, q := range []string{
			// a release both rows' sources read is one reading of the machine: first seen when either row first read that release
			// (a person's entry keeps the time the person set it)
			`UPDATE inv_software_reading SET first_seen = (SELECT min(g.first_seen) FROM inv_software_reading g WHERE g.software_id IN (?1, ?2)
				AND g.source <> 'manual' AND ifnull(g.version, '') = ifnull(inv_software_reading.version, '') AND ifnull(g.pkg_version, '') = ifnull(inv_software_reading.pkg_version, ''))
				WHERE software_id IN (?1, ?2) AND source <> 'manual'`,
			// of two readings of one source, instance and address, the newer stays (two interfaces' readings are two, INV-57)
			`DELETE FROM inv_software_reading WHERE software_id = ?1 AND EXISTS (SELECT 1 FROM inv_software_reading g WHERE g.software_id = ?2
				AND g.source = inv_software_reading.source AND g.instance = inv_software_reading.instance AND g.addr_id = inv_software_reading.addr_id
				AND g.seen_at > inv_software_reading.seen_at)`,
			`DELETE FROM inv_software_reading WHERE software_id = ?2 AND EXISTS (SELECT 1 FROM inv_software_reading k WHERE k.software_id = ?1
				AND k.source = inv_software_reading.source AND k.instance = inv_software_reading.instance AND k.addr_id = inv_software_reading.addr_id)`,
			`UPDATE inv_software_reading SET software_id = ?1 WHERE software_id = ?2`,

			`UPDATE inv_software SET first_seen = min(first_seen, (SELECT first_seen FROM inv_software WHERE id = ?2)),
				last_seen = max(last_seen, (SELECT last_seen FROM inv_software WHERE id = ?2)) WHERE id = ?1`,
			// the folded line itself goes after the lifecycle participants ran (dropFoldedLines): rows of other modules that point at it
			// follow it to the kept line first (lifecycle.Merge.Software)
			`UPDATE inv_software_event SET software_id = ?1 WHERE software_id = ?2`, // the folded line's history is the kept line's
			`UPDATE inv_replaced SET software_id = ?1 WHERE software_id = ?2`,       // and its notes (INV-73)
		} {
			if _, err := tx.ExecContext(ctx, q, f.kept, f.gone); err != nil {
				return nil, fmt.Errorf("inventory: fold software: %w", err)
			}
		}
		// a person's "not installed" on the folded line is kept (into's own mark, when it has one, stays): the resolver lifts it only for a
		// reading first seen after the mark
		if f.markedAt != "" && f.keptState != stateNotInstalled {
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET state = CASE WHEN state = 'removed' THEN 'removed' ELSE 'not_installed' END,
				not_installed_at = ?, not_installed_by = ? WHERE id = ? AND not_installed_at IS NULL`, f.markedAt, nullStr(f.markedBy), f.kept); err != nil {
				return nil, fmt.Errorf("inventory: fold software: %w", err)
			}
		}
		if f.keptInstall == "" && f.goneInstall != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET install = ? WHERE id = ?`, f.goneInstall, f.kept); err != nil {
				return nil, fmt.Errorf("inventory: fold software: %w", err)
			}
		}
		if _, err := s.settleLine(ctx, tx, f.kept, now, nil); err != nil {
			return nil, err
		}
		if out == nil {
			out = map[string]string{}
		}
		out[f.gone] = f.kept
	}
	return out, nil
}

// dropFoldedLines deletes the lines foldSoftware folded into another (gone to kept), once the lifecycle participants moved what they
// keep about them, before from's other lines move to into.
func dropFoldedLines(ctx context.Context, tx *sql.Tx, folded map[string]string) error {
	for gone := range folded {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_software WHERE id = ?`, gone); err != nil {
			return fmt.Errorf("inventory: fold software: %w", err)
		}
	}
	return nil
}

// foldServices folds each open port device from holds that device into holds too (same port, protocol and source) into into's row
// before from's rows move: the newer reading's name, product, version and detail win, the times (seen, read) are the later ones and
// the confidence the higher one.
func foldServices(ctx context.Context, tx *sql.Tx, from, into string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE inv_service SET
		name = CASE WHEN g.seen_at > inv_service.seen_at THEN g.name ELSE inv_service.name END,
		product = CASE WHEN g.seen_at > inv_service.seen_at THEN coalesce(g.product, inv_service.product) ELSE coalesce(inv_service.product, g.product) END,
		version = CASE WHEN g.seen_at > inv_service.seen_at THEN coalesce(g.version, inv_service.version) ELSE coalesce(inv_service.version, g.version) END,
		detail = CASE WHEN g.seen_at > inv_service.seen_at THEN coalesce(g.detail, inv_service.detail) ELSE coalesce(inv_service.detail, g.detail) END,
		confidence = max(inv_service.confidence, g.confidence),
		seen_at = max(inv_service.seen_at, g.seen_at),
		read_at = CASE WHEN g.read_at > coalesce(inv_service.read_at, '') THEN g.read_at ELSE inv_service.read_at END
		FROM inv_service AS g WHERE g.asset_id = ?1 AND inv_service.asset_id = ?2 AND g.port = inv_service.port AND g.proto = inv_service.proto AND g.source = inv_service.source
		AND g.addr_id = inv_service.addr_id`,
		from, into); err != nil {
		return fmt.Errorf("inventory: fold open ports: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_service WHERE asset_id = ?1 AND EXISTS (SELECT 1 FROM inv_service i WHERE i.asset_id = ?2
		AND i.port = inv_service.port AND i.proto = inv_service.proto AND i.source = inv_service.source AND i.addr_id = inv_service.addr_id)`, from, into); err != nil {
		return fmt.Errorf("inventory: fold open ports: %w", err)
	}
	return nil
}

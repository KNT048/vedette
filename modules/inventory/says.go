package inventory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
	"github.com/knt048/vedette/core/store"
)

// Says: the short texts devices say about themselves (SNMP description, LLDP and CDP description, mDNS record, DHCP vendor class, the
// SERVER line of a UPnP announcement, the Server line and sign-in prompt the box's own scan heard), kept in inv_says and read against the Recog fingerprints (recog.go) to offer a person a suggestion. Nothing here is an
// observation: no field of a device, no finding, no scan decision reads these tables (TestRecogIsReadByNoMatchingCode).

var _ observe.SaysSink = (*Service)(nil)

// SaysTTL is how long a text not heard again is kept, and how old a suggestion can be.
const SaysTTL = 30 * 24 * time.Hour

// saysCap is how many rows one device keeps of a kind (the newest by last_seen). An mDNS record is one row per TXT key.
func saysCap(k observe.SaysKind) int {
	switch k {
	case observe.SaysMDNS:
		return 8
	case observe.SaysWebUA: // enough distinct families to see that one card speaks for several systems (webuaConflict)
		return 4
	case observe.SaysRTSPServer:
		return 1
	}
	return 2
}

// WebUATTL is how long a web request's family token is kept: a weak, fast-changing fact (a laptop's browser, a phone behind the same
// card) is not kept for the 30 days of a text a device states about itself.
const WebUATTL = 7 * 24 * time.Hour

// saysTTL is how long a kind is kept after it was last heard.
func saysTTL(k observe.SaysKind) time.Duration {
	if k == observe.SaysWebUA {
		return WebUATTL
	}
	return SaysTTL
}

// webuaFamilies are the tokens the passive sensor reduces a web request's User-Agent to (the names Recog gives these systems): a
// family, never a version, a browser or a device model. Any other text of the kind is dropped.
var webuaFamilies = map[string]bool{
	"Microsoft Windows": true, "Apple Mac OS X": true, "Apple iOS": true, "Google Android": true, "Linux": true, "Google Chrome OS": true,
}

// SaysStats counts what the intake dropped, since start (a sensor counts its own rejections, sensor-protocol).
type SaysStats struct {
	TooLong   int64 // a text at or over the cap: possibly cut, neither kept nor read
	Dropped   int64 // an unknown device or card, a kind its role may not send, a malformed or stale row
	Recovered int64 // reads of the fingerprints that panicked
}

type saysCounters struct{ tooLong, dropped atomic.Int64 }

// SaysStats returns the counters.
func (s *Service) SaysStats() SaysStats {
	st := SaysStats{TooLong: s.says.tooLong.Load(), Dropped: s.says.dropped.Load()}
	if set := s.recogSet(); set != nil {
		st.Recovered = set.Recovered()
	}
	return st
}

func saysHash(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// saysItem is one row ready to be written: validated, of a known device, redacted and (for a text that is read and not kept) already
// derived.
type saysItem struct {
	observe.Says
	text    string // what is kept (redacted); for a text that is read and not kept, the raw text, which is never written
	heardAt string
	device  string   // the device the row was found to belong to before the writer was taken
	names   string   // ownNames.key of that device's names when the text was redacted
	derived *derived // a text that is read and not kept only
}

// RecordSays implements observe.SaysSink: it keeps the texts devices said and reads them. It never fails for a row it cannot keep
// (a kind its role may not send, a text at the cap, an unknown device or card, a stale row): that row is dropped and counted.
//
// The order: each row's device is found and its own names read first (a read), then the text is redacted with them and read against
// the fingerprints, and only then is the single writer taken; inside it the device is found again, and a row whose device or names
// changed in between is redacted again there (rare: a merge, or a name heard in that instant).
func (s *Service) RecordSays(ctx context.Context, says []observe.Says) error {
	if len(says) == 0 {
		return nil
	}
	if on, err := s.recogEnabled(ctx, s.db.Reader()); err != nil || !on {
		return err // switched off: nothing is kept or read (the texts of before stay until they expire and are not shown)
	}
	now := s.clock().UTC()
	var items []saysItem
	for _, x := range says {
		if !observe.SaysAllowed(x.Kind, x.Role) || (x.Device == "" && x.MAC == "") {
			s.says.dropped.Add(1)
			continue
		}
		if x.Cut || (x.Text != "" && len(x.Text) >= observe.MaxSaysText) {
			s.says.tooLong.Add(1)
			continue
		}
		if !observe.ValidSaysText(x.Text) {
			s.says.dropped.Add(1)
			continue
		}
		heard := x.HeardAt.UTC()
		if heard.IsZero() || heard.After(now.Add(time.Minute)) {
			heard = now
		}
		if now.Sub(heard) > saysTTL(x.Kind) || (x.Kind == observe.SaysWebUA && !webuaFamilies[x.Text]) {
			s.says.dropped.Add(1)
			continue
		}
		it := saysItem{Says: x, heardAt: store.FormatTS(heard)}
		if x.MAC != "" {
			m, ok := normMAC(x.MAC)
			if !ok {
				s.says.dropped.Add(1)
				continue
			}
			it.MAC = m
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		return nil
	}
	// the device of each row and its names, read before the writer is taken; a row of no device is dropped here (no device is made
	// from a text)
	rd := s.db.Reader()
	names := map[string]ownNames{}
	kept := items[:0]
	for _, it := range items {
		id, err := s.saysDevice(ctx, rd, it.Says)
		if err != nil {
			return err
		}
		if id == "" {
			s.says.dropped.Add(1)
			continue
		}
		n, ok := names[id]
		if !ok {
			if n, err = s.ownNamesOf(ctx, rd, id); err != nil {
				return err
			}
			names[id] = n
		}
		it.device = id
		if !s.prepareSays(&it, n) {
			s.says.dropped.Add(1)
			continue
		}
		kept = append(kept, it)
	}
	items = kept
	if len(items) == 0 {
		return nil
	}
	d := s.newDeriver()         // the fingerprints read the batch's texts here, before the single writer is taken
	oids := map[string]string{} // the object id of each SNMP device of the batch: its description is read with it
	for _, it := range items {
		if it.Kind == observe.SaysSysObjID {
			oids[it.Device] = it.text
		}
	}
	for _, it := range items {
		switch {
		case observe.SaysDerivedOnly(it.Kind):
		case it.Kind == observe.SaysSysDescr:
			d.warmSNMP(oids[it.Device], it.text)
		default:
			d.warm(it.Kind, it.text)
		}
	}
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		touched := map[string]map[observe.SaysKind]bool{}
		txNames := map[string]ownNames{}
		for _, it := range items {
			id, err := s.saysDevice(ctx, tx, it.Says)
			if err != nil {
				return err
			}
			if id == "" {
				s.says.dropped.Add(1)
				continue
			}
			n, ok := txNames[id]
			if !ok {
				if n, err = s.ownNamesOf(ctx, tx, id); err != nil {
					return err
				}
				txNames[id] = n
			}
			if id != it.device || n.key != it.names { // the device was merged, or a name was heard, since the text was redacted
				it.device = id
				if !s.prepareSays(&it, n) {
					s.says.dropped.Add(1)
					continue
				}
			}
			if observe.SaysDerivedOnly(it.Kind) {
				if err := s.putDerivedOnly(ctx, tx, id, it); err != nil {
					return err
				}
				if touched[id] == nil { // no text to read again; what Recog applies is weighed again with the new reading
					touched[id] = map[observe.SaysKind]bool{}
				}
				continue
			}
			if err := keepSays(ctx, tx, id, it); err != nil {
				return err
			}
			if touched[id] == nil {
				touched[id] = map[observe.SaysKind]bool{}
			}
			touched[id][it.Kind] = true
		}
		for id, kinds := range touched {
			if err := s.rederive(ctx, tx, d, id, kinds); err != nil {
				return err
			}
		}
		return nil
	})
}

// prepareSays makes what is kept of a row with the names of its device: a text that is read and not kept is read now (its names do
// not matter: nothing of it is written); any other is redacted. False when nothing that may be kept is left.
func (s *Service) prepareSays(it *saysItem, n ownNames) bool {
	it.names = n.key
	if observe.SaysDerivedOnly(it.Kind) {
		it.text = it.Text // read, never kept: a vendor class can carry a serial that the fingerprint needs to match, a sign-in prompt is text a person typed
		it.derived = s.deriveOne(it.Kind, it.Text)
		return true
	}
	if it.Kind == observe.SaysWebUA {
		it.text = it.Text // one of webuaFamilies, checked at intake: no text of the device's own
		return true
	}
	it.text = redactKept(s.recogSet(), it.Kind, it.Text, n)
	return it.text != "" && observe.ValidSaysText(it.text)
}

// redactKept is the copy of a text that is kept, and read: what the fingerprint says names the machine goes first (a uname-style
// description holds the host name; the fingerprint finds it in the text as the device sent it), then the names the device gave
// itself, then what any text can hold (addresses, host names, serial numbers, locations), with the rules of its shape.
func redactKept(set *recog.Set, k observe.SaysKind, text string, n ownNames) string {
	if k == observe.SaysUPnPDesc {
		return redactUPnPDesc(text, n) // value by value: a value redaction would change goes whole (upnpdesc.go)
	}
	t := text
	if f, ok := saysFile(k); ok {
		t = set.Redact(f, t)
	}
	t = n.mask(t)
	if bannerKind(k) {
		return redactBanner(t) // a Server line has its own redaction: the labels a fingerprint reads stay
	}
	t = redactSays(t)
	if k == observe.SaysMDNS && t != strings.TrimSpace(spacesRE.ReplaceAllString(text, " ")) {
		return "" // an mDNS row is one value a person can set: a value that held an address, a name or a serial is dropped whole
	}
	return t
}

// remaskSays applies the names device id has now (and extra ones: the names of a device that joins it) to the texts it keeps: a name
// heard, typed or joined after a text was kept is masked in it as it would have been at intake (rewriteSays). Every write of a name
// ends here: Record (a host name a source heard), a person's name for the device (patchTx) and a merge (joinSays).
func (s *Service) remaskSays(ctx context.Context, tx *sql.Tx, id string, extra ...string) error {
	_, err := s.rewriteSays(ctx, tx, id, false, extra...)
	return err
}

// redactAgain is what may be kept, or handed over, of a text already kept: the redaction of today with the device's names of today
// (redactKept), "" when the text must go (an mDNS row that would change, a text left invalid). It is idempotent: what it returns,
// given again, comes back unchanged (TestRedactAgainIsIdempotent), so a feature that hands a kept text to someone else calls it at
// send time and sends what it returns, and the pass of a new redaction revision (RedactPass) runs it over every stored row.
func redactAgain(set *recog.Set, k observe.SaysKind, text string, n ownNames) string {
	switch {
	case k == observe.SaysWebUA: // a family token of our own
		if webuaFamilies[text] {
			return text
		}
		return ""
	case observe.SaysDerivedOnly(k):
		return "" // never kept
	}
	t := redactKept(set, k, text, n)
	if t == "" || !observe.ValidSaysText(t) {
		return ""
	}
	return t
}

// rewriteSays rewrites the texts device id keeps: full, with redactAgain (a new redaction revision); else with the device's names
// only. A changed text is kept under its new hash with its first and last heard times (two that become one are one row, the earliest
// first and the latest last); a text that must go is dropped (an mDNS row that held a name or an address). The kinds that changed are
// read again. It returns how many rows changed or went.
func (s *Service) rewriteSays(ctx context.Context, tx *sql.Tx, id string, full bool, extra ...string) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT kind, text_hash, text FROM inv_says WHERE asset_id = ?`, id)
	if err != nil {
		return 0, fmt.Errorf("inventory: read the texts of a device: %w", err)
	}
	type row struct{ kind, hash, text string }
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.kind, &r.hash, &r.text); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("inventory: read the texts of a device: %w", err)
		}
		list = append(list, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, fmt.Errorf("inventory: read the texts of a device: %w", err)
	}
	if len(list) == 0 {
		return 0, nil
	}
	n, err := s.ownNamesOf(ctx, tx, id, extra...)
	if err != nil || (n.re == nil && !full) {
		return 0, err
	}
	set := s.recogSet()
	kinds, changed := map[observe.SaysKind]bool{}, 0
	for _, r := range list {
		k := observe.SaysKind(r.kind)
		var t string
		switch {
		case full:
			t = redactAgain(set, k, r.text, n)
		case k == observe.SaysWebUA: // a family token of our own: no name of the device
			continue
		case k == observe.SaysUPnPDesc: // value by value, as at intake
			t = redactUPnPDesc(r.text, n)
		default:
			if t = n.mask(r.text); t != r.text {
				t = strings.TrimSpace(spacesRE.ReplaceAllString(t, " "))
				if k == observe.SaysMDNS || !observe.ValidSaysText(t) {
					t = "" // an mDNS row is one value a person set: it goes whole, as at intake
				}
			}
		}
		if t == r.text {
			continue
		}
		kinds[k] = true
		changed++
		if t != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_says (asset_id, kind, text_hash, role, mac, text, first_seen, last_seen)
				SELECT asset_id, kind, ?4, role, mac, ?5, first_seen, last_seen FROM inv_says WHERE asset_id = ?1 AND kind = ?2 AND text_hash = ?3
				ON CONFLICT (asset_id, kind, text_hash) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)`,
				id, r.kind, r.hash, saysHash(t), t); err != nil {
				return 0, fmt.Errorf("inventory: redact a kept text again: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_says WHERE asset_id = ? AND kind = ? AND text_hash = ?`, id, r.kind, r.hash); err != nil {
			return 0, fmt.Errorf("inventory: redact a kept text again: %w", err)
		}
	}
	if len(kinds) == 0 {
		return 0, nil
	}
	return changed, s.rederive(ctx, tx, s.newDeriver(), id, kinds)
}

// redactRevision names the redaction rules (redact.go, the own names, the mDNS rule). Bump it when they change: the rows kept under an
// older one are redacted again once (RedactPass), so no stored text follows rules weaker than today's.
const redactRevision = "2"

// RedactPass redacts every stored text again when the redaction revision changed (or was never recorded: rows kept before the rules
// of this revision), a page of devices at a time, each page its own transaction; a pass cut short starts over harmlessly (redactAgain
// is idempotent). One audit row says how many texts changed. It runs first in the job "recog-pass".
func (s *Service) RedactPass(ctx context.Context) error {
	var v string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT value FROM inv_recog_state WHERE key = 'pass:redact'`).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("inventory: read the redaction revision: %w", err)
	}
	if v == redactRevision {
		return nil
	}
	after, total := "", 0
	for {
		var ids []string
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT asset_id FROM inv_says WHERE asset_id > ? ORDER BY asset_id LIMIT ?`, after, recogPassPage)
		if err != nil {
			return fmt.Errorf("inventory: list devices with texts: %w", err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if len(ids) == 0 {
			break
		}
		if err := s.db.Write(ctx, func(tx *sql.Tx) error {
			for _, id := range ids {
				n, err := s.rewriteSays(ctx, tx, id, true)
				if err != nil {
					return err
				}
				total += n
			}
			return nil
		}); err != nil {
			return err
		}
		after = ids[len(ids)-1]
		if len(ids) < recogPassPage {
			break
		}
	}
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('pass:redact', ?1, ?2, ?3)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`, redactRevision, s.now(), systemActor); err != nil {
			return fmt.Errorf("inventory: record the redaction revision: %w", err)
		}
		if total == 0 {
			return nil
		}
		return s.auditTx(ctx, tx, systemActor, "inventory.says_redacted", "-", fmt.Sprintf("%d kept texts redacted again under revision %s", total, redactRevision))
	})
}

// bannerKind says a kind is a Server line (of a web page, a video stream or a UPnP announcement) or a SIP user agent: a line of
// product tokens, redacted alike.
func bannerKind(k observe.SaysKind) bool {
	return k == observe.SaysHTTPServer || k == observe.SaysRTSPServer || k == observe.SaysSSDPServer || k == observe.SaysSIPUA
}

// ownNamesOf reads the names device id gave itself or was given (its host name, every host name a source heard it state: LLDP and CDP
// system names, DHCP option 12, mDNS, NetBIOS, a reverse lookup; the name a person gave it) and the words that name a product, which
// are never masked: the makers the fingerprint data knows and the device's own maker and model from any source (its OUI included).
func (s *Service) ownNamesOf(ctx context.Context, q querier, id string, extra ...string) (ownNames, error) {
	rows, err := q.QueryContext(ctx, `SELECT 'n', hostname FROM inv_asset WHERE id = ?1 AND hostname IS NOT NULL
		UNION SELECT 'n', user_name FROM inv_asset WHERE id = ?1 AND user_name IS NOT NULL
		UNION SELECT 'n', value FROM inv_observation WHERE asset_id = ?1 AND field = 'hostname'
		UNION SELECT 'p', vendor FROM inv_asset WHERE id = ?1 AND vendor IS NOT NULL
		UNION SELECT 'p', model FROM inv_asset WHERE id = ?1 AND model IS NOT NULL
		UNION SELECT 'p', value FROM inv_observation WHERE asset_id = ?1 AND field IN ('vendor', 'model')`, id)
	if err != nil {
		return ownNames{}, fmt.Errorf("inventory: read the names of a device: %w", err)
	}
	names, products := slices.Clone(extra), []string(nil)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			_ = rows.Close()
			return ownNames{}, fmt.Errorf("inventory: read the names of a device: %w", err)
		}
		if k == "n" {
			names = append(names, v)
		} else {
			products = append(products, v)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return ownNames{}, fmt.Errorf("inventory: read the names of a device: %w", err)
	}
	var makers map[string]bool
	if set := s.recogSet(); set != nil {
		makers = set.MakerNames()
	}
	return newOwnNames(names, products, makers), nil
}

// saysDevice finds the device a row belongs to: an SNMP text names it (the answer came from its read address), a passive text
// names the card that sent it. "" when the device is gone, is the box, or the card is no device's: the row is dropped, no device
// is made from a text.
func (s *Service) saysDevice(ctx context.Context, q querier, x observe.Says) (string, error) {
	var id string
	var err error
	switch x.Role {
	case observe.SaysFromSNMP, observe.SaysFromScan:
		err = q.QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE id = ? AND is_box = 0`, x.Device).Scan(&id)
	default:
		// a card of the device, or the chassis MAC its LLDP frames name (a join keeps it as a chassis "mac" observation): the same
		// cards an observation about that MAC reaches (chassisOwner)
		err = q.QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE is_box = 0 AND (mac = ?1 OR id IN (SELECT asset_id FROM inv_asset_address WHERE mac = ?1)
			OR id IN (SELECT asset_id FROM inv_observation WHERE field = 'mac' AND value = ?1 AND evidence = ?2)) ORDER BY last_seen DESC LIMIT 1`, x.MAC, chassisEvidence).Scan(&id)
	}
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inventory: find the device of a text: %w", err)
	}
	return id, nil
}

// keepSays stores a text (a text heard again moves its last_seen forward, and its first_seen back when the other sender heard it
// earlier) and trims the device's rows of the kind to the cap. A web server's Server line that the box's own scan and the passive
// sensor both send is one row (the key is the device, the kind and the text): its role is the sender that kept it first, its card the
// passive sensor's (the card it came from, which a split follows).
func keepSays(ctx context.Context, tx *sql.Tx, id string, it saysItem) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_says (asset_id, kind, text_hash, role, mac, text, first_seen, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
		ON CONFLICT (asset_id, kind, text_hash) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen),
			mac = CASE WHEN excluded.mac <> '' THEN excluded.mac ELSE mac END`,
		id, string(it.Kind), saysHash(it.text), string(it.Role), it.MAC, it.text, it.heardAt); err != nil {
		return fmt.Errorf("inventory: keep a text: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_says WHERE asset_id = ?1 AND kind = ?2 AND text_hash NOT IN
		(SELECT text_hash FROM inv_says WHERE asset_id = ?1 AND kind = ?2 ORDER BY last_seen DESC, text_hash LIMIT ?3)`, id, string(it.Kind), saysCap(it.Kind)); err != nil {
		return fmt.Errorf("inventory: trim the texts of a device: %w", err)
	}
	return nil
}

// PruneSays deletes the texts and readings not heard for their kind's time (SaysTTL; WebUATTL for a web request's family), with one
// audit row when it deleted any. It is the job "says-prune"
// (housekeeping: a retention the product states, so it runs while the module is off too).
func (s *Service) PruneSays(ctx context.Context) error {
	cut := store.FormatTS(s.clock().UTC().Add(-SaysTTL))
	cutUA := store.FormatTS(s.clock().UTC().Add(-WebUATTL))
	const expired = `last_seen < CASE kind WHEN 'webua' THEN ?2 ELSE ?1 END`
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		// a device whose older text expires may keep a newer one of another kind: what was read together with the expired text is read
		// again from what is left, so no reading outlives the text it was made from
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT asset_id FROM inv_says WHERE `+expired, cut, cutUA)
		if err != nil {
			return fmt.Errorf("inventory: find expiring texts: %w", err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		var n int64
		for _, q := range []string{`DELETE FROM inv_says WHERE ` + expired, `DELETE FROM inv_recog WHERE text_at < CASE kind WHEN 'webua' THEN ?2 ELSE ?1 END`} {
			r, err := tx.ExecContext(ctx, q, cut, cutUA)
			if err != nil {
				return fmt.Errorf("inventory: prune texts: %w", err)
			}
			c, _ := r.RowsAffected()
			n += c
		}
		d := s.newDeriver()
		for _, id := range ids {
			if err := s.rederive(ctx, tx, d, id, allSaysKinds()); err != nil {
				return err
			}
		}
		if n == 0 {
			return nil
		}
		return s.auditTx(ctx, tx, systemActor, "inventory.says_pruned", "-", fmt.Sprintf("%d rows older than 30 days (7 for a web request's system)", n))
	})
}

// joinSays gives device into the texts, readings and dismissals of device from, which joins it, then reads the texts of into again
// (the newest text of each kind is the one it shows) and moves the applied values and rejections (moveApplied). Rows into already
// has stay.
func (s *Service) joinSays(ctx context.Context, tx *sql.Tx, o *outbox, from, into string) error {
	var fromNames []string // the names of the device that joins: its texts and the kept device's are masked with both
	var host, user sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT hostname, user_name FROM inv_asset WHERE id = ?`, from).Scan(&host, &user); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("inventory: read the names of a device: %w", err)
	}
	for _, v := range []sql.NullString{host, user} {
		if v.Valid {
			fromNames = append(fromNames, v.String)
		}
	}
	for _, q := range []string{
		`UPDATE OR IGNORE inv_says SET asset_id = ?1 WHERE asset_id = ?2`,
		`UPDATE OR IGNORE inv_recog SET asset_id = ?1 WHERE asset_id = ?2 AND kind IN ('dhcp60', 'httprealm')`, // read and not kept: nothing to read again
		`UPDATE OR IGNORE inv_recog_dismissed SET asset_id = ?1 WHERE asset_id = ?2`,
	} {
		if _, err := tx.ExecContext(ctx, q, into, from); err != nil {
			return fmt.Errorf("inventory: move texts to the kept device: %w", err)
		}
	}
	for _, k := range observe.SaysKinds() {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_says WHERE asset_id = ?1 AND kind = ?2 AND text_hash NOT IN
			(SELECT text_hash FROM inv_says WHERE asset_id = ?1 AND kind = ?2 ORDER BY last_seen DESC, text_hash LIMIT ?3)`, into, string(k), saysCap(k)); err != nil {
			return fmt.Errorf("inventory: trim the texts of a device: %w", err)
		}
	}
	if err := s.remaskSays(ctx, tx, into, fromNames...); err != nil {
		return err
	}
	if err := s.rederive(ctx, tx, s.newDeriver(), into, allSaysKinds()); err != nil {
		return err
	}
	return s.moveApplied(ctx, tx, o, from, into)
}

// splitSays gives the device a split made (to) the texts that came from the card that split off (mac), and reads both devices'
// texts again: the suggestion of each is the one its own cards' texts give.
func (s *Service) splitSays(ctx context.Context, tx *sql.Tx, from, to, mac string) error {
	if mac != "" {
		for _, q := range []string{
			`UPDATE OR IGNORE inv_says SET asset_id = ?1 WHERE asset_id = ?2 AND mac = ?3`,
			`UPDATE OR IGNORE inv_recog SET asset_id = ?1 WHERE asset_id = ?2 AND mac = ?3 AND kind IN ('dhcp60', 'httprealm')`,
		} {
			if _, err := tx.ExecContext(ctx, q, to, from, mac); err != nil {
				return fmt.Errorf("inventory: give a card's texts to the split device: %w", err)
			}
		}
	}
	d := s.newDeriver()
	if err := s.rederive(ctx, tx, d, from, allSaysKinds()); err != nil {
		return err
	}
	return s.rederive(ctx, tx, d, to, allSaysKinds())
}

func allSaysKinds() map[observe.SaysKind]bool {
	m := map[observe.SaysKind]bool{}
	for _, k := range observe.SaysKinds() {
		m[k] = true
	}
	return m
}

// saysFile is the Recog file whose fingerprints know where a kind of text names the machine.
func saysFile(k observe.SaysKind) (recog.File, bool) {
	switch k {
	case observe.SaysSysDescr, observe.SaysLLDP, observe.SaysCDP:
		return recog.SNMPSysDescr, true
	case observe.SaysMDNS:
		return recog.MDNSDeviceInfo, true
	case observe.SaysHTTPServer, observe.SaysSSDPServer: // a UPnP announcement's SERVER line has the shape of a web page's
		return recog.HTTPServers, true
	case observe.SaysRTSPServer:
		return recog.RTSPServers, true
	case observe.SaysSIPUA:
		return recog.SIPUserAgents, true
	}
	return "", false // sysobjid (an object id), dhcp60 and httprealm (read, never kept), webua (a family token of our own), upnpdesc (fields of our own form, read by readUPnPDesc)
}

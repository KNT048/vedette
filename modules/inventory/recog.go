package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
	"github.com/knt048/vedette/core/store"
)

// Recog suggestions (CONTRACT INV-65): what the Recog fingerprints read of the texts a device said (says.go) is kept in inv_recog and
// shown on the device page as "Likely: ..." for a person to Confirm (the ordinary correction of a device, INV-41), Not this
// (inv_recog_dismissed) or Edit first. Nothing in this file or its tables is read by findings, matching, scan policy, a device's kind,
// exposure, mitigation or an AI context: TestRecogIsReadByNoMatchingCode holds it.

var (
	defaultRecog     *recog.Set
	defaultRecogOnce sync.Once
)

// recogSet is the fingerprint data: the one the Config gave, else the embedded data, loaded once (every pattern compiled at the
// first call, which New makes). nil when the embedded data does not load: suggestions are then off and the box says so in its log.
func (s *Service) recogSet() *recog.Set {
	if s.recog != nil {
		return s.recog
	}
	defaultRecogOnce.Do(func() {
		set, err := recog.Load()
		if err != nil {
			s.log.Error("inventory: the Recog fingerprint data did not load; suggestions are off", "error", err)
			return
		}
		defaultRecog = set
	})
	return defaultRecog
}

// RecogEnabled says whether texts are read and suggestions shown (the setting recog.enabled; on until an admin turns it off).
func (s *Service) RecogEnabled(ctx context.Context) (bool, error) {
	return s.recogEnabled(ctx, s.db.Reader())
}

func (s *Service) recogEnabled(ctx context.Context, q querier) (bool, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM inv_recog_state WHERE key = 'enabled'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("inventory: read the suggestions switch: %w", err)
	}
	return v != "false", nil
}

// SetRecogEnabled turns the reading of texts and the suggestions on or off (admin). Off takes effect at once: the device page shows
// none and nothing new is read; the kept texts expire on their own. One audit row says who did it.
func (s *Service) SetRecogEnabled(ctx context.Context, actor string, on bool) error {
	v := "true"
	if !on {
		v = "false"
	}
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('enabled', ?1, ?2, ?3)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`, v, s.now(), actor); err != nil {
			return fmt.Errorf("inventory: write the suggestions switch: %w", err)
		}
		return s.auditTx(ctx, tx, actor, "inventory.suggestions_switch", "-", map[bool]string{true: "on", false: "off"}[on])
	})
}

// derived is what reading a text gave.
type derived struct {
	res recog.Result
	ok  bool
}

// deriver reads texts against the fingerprints and remembers each read of a batch: the batch's texts are read before the writer is
// taken (RecordSays), so the transaction finds them done.
type deriver struct {
	set  *recog.Set
	memo map[string]derived
}

func (s *Service) newDeriver() *deriver {
	return &deriver{set: s.recogSet(), memo: map[string]derived{}}
}

func memoKey(parts ...string) string { return strings.Join(parts, "\x00") }

// warm reads a text now (the sysdescr of an SNMP answer is read with its object id by warmSNMP).
func (d *deriver) warm(k observe.SaysKind, text string) {
	if k == observe.SaysSysDescr || k == observe.SaysSysObjID {
		return
	}
	d.read(k, "", text)
}

func (d *deriver) warmSNMP(oid, descr string) { d.read(observe.SaysSysDescr, oid, descr) }

// read gives what a text says. For the SNMP kinds oid is the device's object id (the description is read with it); for the others
// it is empty.
func (d *deriver) read(k observe.SaysKind, oid, text string) derived {
	key := memoKey(string(k), oid, text)
	if r, ok := d.memo[key]; ok {
		return r
	}
	var r derived
	if d.set != nil {
		switch k {
		case observe.SaysSysDescr, observe.SaysSysObjID:
			r.res, r.ok = d.set.ReadSNMP(oid, text)
		case observe.SaysLLDP, observe.SaysCDP:
			r.res, r.ok = d.set.ReadSNMP("", text)
		case observe.SaysMDNS:
			r.res, r.ok = d.set.ReadFile(recog.MDNSDeviceInfo, text)
		case observe.SaysDHCPVendor:
			r.res, r.ok = d.set.ReadFile(recog.DHCPVendorClass, text)
		}
	}
	d.memo[key] = r
	return r
}

// maker reads the maker from an object id (the IANA enterprise number), remembered like any read.
func (d *deriver) maker(oid string) derived {
	key := memoKey("pen", oid)
	if r, ok := d.memo[key]; ok {
		return r
	}
	var r derived
	if d.set != nil {
		r.res, r.ok = d.set.MakerOfOID(oid)
	}
	d.memo[key] = r
	return r
}

// deriveOne reads a single text (a DHCP vendor class: read, never kept).
func (s *Service) deriveOne(k observe.SaysKind, text string) *derived {
	d := s.newDeriver()
	r := d.read(k, "", text)
	return &r
}

type saysRow struct{ kind, text, mac, lastSeen string }

// merge fills what a has not from b.
func merge(a, b recog.Result) recog.Result {
	if a.ID == "" {
		a.ID, a.Certainty = b.ID, b.Certainty
	}
	if a.Vendor == "" {
		a.Vendor = b.Vendor
	}
	if a.Model == "" {
		a.Model = b.Model
	}
	if a.OS == "" {
		a.OS = b.OS
	}
	if a.Hint == "" {
		a.Hint = b.Hint
	}
	return a
}

// rederive reads the texts a device keeps of the given kinds again and replaces its inv_recog rows of those kinds (a kind with no text
// or no result keeps none). The readings of a DHCP vendor class are not touched: the text is not kept, so they cannot be read again.
// Whatever path changed a device's texts (new text, expiry, merge, split, delete) ends here, so a reading never outlives its text.
func (s *Service) rederive(ctx context.Context, tx *sql.Tx, d *deriver, id string, kinds map[observe.SaysKind]bool) error {
	rows, err := tx.QueryContext(ctx, `SELECT kind, text, mac, last_seen FROM inv_says WHERE asset_id = ? ORDER BY last_seen DESC, text_hash`, id)
	if err != nil {
		return fmt.Errorf("inventory: read the texts of a device: %w", err)
	}
	var list []saysRow
	for rows.Next() {
		var r saysRow
		if err := rows.Scan(&r.kind, &r.text, &r.mac, &r.lastSeen); err != nil {
			_ = rows.Close()
			return fmt.Errorf("inventory: read the texts of a device: %w", err)
		}
		list = append(list, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("inventory: read the texts of a device: %w", err)
	}
	of := func(k observe.SaysKind) []saysRow {
		var out []saysRow
		for _, r := range list {
			if r.kind == string(k) {
				out = append(out, r)
			}
		}
		return out
	}
	type reading struct {
		kind     observe.SaysKind
		res      recog.Result
		textAt   string
		mac      string
		present  bool
		vendorFP string // the fingerprint of the maker when it is not the reading's own (an enterprise number)
	}
	var out []reading
	if kinds[observe.SaysSysDescr] || kinds[observe.SaysSysObjID] { // the SNMP pair: the description read with the object id; the object id's own maker
		oid, descr := of(observe.SaysSysObjID), of(observe.SaysSysDescr)
		oidText := ""
		if len(oid) > 0 {
			oidText = oid[0].text
		}
		if len(descr) > 0 {
			r := d.read(observe.SaysSysDescr, oidText, descr[0].text)
			out = append(out, reading{kind: observe.SaysSysDescr, res: r.res, textAt: descr[0].lastSeen, present: r.ok})
		} else {
			out = append(out, reading{kind: observe.SaysSysDescr})
		}
		obj := reading{kind: observe.SaysSysObjID}
		if len(oid) > 0 {
			obj.textAt, obj.present = oid[0].lastSeen, true
			if len(descr) == 0 { // the object id's own fingerprints (they read it with a description when there is one: that is the other reading)
				r := d.read(observe.SaysSysObjID, oidText, "")
				obj.res = r.res
			}
			if m := d.maker(oidText); m.ok && obj.res.Vendor == "" {
				obj.res.Vendor, obj.vendorFP = m.res.Vendor, m.res.ID
				obj.res.Certainty = m.res.Certainty
				if obj.res.ID == "" {
					obj.res.ID = m.res.ID
				}
			}
		}
		out = append(out, obj)
	}
	for _, k := range []observe.SaysKind{observe.SaysLLDP, observe.SaysCDP} {
		if !kinds[k] {
			continue
		}
		rs := of(k)
		if len(rs) == 0 {
			out = append(out, reading{kind: k})
			continue
		}
		r := d.read(k, "", rs[0].text)
		out = append(out, reading{kind: k, res: r.res, textAt: rs[0].lastSeen, mac: rs[0].mac, present: r.ok})
	}
	if kinds[observe.SaysMDNS] { // one row per TXT key: the newest result of each field wins
		rs := of(observe.SaysMDNS)
		rd := reading{kind: observe.SaysMDNS}
		for _, r := range rs {
			x := d.read(observe.SaysMDNS, "", r.text)
			if !x.ok {
				continue
			}
			if !rd.present {
				rd.present, rd.textAt, rd.mac = true, r.lastSeen, r.mac
			}
			rd.res = merge(rd.res, x.res)
		}
		out = append(out, rd)
	}
	derivedAt := s.now()
	for _, r := range out {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_recog WHERE asset_id = ? AND kind = ?`, id, string(r.kind)); err != nil {
			return fmt.Errorf("inventory: replace a reading: %w", err)
		}
		if !r.present || r.res.Empty() {
			continue
		}
		for _, f := range [][2]string{{"vendor", r.res.Vendor}, {"model", r.res.Model}, {"os", r.res.OS}, {"hint", r.res.Hint}} {
			if f[1] == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				id, string(r.kind), f[0], f[1], r.mac, fpOf(r.res.ID, r.vendorFP, f[0]), r.res.Certainty, r.textAt, derivedAt); err != nil {
				return fmt.Errorf("inventory: keep a reading: %w", err)
			}
		}
	}
	return nil
}

// fpOf is the fingerprint a field was read by: the maker read from an enterprise number has its own.
func fpOf(own, vendorFP, field string) string {
	if field == "vendor" && vendorFP != "" {
		return vendorFP
	}
	return own
}

// putDerivedOnly keeps what a DHCP vendor class said (the text itself is dropped): the reading of the device's kind dhcp60 is
// replaced when the new text gives a result.
func (s *Service) putDerivedOnly(ctx context.Context, tx *sql.Tx, id string, it saysItem) error {
	if it.derived == nil || !it.derived.ok || it.derived.res.Empty() {
		return nil
	}
	r := it.derived.res
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_recog WHERE asset_id = ? AND kind = 'dhcp60'`, id); err != nil {
		return fmt.Errorf("inventory: replace a reading: %w", err)
	}
	for _, f := range [][2]string{{"vendor", r.Vendor}, {"model", r.Model}, {"os", r.OS}, {"hint", r.Hint}} {
		if f[1] == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES (?, 'dhcp60', ?, ?, ?, ?, ?, ?, ?)`,
			id, f[0], f[1], it.MAC, r.ID, r.Certainty, it.heardAt, s.now()); err != nil {
			return fmt.Errorf("inventory: keep a reading: %w", err)
		}
	}
	return nil
}

// RecogPassNeeded says the texts of source ("says": the kept ones, "snmp": the stored SNMP answers) were last read under another
// revision of the data, the overlay, the deny list and the rules than the current one (or never): an upgrade reads them again once.
func (s *Service) RecogPassNeeded(ctx context.Context, source string) (bool, error) {
	set := s.recogSet()
	if set == nil {
		return false, nil
	}
	if on, err := s.recogEnabled(ctx, s.db.Reader()); err != nil || !on {
		return false, err
	}
	var v string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT value FROM inv_recog_state WHERE key = ?`, "pass:"+source).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("inventory: read the suggestions pass: %w", err)
	}
	return v != set.Revision(), nil
}

// RecogPassDone records that source was read again under the current revision.
func (s *Service) RecogPassDone(ctx context.Context, source string) error {
	set := s.recogSet()
	if set == nil || !validSource(source) {
		return nil
	}
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES (?1, ?2, ?3, ?4)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`, "pass:"+source, set.Revision(), s.now(), systemActor)
		return err
	})
}

func validSource(s string) bool {
	return s != "" && len(s) <= 20 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz") == ""
}

// recogPassPage is how many devices one transaction of the pass reads again.
const recogPassPage = 200

// RecogPass reads the kept texts again when the revision changed (the job "recog-pass"): a page of devices at a time, each page its
// own transaction, so a restart starts over harmlessly (the readings are replaced, never added to). It announces nothing to anyone:
// no part of the box depends on a reading.
func (s *Service) RecogPass(ctx context.Context) error {
	need, err := s.RecogPassNeeded(ctx, "says")
	if err != nil || !need {
		return err
	}
	d := s.newDeriver()
	after := ""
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
				if err := s.rederive(ctx, tx, d, id, allSaysKinds()); err != nil {
					return err
				}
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
	return s.RecogPassDone(ctx, "says")
}

// Suggestion is what the texts of a device say, offered to a person (contract.ts Suggestion). Each field is set only where no source
// and no person holds a value for it. Nothing here has changed the device.
type Suggestion struct {
	ID         string  `json:"id"`          // the kind of text it was read from; the key of "Not this"
	SourceKind string  `json:"source_kind"` // sysdescr, sysobjid, lldp, cdp, mdns or dhcp60
	HeardAt    string  `json:"heard_at"`
	Certainty  float64 `json:"certainty"` // 0..1; the page says "Possibly" under 0.9
	Vendor     string  `json:"vendor,omitempty"`
	Model      string  `json:"model,omitempty"`
	OS         string  `json:"os,omitempty"`
	// OSConfirmable: the OS names a version. A family alone ("Linux") is true but shown as information: typed as a person\'s OS it would
	// stand for what the device itself states later (INV-41: a person\'s OS replaces the OS its agent, SNMP answer and LLDP say).
	OSConfirmable bool   `json:"os_confirmable,omitempty"`
	Type          string `json:"type,omitempty"` // a device type id: "looks like a printer", never the device's type
}

var suggestionOrder = []string{"sysdescr", "sysobjid", "mdns", "lldp", "cdp", "dhcp60"}

// suggestionsOf is the suggestions to show on the page of device a (osc: the OS a person set, nil when none).
func (s *Service) suggestionsOf(ctx context.Context, q querier, a AssetCore, osc *OSCorrection) ([]Suggestion, error) {
	set := s.recogSet()
	if set == nil {
		return []Suggestion{}, nil
	}
	if on, err := s.recogEnabled(ctx, q); err != nil || !on {
		return []Suggestion{}, err
	}
	held := map[string]bool{
		"vendor": a.Vendor != nil,
		"model":  a.Model != nil,
		// a person's OS, or a source that states it; nmap's guess and a passive hint are what a suggestion can improve
		"os":   osc != nil || (a.OS != nil && a.OS.Basis != basisGuess && (a.OS.Source != "passive" || a.OS.Basis != "")),
		"hint": a.Kind != "unknown",
	}
	rows, err := q.QueryContext(ctx, `SELECT kind, field, value, fp, certainty, text_at FROM inv_recog WHERE asset_id = ? AND text_at >= ?`, a.ID, store.FormatTS(s.clock().UTC().Add(-SaysTTL)))
	if err != nil {
		return nil, fmt.Errorf("inventory: read the suggestions: %w", err)
	}
	type fieldRow struct {
		field, value string
		certainty    float64
		textAt       string
	}
	byKind := map[string][]fieldRow{}
	for rows.Next() {
		var kind, field, value, fp, at string
		var c float64
		if err := rows.Scan(&kind, &field, &value, &fp, &c, &at); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the suggestions: %w", err)
		}
		if set.Denied(fp) {
			continue
		}
		byKind[kind] = append(byKind[kind], fieldRow{field, value, c, at})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the suggestions: %w", err)
	}
	if len(byKind) == 0 {
		return []Suggestion{}, nil
	}
	dismissed, err := dismissedSet(ctx, q, a.ID)
	if err != nil {
		return nil, err
	}
	out := []Suggestion{}
	for _, kind := range suggestionOrder {
		sg := Suggestion{ID: kind, SourceKind: kind, Certainty: 1}
		offered := false
		for _, r := range byKind[kind] {
			if held[r.field] || dismissed[[2]string{r.field, r.value}] {
				continue
			}
			offered = true
			sg.HeardAt, sg.Certainty = r.textAt, min(sg.Certainty, r.certainty)
			switch r.field {
			case "vendor":
				sg.Vendor = r.value
			case "model":
				sg.Model = r.value
			case "os":
				sg.OS, sg.OSConfirmable = r.value, osHasVersion(r.value)
			case "hint":
				sg.Type = r.value
			}
		}
		if !offered {
			continue
		}
		for f, v := range map[string]string{"vendor": sg.Vendor, "model": sg.Model, "os": sg.OS, "hint": sg.Type} {
			if v != "" {
				held[f] = true // a field shown by one suggestion is not shown again by a weaker one
			}
		}
		out = append(out, sg)
	}
	return out, nil
}

var digitRE = regexp.MustCompile(`[0-9]`)

func osHasVersion(os string) bool { return digitRE.MatchString(os) }

func dismissedSet(ctx context.Context, q querier, id string) (map[[2]string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT field, value FROM inv_recog_dismissed WHERE asset_id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("inventory: read dismissed suggestions: %w", err)
	}
	out := map[[2]string]bool{}
	for rows.Next() {
		var f, v string
		if err := rows.Scan(&f, &v); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out[[2]string{f, v}] = true
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// DismissSuggestion records "Not this" for the suggestion read from one kind of text on a device: each field's current value is
// kept as dismissed (a later, different value is a new suggestion). 404 when the device or the suggestion is not there.
func (s *Service) DismissSuggestion(ctx context.Context, actor, id, kind string) error {
	if !slices.Contains(suggestionOrder, kind) {
		return apierr.New(http.StatusNotFound, apierr.CodeNotFound, "There is no such suggestion.")
	}
	if err := s.requireDevice(ctx, id); err != nil {
		return err
	}
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO inv_recog_dismissed (asset_id, field, value, dismissed_at, dismissed_by)
			SELECT asset_id, field, value, ?3, ?4 FROM inv_recog WHERE asset_id = ?1 AND kind = ?2`, id, kind, s.now(), actor)
		if err != nil {
			return fmt.Errorf("inventory: dismiss a suggestion: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var have int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM inv_recog WHERE asset_id = ? AND kind = ?`, id, kind).Scan(&have); err != nil {
				return err
			}
			if have == 0 {
				return apierr.New(http.StatusNotFound, apierr.CodeNotFound, "There is no such suggestion.")
			}
		}
		return s.auditTx(ctx, tx, actor, "inventory.suggestion_dismissed", deviceName(ctx, tx, id), kind)
	})
}

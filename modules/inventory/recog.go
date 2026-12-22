package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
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

// SetRecogEnabled turns the reading of texts, the suggestions and what Recog applies on or off (admin). Off takes effect at once: the
// device page shows no suggestion, nothing new is read and every value Recog applied is withdrawn (WithdrawSource, paged); the kept
// texts expire on their own. On applies again at once from the kept readings and has the texts read again at the next pass. One
// audit row says who did it (and one how many devices lost a value).
func (s *Service) SetRecogEnabled(ctx context.Context, actor string, on bool) error {
	v := "true"
	if !on {
		v = "false"
	}
	if err := s.db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('enabled', ?1, ?2, ?3)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`, v, s.now(), actor); err != nil {
			return fmt.Errorf("inventory: write the suggestions switch: %w", err)
		}
		if err := putSourceState(ctx, tx, actor, SourceRecog, on, s.now()); err != nil {
			return err
		}
		if on {
			if err := recogPassAgain(ctx, tx); err != nil {
				return err
			}
		}
		return s.auditTx(ctx, tx, actor, "inventory.suggestions_switch", "-", map[bool]string{true: "on", false: "off"}[on])
	}); err != nil {
		return err
	}
	if !on {
		_, err := s.WithdrawSource(ctx, actor, SourceRecog, "Recog switched off")
		return err
	}
	s.reapplied(ctx, []AppliedSource{SourceRecog}, "")
	return nil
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
		case observe.SaysHTTPServer, observe.SaysSSDPServer:
			r.res, r.ok = d.set.ReadFile(recog.HTTPServers, text)
		case observe.SaysHTTPRealm:
			r.res, r.ok = d.set.ReadFile(recog.HTTPWWWAuth, text)
			r.res, r.ok = realmResult(r.res, r.ok)
		case observe.SaysRTSPServer:
			r.res, r.ok = d.set.ReadFile(recog.RTSPServers, text)
		case observe.SaysSIPUA:
			r.res, r.ok = d.set.ReadFile(recog.SIPUserAgents, text)
		case observe.SaysUPnPDesc:
			r.res, r.ok = readUPnPDesc(text)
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

// oidRow reads the object id's rows of sysobjid.tsv (product line, model), remembered like any read.
func (d *deriver) oidRow(oid string) derived {
	key := memoKey("oidrow", oid)
	if r, ok := d.memo[key]; ok {
		return r
	}
	var r derived
	if d.set != nil {
		r.res, r.ok = d.set.ReadOID(oid)
	}
	d.memo[key] = r
	return r
}

// realmShapeRE is what a model read from a sign-in prompt must look like: the prompt is free text a person (or a maker) typed, so a
// capture of it is a model only when it is one short token with a digit in it ("DCS-930L"); a phrase ("DCS-Kitchen Camera John") is not.
var realmShapeRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+()-]{1,31}$`)

// realmResult keeps of a sign-in prompt's reading only values of a plain shape: a model that has none is dropped.
func realmResult(r recog.Result, ok bool) (recog.Result, bool) {
	if r.Model != "" && (!realmShapeRE.MatchString(r.Model) || !digitRE.MatchString(r.Model)) {
		r.Model = ""
	}
	return r, ok && !r.Empty()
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
	if a.Family == "" {
		a.Family = b.Family
	}
	return a
}

// rederive reads the texts a device keeps of the given kinds again and replaces its inv_recog rows of those kinds (a kind with no text
// or no result keeps none). The readings of a DHCP vendor class are not touched: the text is not kept, so they cannot be read again.
// Whatever path changed a device's texts (new text, expiry, merge, split, delete) ends here, so a reading never outlives its text,
// and what Recog applies to the device (applyRecog) follows its readings.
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
		kind    observe.SaysKind
		res     recog.Result
		textAt  string
		mac     string
		present bool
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
			if row := d.oidRow(oidText); row.ok { // the table's product line and model for this object id
				obj.res = fillFrom(obj.res, row.res)
			}
			if m := d.maker(oidText); m.ok && obj.res.Vendor == "" {
				obj.res.Vendor = m.res.Vendor
				obj.res.With("vendor", m.res.ID, m.res.Certainty)
				if obj.res.ID == "" {
					obj.res.ID, obj.res.Certainty = m.res.ID, m.res.Certainty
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
	// the Server lines of a web page (the box's own scan, or a reply the passive sensor read), of a UPnP announcement and of a video
	// stream, and a phone's SIP user agent: the newest result of each field wins
	for _, k := range []observe.SaysKind{observe.SaysHTTPServer, observe.SaysSSDPServer, observe.SaysSIPUA, observe.SaysRTSPServer, observe.SaysUPnPDesc} {
		if !kinds[k] {
			continue
		}
		rd := reading{kind: k}
		for _, r := range of(k) {
			x := d.read(k, "", r.text)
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
	if kinds[observe.SaysWebUA] {
		rd := reading{kind: observe.SaysWebUA}
		if fam, at, mac, ok := webuaFamily(of(observe.SaysWebUA), store.FormatTS(s.clock().UTC().Add(-WebUATTL))); ok {
			rd.present, rd.textAt, rd.mac = true, at, mac
			rd.res = recog.Result{ID: webuaFP, OS: fam, Certainty: webuaCertainty}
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
		for _, f := range resultFields(r.res) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				id, string(r.kind), f[0], f[1], r.mac, r.res.FP(f[0]), r.res.Cert(f[0]), r.textAt, derivedAt); err != nil {
				return fmt.Errorf("inventory: keep a reading: %w", err)
			}
		}
	}
	return s.applyRecog(ctx, tx, id) // what Recog applies follows the readings (INV-67)
}

// webuaFP names the reading of a web request's family (no fingerprint of the data: the sensor's own token).
const webuaFP = "webua:family"

// webuaCertainty: a family from web requests is "Possibly", below the system a device states.
const webuaCertainty = 0.5

// webuaFamily is what the web requests of a device say of its system: the family when the device's tokens of the last 7 days (rows
// heard since since) name exactly one. Two families or more (one card for several systems: a NAT, a proxy, a computer with virtual
// machines; measured: a package manager's "Linux" and a browser's "Apple Mac OS X" from one MAC) say nothing: the rows stay, so the
// rule holds until they expire, and the reading is none.
func webuaFamily(rows []saysRow, since string) (fam, at, mac string, ok bool) {
	for _, r := range rows {
		if r.lastSeen < since {
			continue
		}
		if fam != "" && r.text != fam {
			return "", "", "", false
		}
		if fam == "" {
			fam, at, mac = r.text, r.lastSeen, r.mac
		}
	}
	return fam, at, mac, fam != ""
}

// fillFrom gives a the fields of b that a has not, each with the row and certainty that read it.
func fillFrom(a, b recog.Result) recog.Result {
	has := map[string]bool{}
	for _, f := range resultFields(a) {
		has[f[0]] = true
	}
	for _, f := range resultFields(b) {
		if has[f[0]] {
			continue
		}
		switch f[0] {
		case "vendor":
			a.Vendor = f[1]
		case "model":
			a.Model = f[1]
		case "family":
			a.Family = f[1]
		case "os":
			a.OS = f[1]
		case "hint":
			a.Hint = f[1]
		}
		a.With(f[0], b.FP(f[0]), b.Cert(f[0]))
	}
	if a.ID == "" {
		a.ID, a.Certainty = b.ID, b.Certainty
	}
	return a
}

// resultFields lists the non-empty fields of a result, in the order the table keeps them.
func resultFields(r recog.Result) [][2]string {
	var out [][2]string
	for _, f := range [][2]string{{"vendor", r.Vendor}, {"model", r.Model}, {"os", r.OS}, {"hint", r.Hint}, {"family", r.Family}} {
		if f[1] != "" {
			out = append(out, f)
		}
	}
	return out
}

// putDerivedOnly keeps what a text that is read and never kept said (a DHCP vendor class, a web page's sign-in prompt): the reading
// of the device's kind is replaced when the new text gives a result.
func (s *Service) putDerivedOnly(ctx context.Context, tx *sql.Tx, id string, it saysItem) error {
	if it.derived == nil || !it.derived.ok || it.derived.res.Empty() {
		return nil
	}
	r := it.derived.res
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_recog WHERE asset_id = ? AND kind = ?`, id, string(it.Kind)); err != nil {
		return fmt.Errorf("inventory: replace a reading: %w", err)
	}
	for _, f := range resultFields(r) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, string(it.Kind), f[0], f[1], it.MAC, r.FP(f[0]), r.Cert(f[0]), it.heardAt, s.now()); err != nil {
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
	return v != s.passRevision(set), nil
}

// passRevision is what a pass of the texts was made under: the data, the overlay, the deny list and the reading rules (the set's
// revision) and the gate table and rules of what Recog applies (recogApplyRevision).
func (s *Service) passRevision(set *recog.Set) string {
	return set.Revision() + "+" + recogApplyRevision(s.gates)
}

// RecogPassDone records that source was read again under the current revision.
func (s *Service) RecogPassDone(ctx context.Context, source string) error {
	set := s.recogSet()
	if set == nil || !validSource(source) {
		return nil
	}
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES (?1, ?2, ?3, ?4)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`, "pass:"+source, s.passRevision(set), s.now(), systemActor)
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
	if err := s.RedactPass(ctx); err != nil { // a new redaction revision first: what is read again is what is kept now
		return err
	}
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
	SourceKind string  `json:"source_kind"` // a says kind (observe.SaysKinds): sysdescr, sysobjid, lldp, cdp, mdns, dhcp60, ssdpserver ...
	HeardAt    string  `json:"heard_at"`
	Certainty  float64 `json:"certainty"` // 0..1; the page says "Possibly" under 0.9
	Vendor     string  `json:"vendor,omitempty"`
	Model      string  `json:"model,omitempty"`
	OS         string  `json:"os,omitempty"`
	// OSConfirmable: the OS names a version. A family alone ("Linux") is true but shown as information: typed as a person\'s OS it would
	// stand for what the device itself states later (INV-41: a person\'s OS replaces the OS its agent, SNMP answer and LLDP say).
	OSConfirmable bool   `json:"os_confirmable,omitempty"`
	Type          string `json:"type,omitempty"` // a device type id: "looks like a printer", never the device's type
	// Family is the product line the text names ("FortiGate"): information only, never offered for Confirm, and left out when the
	// device's maker, model or system already names it.
	Family string `json:"family,omitempty"`
}

var suggestionOrder = []string{"sysdescr", "sysobjid", "upnpdesc", "mdns", "lldp", "cdp", "httpserver", "ssdpserver", "sipua", "rtspserver", "httprealm", "dhcp60", "webua"}

var nonAlnumRE = regexp.MustCompile(`[^a-z0-9]+`)

func normText(s string) string { return nonAlnumRE.ReplaceAllString(strings.ToLower(s), "") }

// suggestedOSVersionRE splits "PAN-OS 10.1.14-h6" into the name and the version (the last space-separated token that begins with a digit).
var suggestedOSVersionRE = regexp.MustCompile(`^(.*\S)\s+([0-9][^\s]*)$`)

// osDisagree says two kinds of text name the same system at different versions: the suggestion then offers none (which of them is
// right is not known, and a person should not be handed either as a statement).
func osDisagree(byKind map[string][]suggestionRow) bool {
	versions := map[string]map[string]bool{}
	for _, rows := range byKind {
		for _, r := range rows {
			if r.field != "os" {
				continue
			}
			if m := suggestedOSVersionRE.FindStringSubmatch(r.value); m != nil {
				n := normText(m[1])
				if versions[n] == nil {
					versions[n] = map[string]bool{}
				}
				versions[n][m[2]] = true
			}
		}
	}
	for _, v := range versions {
		if len(v) > 1 {
			return true
		}
	}
	return false
}

// weakModel says a model row is a guess from a table of object ids (not stated by the device's own text): it is below "Likely" and
// its fingerprint is a table row.
func weakModel(r suggestionRow) bool {
	return r.field == "model" && strings.HasPrefix(r.fp, "oid:") && r.certainty < 0.9
}

type suggestionRow struct {
	field, value, fp string
	certainty        float64
	textAt           string
}

// suggestionsOf is the suggestions to show on the page of device a (osc: the OS a person set, nil when none).
func (s *Service) suggestionsOf(ctx context.Context, q querier, a AssetCore, osc *OSCorrection) ([]Suggestion, error) {
	out, _, err := s.suggestionsShown(ctx, q, a, osc)
	return out, err
}

// suggestionsShown is the suggestions of suggestionsOf and, by kind of text, the readings each of them shows (a "Not this" of a
// suggestion rejects these and no other reading of its text).
func (s *Service) suggestionsShown(ctx context.Context, q querier, a AssetCore, osc *OSCorrection) ([]Suggestion, map[string][]suggestionRow, error) {
	set := s.recogSet()
	if set == nil {
		return []Suggestion{}, nil, nil
	}
	if on, err := s.recogEnabled(ctx, q); err != nil || !on {
		return []Suggestion{}, nil, err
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
		return nil, nil, fmt.Errorf("inventory: read the suggestions: %w", err)
	}
	byKind := map[string][]suggestionRow{}
	for rows.Next() {
		var kind, field, value, fp, at string
		var c float64
		if err := rows.Scan(&kind, &field, &value, &fp, &c, &at); err != nil {
			_ = rows.Close()
			return nil, nil, fmt.Errorf("inventory: read the suggestions: %w", err)
		}
		if set.Denied(fp) || (kind == string(observe.SaysWebUA) && at < store.FormatTS(s.clock().UTC().Add(-WebUATTL))) {
			continue
		}
		byKind[kind] = append(byKind[kind], suggestionRow{field, value, fp, c, at})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, nil, fmt.Errorf("inventory: read the suggestions: %w", err)
	}
	if len(byKind) == 0 {
		return []Suggestion{}, nil, nil
	}
	rejected, err := rejectedOf(ctx, q, a.ID, SourceRecog) // a person's "Not this", shared with the applier (INV-67)
	if err != nil {
		return nil, nil, err
	}
	applied, err := appliedRowsOf(ctx, q, a.ID, SourceRecog) // a value Recog applies is on the page already: not offered again
	if err != nil {
		return nil, nil, err
	}
	for f := range applied {
		if f == "kind" { // a reading's word for a type
			f = "hint"
		}
		held[f] = true
	}
	disagree := osDisagree(byKind)
	statedModels := func(except string) map[string]bool { // the models the other texts of the device name
		m := map[string]bool{}
		for k, rows := range byKind {
			for _, r := range rows {
				if k != except && r.field == "model" && !weakModel(r) {
					m[normText(r.value)] = true
				}
			}
		}
		return m
	}
	named := normText(deviceNames(a, osc))
	out := []Suggestion{}
	shown := map[string][]suggestionRow{}
	for _, kind := range suggestionOrder {
		sg := Suggestion{ID: kind, SourceKind: kind, Certainty: 1}
		offered := false
		for _, r := range byKind[kind] {
			if f := keyField(r.field); held[r.field] || rejected[[2]string{f, ValueKey(f, r.value)}] {
				continue
			}
			if r.field == "os" && disagree {
				continue
			}
			if r.field == "family" && strings.Contains(named, normText(r.value)) {
				continue
			}
			if weakModel(r) {
				if other := statedModels(kind); len(other) > 0 && !other[normText(r.value)] {
					continue // another text of the device names another model: the table's guess is not shown
				}
			}
			offered = true
			shown[kind] = append(shown[kind], r)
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
			case "family":
				sg.Family = r.value
			}
		}
		if !offered {
			continue
		}
		for f, v := range map[string]string{"vendor": sg.Vendor, "model": sg.Model, "os": sg.OS, "hint": sg.Type, "family": sg.Family} {
			if v != "" {
				held[f] = true // a field shown by one suggestion is not shown again by a weaker one
			}
		}
		out = append(out, sg)
	}
	return out, shown, nil
}

// deviceNames is what the device already says of its maker, model and system, from any source (a person's OS included).
func deviceNames(a AssetCore, osc *OSCorrection) string {
	var parts []string
	for _, o := range []*Observed{a.Vendor, a.Model, a.OS} {
		if o != nil {
			parts = append(parts, o.Value)
		}
	}
	if osc != nil {
		parts = append(parts, osc.Value)
	}
	return strings.Join(parts, " ")
}

var digitRE = regexp.MustCompile(`[0-9]`)

func osHasVersion(os string) bool { return digitRE.MatchString(os) }

// DismissSuggestion records "Not this" for the suggestion read from one kind of text on a device: the values the card showed are
// kept as dismissed, not the other readings of that text (what another card shows, or a stronger source holds, stays). It holds for
// the value in any spelling and, for a maker, a model or a system, for the next version of it (ValueKey): the value is not
// suggested again, nor applied by Recog or the AI layer. Nothing about the device's own sources changes. 404 when the device or the
// suggestion is not there.
func (s *Service) DismissSuggestion(ctx context.Context, actor, id, kind string) error {
	if !slices.Contains(suggestionOrder, kind) {
		return apierr.New(http.StatusNotFound, apierr.CodeNotFound, "There is no such suggestion.")
	}
	if err := s.requireDevice(ctx, id); err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		items, err := s.loadDevices(ctx, tx, "WHERE a.id = ?", 0, id)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return notFoundDevice()
		}
		osc, err := osCorrection(ctx, tx, id)
		if err != nil {
			return err
		}
		_, shown, err := s.suggestionsShown(ctx, tx, items[0].AssetCore, osc)
		if err != nil {
			return err
		}
		if len(shown[kind]) == 0 {
			return apierr.New(http.StatusNotFound, apierr.CodeNotFound, "There is no such suggestion.")
		}
		now := s.now()
		for _, r := range shown[kind] {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO inv_recog_dismissed (asset_id, field, value, dismissed_at, dismissed_by) VALUES (?, ?, ?, ?, ?)`, id, r.field, r.value, now, actor); err != nil {
				return fmt.Errorf("inventory: dismiss a suggestion: %w", err)
			}
		}
		if err := s.rejectReadings(ctx, tx, o, actor, id, shown[kind]); err != nil {
			return err
		}
		if err := s.auditTx(ctx, tx, actor, "inventory.suggestion_dismissed", deviceName(ctx, tx, id), kind); err != nil {
			return err
		}
		return s.recheckApplied(ctx, tx, o, id, "a person said it is not this")
	})
}

// keyField is the field of a reading as a rejection names it (a reading's "hint" is a device type).
func keyField(f string) string {
	if f == "hint" {
		return "kind"
	}
	return f
}

// rejectReadings gives a person's "Not this" of the readings a card showed its shared rejection (inv_identity_rejected, INV-67):
// for Recog and every source ranked below it, by value key, so the value is neither suggested nor applied again by them, and
// against the window of the sources that applied it. The suggestions' own record (inv_recog_dismissed) is written as well until an
// older release can no longer run on this database.
func (s *Service) rejectReadings(ctx context.Context, tx *sql.Tx, o *outbox, actor, id string, readings []suggestionRow) error {
	srcs := atOrBelow(SourceRecog)
	now := s.now()
	judged := map[string]bool{}
	for _, r := range readings {
		f := keyField(r.field)
		key := ValueKey(f, r.value)
		if key == "" {
			continue
		}
		if _, err := rejectValue(ctx, tx, actor, id, f, key, srcs, now); err != nil {
			return err
		}
		judged[f] = slices.Contains(appliedFields, f)
	}
	for _, f := range appliedFields {
		if !judged[f] {
			continue
		}
		if _, err := s.judge(ctx, tx, o, actor, srcs, f); err != nil {
			return err
		}
	}
	return nil
}

// copyDismissed gives every "Not this" the suggestions kept on their own (inv_recog_dismissed, the table before the shared
// rejections) its shared rejection, keyed as the applier keys values (ValueKey; a "hint" is a type, a family stays a family), for
// Recog only: an older answer cannot say what its card showed, and the AI layer was never asked. Idempotent: it runs first in every pass of the job "identity-lapse", so an answer an older
// release wrote after a rollback is taken over too; an undone rejection removes the old row as well (forgetDismissed). It returns
// how many rows it wrote.
func (s *Service) copyDismissed(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT asset_id, field, value, dismissed_at, dismissed_by FROM inv_recog_dismissed ORDER BY asset_id, field, value`)
		if err != nil {
			return fmt.Errorf("inventory: read dismissed suggestions: %w", err)
		}
		type row struct{ id, field, value, at, by string }
		var all []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.field, &r.value, &r.at, &r.by); err != nil {
				_ = rows.Close()
				return err
			}
			all = append(all, r)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, r := range all {
			f := keyField(r.field)
			key := ValueKey(f, r.value)
			if key == "" {
				continue
			}
			res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO inv_identity_rejected (asset_id, field, source, value_key, rejected_at, rejected_by) VALUES (?, ?, 'recog', ?, ?, ?)`,
				r.id, f, key, r.at, r.by)
			if err != nil {
				return fmt.Errorf("inventory: copy a dismissed suggestion: %w", err)
			}
			c, _ := res.RowsAffected()
			n += c
		}
		return nil
	})
	return n, err
}

// forgetDismissed deletes the suggestions' own record of a "Not this" whose value has key (an undone rejection), so copyDismissed
// does not bring it back.
func (s *Service) forgetDismissed(ctx context.Context, tx *sql.Tx, id, field, key string) error {
	f := field
	if f == "kind" {
		f = "hint"
	}
	rows, err := tx.QueryContext(ctx, `SELECT value FROM inv_recog_dismissed WHERE asset_id = ? AND field = ?`, id, f)
	if err != nil {
		return fmt.Errorf("inventory: read dismissed suggestions: %w", err)
	}
	var gone []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			return err
		}
		if ValueKey(field, v) == key {
			gone = append(gone, v)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, v := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_recog_dismissed WHERE asset_id = ? AND field = ? AND value = ?`, id, f, v); err != nil {
			return fmt.Errorf("inventory: forget a dismissed suggestion: %w", err)
		}
	}
	return nil
}

// recogReadingOf parses the reference a Recog value keeps to its reading, "<kind of text>:<fingerprint id>" (applyRecog writes it):
// the one place that reads it, so the pages and the applier read it alike.
func recogReadingOf(ref string) (kind, fp string, ok bool) {
	kind, fp, ok = strings.Cut(ref, ":")
	return kind, fp, ok && kind != "" && fp != ""
}

// evidenceKind is the kind of text an applied value rests on, and whether that reading or text is still the device's: a Recog value
// ("<kind>:<fingerprint>") by the device's reading of that kind by that fingerprint, a value of the AI layer by the hash of a text
// the device keeps.
func (s *Service) evidenceKind(ctx context.Context, q querier, id string, src AppliedSource, evidence string) (kind string, belongs bool, err error) {
	switch src {
	case SourceRecog:
		k, fp, ok := recogReadingOf(evidence)
		if !ok {
			return "", false, nil
		}
		var n int
		if err := q.QueryRowContext(ctx, `SELECT count(*) FROM inv_recog WHERE asset_id = ? AND kind = ? AND fp = ?`, id, k, fp).Scan(&n); err != nil {
			return "", false, fmt.Errorf("inventory: read the reading of an applied value: %w", err)
		}
		return k, n > 0, nil
	case SourceAI:
		if strings.HasPrefix(evidence, profileEvidence) { // what the box holds of the device; every pass derives it again (addProfiles)
			return saysProfile, true, nil
		}
		err := q.QueryRowContext(ctx, `SELECT kind FROM inv_says WHERE asset_id = ? AND text_hash = ?`, id, evidence).Scan(&kind)
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		if err != nil {
			return "", false, fmt.Errorf("inventory: read the text of an applied value: %w", err)
		}
		return kind, true, nil
	}
	return "", false, nil
}

// sourceOn says whether src may apply (inv_recog_state 'applied:<source>' is 'off' for a source switched off; absent is on).
func sourceOn(ctx context.Context, q querier, src AppliedSource) (bool, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM inv_recog_state WHERE key = ?`, "applied:"+string(src)).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("inventory: read whether a source applies: %w", err)
	}
	return v != "off", nil
}

func putSourceState(ctx context.Context, tx *sql.Tx, actor string, src AppliedSource, on bool, at string) error {
	if on {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_recog_state WHERE key = ?`, "applied:"+string(src)); err != nil {
			return fmt.Errorf("inventory: switch a source on: %w", err)
		}
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES (?1, 'off', ?2, ?3)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`, "applied:"+string(src), at, actor); err != nil {
		return fmt.Errorf("inventory: switch a source off: %w", err)
	}
	return nil
}

// demotedKey is the inv_recog_state key that marks src's field a suggestion (its value: when it became one).
func demotedKey(src AppliedSource, field string) string {
	return "applied:demoted:" + string(src) + ":" + field
}

// demotedAt is when src's field became a suggestion by people's answers ("" while it applies).
func demotedAt(ctx context.Context, q querier, src AppliedSource, field string) (string, error) {
	at, _, err := demotedState(ctx, q, src, field)
	return at, err
}

// demotedState is when src's field became a suggestion and how many values were in its window then (its values are withdrawn since,
// so the frozen window cannot count them again). "" and 0 while it applies.
func demotedState(ctx context.Context, q querier, src AppliedSource, field string) (at string, applied int, err error) {
	var v string
	err = q.QueryRowContext(ctx, `SELECT value FROM inv_recog_state WHERE key = ?`, demotedKey(src, field)).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	if err != nil {
		return "", 0, fmt.Errorf("inventory: read whether a source's field is a suggestion: %w", err)
	}
	at, n, _ := strings.Cut(v, " ")
	applied, _ = strconv.Atoi(n)
	return at, applied, nil
}

// putDemoted marks src's field a suggestion since at, with the values in its window then, or lets it apply again (at "").
func putDemoted(ctx context.Context, tx *sql.Tx, src AppliedSource, field, at string, applied int) error {
	if at == "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_recog_state WHERE key = ?`, demotedKey(src, field)); err != nil {
			return fmt.Errorf("inventory: let a source's field apply again: %w", err)
		}
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES (?1, ?2, ?4, ?3)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`, demotedKey(src, field), fmt.Sprintf("%s %d", at, applied), systemActor, at); err != nil {
		return fmt.Errorf("inventory: make a source's field a suggestion: %w", err)
	}
	return nil
}

// textHeard is when the text an applied value rests on was last heard ("" when the device no longer keeps it): the newest time of
// the reading of that kind by that fingerprint (Recog) or of the text of that hash (the AI layer).
func (s *Service) textHeard(ctx context.Context, q querier, id string, src AppliedSource, evidence string) (string, error) {
	var at sql.NullString
	var err error
	switch src {
	case SourceRecog:
		k, fp, ok := recogReadingOf(evidence)
		if !ok {
			return "", nil
		}
		err = q.QueryRowContext(ctx, `SELECT max(text_at) FROM inv_recog WHERE asset_id = ? AND kind = ? AND fp = ?`, id, k, fp).Scan(&at)
	case SourceAI:
		err = q.QueryRowContext(ctx, `SELECT max(last_seen) FROM inv_says WHERE asset_id = ? AND text_hash = ?`, id, evidence).Scan(&at)
	default:
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inventory: read when a text was last heard: %w", err)
	}
	return at.String, nil
}

// recogPassAgain makes the next pass of the job "recog-pass" read every kept text again (its revision is forgotten).
func recogPassAgain(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_recog_state WHERE key = 'pass:says'`); err != nil {
		return fmt.Errorf("inventory: ask for a pass of the texts: %w", err)
	}
	return nil
}

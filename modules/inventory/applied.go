package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The identity applier (CONTRACT INV-67): what a source that reads a device's own texts (Recog's fingerprints, the AI layer) says of
// the device's maker, model, OS and type, applied without a click where the gate table allows it (appliedgate.go). An applied value
// is kept in inv_identity_applied, apart from the observations: inv_asset keeps what the sources observed, so matching, scan policy
// and response read exactly what they read without it, and an applied value only reaches the pages that read the effective identity
// (EffectiveIdentity), where it shows below every source that states the field and above a card maker and a guess. A person's
// "Not this" (inv_identity_rejected) stops the value from the source the person saw and every source ranked below it, and counts
// against the source's field (inv_identity_tally).

// AppliedSource is a source that applies an identity. It is the inventory's own word, never an observation source
// (observe.ValidSource refuses both): a sensor or agent cannot write an applied value.
type AppliedSource string

// The applying sources.
const (
	SourceRecog AppliedSource = "recog" // Recog's fingerprints of the device's own texts
	SourceAI    AppliedSource = "ai"    // the AI layer's reading of the same texts
)

// appliedSources are the applying sources, highest rank first: a Recog value shows above the AI layer's.
var appliedSources = []AppliedSource{SourceRecog, SourceAI}

func (s AppliedSource) valid() bool { return slices.Contains(appliedSources, s) }

// atOrBelow is src and every applying source ranked below it: a person's "Not this" of a value holds for all of them.
func atOrBelow(src AppliedSource) []AppliedSource {
	i := slices.Index(appliedSources, src)
	if i < 0 {
		return nil
	}
	return slices.Clone(appliedSources[i:])
}

// appliedFields are the fields an applying source can give, in the order of an audit row.
var appliedFields = []string{"vendor", "model", "os", "kind"}

// AppliedValue is one field a source says of a device.
type AppliedValue struct {
	Field    string // vendor, model, os or kind (a device type id)
	Value    string
	Evidence string // the reading it came from: Recog "<kind of text>:<fingerprint id>", the AI layer the SHA-256 of the text it read
	// Product and Version: an OS only, the catalogue line (a core/productid key) and its version.
	Product, Version string
	Certainty        float64 // 0..1
	HeardAt          string  // store timestamp of the newest text the value rests on
}

// ApplyResult is what ApplyIdentity did.
type ApplyResult struct {
	Changed bool // the device's applied set of the source changed
	// Dropped are the evidence ids of values left out because the text they rest on no longer belongs to the device (a merge, a
	// split or an expiry since the source read it).
	Dropped []string
	// Fields says, for each field the caller gave a value of, whether it is applied and why not.
	Fields map[string]FieldResult
}

// FieldResult is what became of one value a source gave.
type FieldResult struct {
	Applied bool
	Why     string // the reason it is not applied ("" when it is)
}

// RejectedKey is one value a person said "Not this" of, for one source.
type RejectedKey struct {
	Field    string        `json:"field"`
	ValueKey string        `json:"value_key"`
	Source   AppliedSource `json:"source"`
}

// ValueKey is a value as a rejection names it, the same for every source and every spelling of it: a maker by its brand
// (productid.MakerBrand: "Brother Industries, Ltd." and "brother" are one), a model and a product line in lower-case letters and
// digits, a type by its id, an OS by its catalogue key ("juniper|junos os") or else its name without a trailing word that looks like
// a version (dotted, or digits with letters or brackets: rejecting "Junos 15.1R7" holds after an upgrade; another version is the
// editor's job). A bare number is part of the name: "Windows 10" and "Windows 11" are two systems. "" for a value that has none.
func ValueKey(field, value string) string {
	v := strings.TrimSpace(value)
	var k string
	switch field {
	case "vendor":
		if k = productid.MakerBrand(v); k == "" {
			k = normText(v)
		}
	case "kind", "hint":
		k = strings.ToLower(v)
	case "os":
		if strings.Contains(v, "|") {
			k = strings.ToLower(v)
			break
		}
		if i := strings.LastIndexAny(v, " \t"); i > 0 && osVersionWordRE.MatchString(v[i+1:]) {
			v = strings.TrimSpace(v[:i])
		}
		k = normText(v)
	default:
		k = normText(v)
	}
	if len(k) > 200 {
		k = k[:200]
	}
	return k
}

// osVersionWordRE is a word that is a version, not a part of the name: digits followed by a dot, a dash, a bracket or a letter
// ("15.1R7.9", "15.0(2)SE11", "10.1.14-h6", "20.04"); a bare number ("10", "2019") is not.
var osVersionWordRE = regexp.MustCompile(`^[0-9]+(?:[.\-_(][^\s]*|[A-Za-z][^\s]*)$`)

// likelyKindSQL is the type an applying source gives the row of inv_asset being read, Recog's before the AI layer's, "" when none. The
// scan policy reads it, and only to let the versions of a device's services be read while its type is unknown (ScanDecision.VersionsOnly).
const likelyKindSQL = `coalesce((SELECT i.value FROM inv_identity_applied i WHERE i.asset_id = inv_asset.id AND i.field = 'kind' ORDER BY i.source = 'recog' DESC LIMIT 1), '')`

// appliedRow is a row of inv_identity_applied, or a value on its way to become one.
type appliedRow struct {
	field, value, key, evidence, product, version string
	certainty                                     float64
	heardAt, appliedAt                            string
}

// diffKey is what makes an applied value another one: a re-heard text with a newer time, another certainty or another fingerprint
// of the same value is the same value (no audit row, no announcement).
func (r appliedRow) diffKey() string {
	return strings.Join([]string{r.field, r.key, r.product, r.version}, "\x00")
}

// fieldWord is how an audit row names a field.
var fieldWord = map[string]string{"vendor": "maker", "model": "model", "os": "system", "kind": "type"}

// SetApplied makes what src says of assetID exactly vals, in tx: each value that passes the gate table and the rules is applied, every
// other value of src withdrawn (nil withdraws them all). o is the write's outbox (nil for a caller without one): the device is
// announced only when an OS line moved. It reports whether the applied set changed.
func (s *Service) SetApplied(ctx context.Context, tx *sql.Tx, o *outbox, assetID string, src AppliedSource, vals []AppliedValue) (bool, error) {
	r, err := s.setApplied(ctx, tx, o, assetID, src, vals, "")
	return r.Changed, err
}

// ApplyIdentity is SetApplied in a write of its own, for a source outside the inventory's own transactions (the AI layer). A value
// whose evidence no longer belongs to assetID is left out and named in the result (logged at debug), so the caller can tell which of
// its readings went stale.
func (s *Service) ApplyIdentity(ctx context.Context, assetID string, src AppliedSource, vals []AppliedValue) (ApplyResult, error) {
	var res ApplyResult
	err := s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		var err error
		res, err = s.setApplied(ctx, tx, o, assetID, src, vals, "")
		return err
	})
	if err != nil {
		return ApplyResult{}, err
	}
	if len(res.Dropped) > 0 {
		s.log.DebugContext(ctx, "inventory: applied values left out, their text is no longer the device's", "device", assetID, "source", string(src), "evidence", res.Dropped)
	}
	return res, nil
}

// deviceFacts is what the rules read of the device: the maker its sources hold and the card confirmed at its address.
type deviceFacts struct {
	exists               bool
	vendor, vendorSource string
	ipMAC                string
}

func readDeviceFacts(ctx context.Context, q querier, id string) (deviceFacts, error) {
	var f deviceFacts
	var ipMAC, v, vs sql.NullString
	err := q.QueryRowContext(ctx, `SELECT a.ip_mac, o.value, o.source FROM inv_asset a LEFT JOIN inv_observation o ON o.id = a.vendor_obs_id WHERE a.id = ?`, id).Scan(&ipMAC, &v, &vs)
	if errors.Is(err, sql.ErrNoRows) {
		return f, nil
	}
	if err != nil {
		return f, fmt.Errorf("inventory: read the device's maker: %w", err)
	}
	return deviceFacts{exists: true, vendor: v.String, vendorSource: vs.String, ipMAC: ipMAC.String}, nil
}

// makerHeld says the device's maker is held by a source that states it (a person, an agent, its SNMP answer, its answer to the box's
// question), not by a card's maker.
func (f deviceFacts) makerHeld() bool {
	return f.vendor != "" && slices.Contains([]string{"manual", "declared", "agent", "snmp", "ask"}, f.vendorSource)
}

// contradicts says why a reading whose maker is maker is about another machine than the device ("" when it is not): the device's own
// sources state another maker, or the card confirmed at its address names a whole device of another maker.
func (f deviceFacts) contradicts(maker string) string {
	if f.makerHeld() && !productid.SameMaker(f.vendor, maker) && !productid.SameMaker(maker, f.vendor) {
		return "its maker is not the device's"
	}
	if f.ipMAC != "" && productid.WholeDeviceCard(f.ipMAC) && !productid.CardIsMaker(f.ipMAC, maker) {
		return "its maker is not the maker of the device's card"
	}
	return ""
}

// cleanApplied is v as a row, or false when it is no value of its field: a field it cannot be, an empty, long or unprintable value,
// no evidence, a certainty out of range or a time that is not a store timestamp.
func cleanApplied(v AppliedValue) (appliedRow, bool) {
	r := appliedRow{field: v.Field, value: strings.TrimSpace(v.Value), evidence: v.Evidence, product: v.Product, version: v.Version, certainty: v.Certainty, heardAt: v.HeardAt}
	if !slices.Contains(appliedFields, r.field) || !cleanText(r.value) || len(r.value) > 200 || r.evidence == "" || len(r.evidence) > 120 ||
		!cleanText(r.evidence) || r.certainty < 0 || r.certainty > 1 || len(r.product) > 200 || len(r.version) > 100 || !isStoreTS(r.heardAt) {
		return appliedRow{}, false
	}
	if r.field != "os" {
		r.product, r.version = "", ""
	}
	if r.key = ValueKey(r.field, r.value); r.field == "os" && r.product != "" {
		r.key = ValueKey("os", r.product) // the catalogue line, in the one spelling a rejection uses
	}
	return r, r.key != ""
}

func isStoreTS(s string) bool {
	t, err := time.Parse("2006-01-02T15:04:05.000Z", s)
	return err == nil && store.FormatTS(t) == s
}

// admit is the values of vals that src may apply to the device now, by field, with the reason each other value was left out (by
// field, for the audit row of a withdrawal) and the evidence of values whose text is not the device's.
//
// invalid are the fields of values that are no values (a field it cannot be, an empty or long text, a certainty out of range): they
// are refused on their own, and what the source applied of such a field before stays as it was.
func (s *Service) admit(ctx context.Context, tx *sql.Tx, id string, src AppliedSource, vals []AppliedValue, facts deviceFacts) (want map[string]appliedRow, why map[string]string, dropped []string, invalid map[string]bool, err error) {
	want, why, invalid = map[string]appliedRow{}, map[string]string{}, map[string]bool{}
	if on, err := sourceOn(ctx, tx, src); err != nil || !on {
		return want, everyField("the source is switched off"), nil, invalid, err
	}
	type candidate struct {
		row  appliedRow
		kind string
	}
	var cands []candidate
	for _, v := range vals {
		r, ok := cleanApplied(v)
		if !ok {
			invalid[v.Field] = true
			continue
		}
		kind, belongs, err := s.evidenceKind(ctx, tx, id, src, r.evidence)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if !belongs {
			dropped = append(dropped, r.evidence)
			why[r.field] = "its text is no longer the device's"
			continue
		}
		if _, known := productid.ByKey(r.product); r.field == "os" && r.product != "" && !known {
			why[r.field] = "its system is not a line of the catalogue"
			continue
		}
		cands = append(cands, candidate{r, kind})
	}
	// the reading's maker, whatever its own gate: a maker that is not the one the device's own sources state, or not the maker of a
	// card that names the whole device, says the reading is about another machine, and nothing of it applies
	for _, c := range cands {
		if c.row.field != "vendor" {
			continue
		}
		if why := facts.contradicts(c.row.value); why != "" {
			return want, everyField(why), dropped, invalid, nil
		}
	}
	rejected, err := rejectedOf(ctx, tx, id, src)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cut := store.FormatTS(s.clock().UTC().Add(-SaysTTL))
	conflict := map[string]bool{}
	for _, c := range cands {
		f, r := c.row.field, c.row
		switch {
		case r.heardAt < cut:
			why[f] = "no longer heard"
			continue
		case !s.gates.passes(src, c.kind, f, r.product, r.version):
			why[f] = "not applied from this kind of text"
			continue
		case rejected[[2]string{f, r.key}] || (f == "os" && rejected[[2]string{f, ValueKey(f, r.value)}]): // an OS line also by its name
			why[f] = "a person said it is not this"
			continue
		}
		demoted, err := fieldDemoted(ctx, tx, src, f)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if demoted {
			why[f] = "people said too many of its values were wrong; it is a suggestion until an admin resets it"
			continue
		}
		if prev, ok := want[f]; ok {
			if prev.diffKey() != r.diffKey() {
				conflict[f] = true
			} else if r.heardAt > prev.heardAt {
				want[f] = r
			}
			continue
		}
		want[f] = r
	}
	for f := range conflict { // two texts disagree: neither is applied
		delete(want, f)
		why[f] = "its texts disagree"
	}
	return want, why, dropped, invalid, nil
}

// everyField is the same reason for every field.
func everyField(reason string) map[string]string {
	out := map[string]string{}
	for _, f := range appliedFields {
		out[f] = reason
	}
	return out
}

// setApplied is SetApplied with the reason a withdrawal gives when the values themselves give none (why: "" for "no longer said").
func (s *Service) setApplied(ctx context.Context, tx *sql.Tx, o *outbox, id string, src AppliedSource, vals []AppliedValue, why string) (ApplyResult, error) {
	var res ApplyResult
	if !src.valid() {
		return res, fmt.Errorf("inventory: %q is no applying source", src)
	}
	facts, err := readDeviceFacts(ctx, tx, id)
	if err != nil || !facts.exists {
		return res, err
	}
	old, err := appliedRowsOf(ctx, tx, id, src)
	if err != nil {
		return res, err
	}
	want, whyNot, dropped, invalid, err := s.admit(ctx, tx, id, src, vals, facts)
	if err != nil {
		return res, err
	}
	res.Dropped = dropped
	res.Fields = map[string]FieldResult{}
	for _, v := range vals {
		if _, ok := want[v.Field]; ok {
			res.Fields[v.Field] = FieldResult{Applied: true}
		} else if r, seen := res.Fields[v.Field]; !seen || !r.Applied {
			reason := whyNot[v.Field]
			if reason == "" && invalid[v.Field] {
				reason = "not a valid value"
			}
			if reason == "" {
				reason = "not applied"
			}
			res.Fields[v.Field] = FieldResult{Why: reason}
		}
	}
	now := s.now()
	var added, gone []string
	osMoved := false
	for _, f := range appliedFields {
		was, had := old[f]
		n, has := want[f]
		switch {
		case !had && !has:
			continue
		case had && !has && invalid[f]: // a value that is no value is refused alone: the field keeps what it had
			continue
		case had && !has:
			if _, err := tx.ExecContext(ctx, `DELETE FROM inv_identity_applied WHERE asset_id = ? AND field = ? AND source = ?`, id, f, string(src)); err != nil {
				return res, fmt.Errorf("inventory: withdraw an applied value: %w", err)
			}
			reason := whyNot[f]
			if reason == "" {
				reason = why
			}
			if reason == "" {
				reason = "no longer said"
			}
			gone = append(gone, fmt.Sprintf("%s %s (%s)", fieldWord[f], was.value, reason))
			osMoved = osMoved || (f == "os" && was.product != "")
			continue
		case had && was.diffKey() == n.diffKey():
			if was.value == n.value && was.evidence == n.evidence && was.certainty == n.certainty && was.heardAt == n.heardAt {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE inv_identity_applied SET value = ?, evidence = ?, certainty = ?, heard_at = ? WHERE asset_id = ? AND field = ? AND source = ?`,
				n.value, n.evidence, n.certainty, n.heardAt, id, f, string(src)); err != nil {
				return res, fmt.Errorf("inventory: refresh an applied value: %w", err)
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_identity_applied (asset_id, field, source, value, value_key, evidence, product, version, certainty, heard_at, applied_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (asset_id, field, source) DO UPDATE SET value = excluded.value, value_key = excluded.value_key, evidence = excluded.evidence,
				product = excluded.product, version = excluded.version, certainty = excluded.certainty, heard_at = excluded.heard_at, applied_at = excluded.applied_at`,
			id, f, string(src), n.value, n.key, n.evidence, n.product, n.version, n.certainty, n.heardAt, now); err != nil {
			return res, fmt.Errorf("inventory: apply a value: %w", err)
		}
		if err := tally(ctx, tx, src, f, id, n.key, now); err != nil {
			return res, err
		}
		added = append(added, fieldWord[f]+" "+n.value)
		osMoved = osMoved || (f == "os" && (n.product != "" || was.product != ""))
	}
	if len(added) == 0 && len(gone) == 0 {
		return res, nil
	}
	res.Changed = true
	if osMoved && o != nil { // the OS line the device's findings read moved
		o.add(EventAssetUpdated, AssetEvent{AssetID: id, Match: true})
	}
	action, detail := "inventory.identity_applied", string(src)+": "+strings.Join(added, ", ")
	switch {
	case len(added) == 0:
		action, detail = "inventory.identity_withdrawn", string(src)+": "+strings.Join(gone, ", ")
	case len(gone) > 0:
		detail += "; withdrawn " + strings.Join(gone, ", ")
	}
	return res, s.auditTx(ctx, tx, systemActor, action, deviceName(ctx, tx, id), detail)
}

// appliedRowsOf is what src applies to the device now, by field.
func appliedRowsOf(ctx context.Context, q querier, id string, src AppliedSource) (map[string]appliedRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT field, value, value_key, evidence, product, version, certainty, heard_at, applied_at FROM inv_identity_applied WHERE asset_id = ? AND source = ?`, id, string(src))
	if err != nil {
		return nil, fmt.Errorf("inventory: read applied values: %w", err)
	}
	out := map[string]appliedRow{}
	for rows.Next() {
		var r appliedRow
		if err := rows.Scan(&r.field, &r.value, &r.key, &r.evidence, &r.product, &r.version, &r.certainty, &r.heardAt, &r.appliedAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read applied values: %w", err)
		}
		out[r.field] = r
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// asValues is rows as the values a source would give again: the stored values pass the rules once more.
func asValues(rows map[string]appliedRow) []AppliedValue {
	var out []AppliedValue
	for _, f := range appliedFields {
		if r, ok := rows[f]; ok {
			out = append(out, AppliedValue{Field: r.field, Value: r.value, Evidence: r.evidence, Product: r.product, Version: r.version, Certainty: r.certainty, HeardAt: r.heardAt})
		}
	}
	return out
}

// recheckApplied runs the rules again over what every source applies to the device now (a rejection, a merge, the lapse of a
// text, a new revision of the rules or the table): a value that no longer passes is withdrawn with the reason it fails.
func (s *Service) recheckApplied(ctx context.Context, tx *sql.Tx, o *outbox, id, why string) error {
	for _, src := range appliedSources {
		rows, err := appliedRowsOf(ctx, tx, id, src)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			continue
		}
		vals := asValues(rows)
		for i := range vals { // a text heard again since the value was applied keeps it alive: the lapse reads when it was last heard
			at, err := s.textHeard(ctx, tx, id, src, vals[i].Evidence)
			if err != nil {
				return err
			}
			if at != "" {
				vals[i].HeardAt = at
			}
		}
		if _, err := s.setApplied(ctx, tx, o, id, src, vals, why); err != nil {
			return err
		}
	}
	return nil
}

// rejectedOf is the device's rejected values for src, as (field, value key).
func rejectedOf(ctx context.Context, q querier, id string, src AppliedSource) (map[[2]string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT field, value_key FROM inv_identity_rejected WHERE asset_id = ? AND source = ?`, id, string(src))
	if err != nil {
		return nil, fmt.Errorf("inventory: read rejected values: %w", err)
	}
	out := map[[2]string]bool{}
	for rows.Next() {
		var f, k string
		if err := rows.Scan(&f, &k); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out[[2]string{f, k}] = true
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// RejectedApplied is every value a person said "Not this" of on each of the devices, per source (a device with none is absent),
// for a source outside the inventory that must not ask about or apply them again.
func (s *Service) RejectedApplied(ctx context.Context, assetIDs []string) (map[string][]RejectedKey, error) {
	out := map[string][]RejectedKey{}
	const page = 500
	for start := 0; start < len(assetIDs); start += page {
		ids := assetIDs[start:min(start+page, len(assetIDs))]
		args := make([]any, len(ids))
		for i, id := range ids {
			args[i] = id
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT asset_id, field, value_key, source FROM inv_identity_rejected WHERE asset_id IN (`+
			strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`) ORDER BY asset_id, field, value_key, source`, args...)
		if err != nil {
			return nil, fmt.Errorf("inventory: read rejected values: %w", err)
		}
		for rows.Next() {
			var id, src string
			var k RejectedKey
			if err := rows.Scan(&id, &k.Field, &k.ValueKey, &src); err != nil {
				_ = rows.Close()
				return nil, err
			}
			k.Source = AppliedSource(src)
			out[id] = append(out[id], k)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// tally counts a value src newly applied of field in the source's window (the values it applied in the last identityWindowDays).
func tally(ctx context.Context, tx *sql.Tx, src AppliedSource, field, id, key, at string) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_identity_tally (source, field, asset_id, value_key, applied_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (source, field, asset_id, value_key) DO UPDATE SET applied_at = excluded.applied_at`, string(src), field, id, key, at); err != nil {
		return fmt.Errorf("inventory: count an applied value: %w", err)
	}
	return trimTally(ctx, tx, src, field, at)
}

// windowStart is the oldest time the window of src's field counts: identityWindowDays before now, or before the moment the field was
// demoted (a demoted field keeps the window that demoted it, so it stays a suggestion until a person lifts it).
func windowStart(ctx context.Context, q querier, src AppliedSource, field, now string) (string, error) {
	end := now
	at, err := demotedAt(ctx, q, src, field)
	if err != nil {
		return "", err
	}
	if at != "" && at < end {
		end = at
	}
	t, err := time.Parse("2006-01-02T15:04:05.000Z", end)
	if err != nil {
		return "", fmt.Errorf("inventory: read a time of the window: %w", err)
	}
	return store.FormatTS(t.Add(-identityWindowDays * 24 * time.Hour)), nil
}

// trimTally forgets the values of src's field that left its window: applied and rejected (if at all) before it starts.
func trimTally(ctx context.Context, tx *sql.Tx, src AppliedSource, field, now string) error {
	cut, err := windowStart(ctx, tx, src, field, now)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_identity_tally WHERE source = ?1 AND field = ?2 AND applied_at < ?3 AND (rejected_at = '' OR rejected_at < ?3)`,
		string(src), field, cut); err != nil {
		return fmt.Errorf("inventory: keep the window of applied values: %w", err)
	}
	return nil
}

// rejectValue records a person's "Not this" of a value (field, key) for each of srcs and counts it against the window of each
// source that applied the value (also when the window was reset since, and also when the person named an OS by its name and the
// source applied it as a catalogue line).
func rejectValue(ctx context.Context, tx *sql.Tx, actor, id, field, key string, srcs []AppliedSource, now string) (written bool, err error) {
	for _, x := range srcs {
		r, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO inv_identity_rejected (asset_id, field, source, value_key, rejected_at, rejected_by) VALUES (?, ?, ?, ?, ?, ?)`,
			id, field, string(x), key, now, actor)
		if err != nil {
			return false, fmt.Errorf("inventory: reject a value: %w", err)
		}
		if n, _ := r.RowsAffected(); n > 0 {
			written = true
		}
		if !slices.Contains(appliedFields, field) {
			continue
		}
		keys := []string{key}
		rows, err := appliedRowsOf(ctx, tx, id, x)
		if err != nil {
			return false, err
		}
		if r, ok := rows[field]; ok && (r.key == key || ValueKey(field, r.value) == key) {
			if r.key != key {
				keys = append(keys, r.key)
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO inv_identity_tally (source, field, asset_id, value_key, applied_at) VALUES (?, ?, ?, ?, ?)`,
				string(x), field, id, r.key, r.appliedAt); err != nil {
				return false, fmt.Errorf("inventory: count a rejected value: %w", err)
			}
		}
		for _, k := range keys {
			if _, err := tx.ExecContext(ctx, `UPDATE inv_identity_tally SET rejected_at = ? WHERE source = ? AND field = ? AND asset_id = ? AND value_key = ? AND rejected_at = ''`,
				now, string(x), field, id, k); err != nil {
				return false, fmt.Errorf("inventory: count a rejected value: %w", err)
			}
		}
		if err := trimTally(ctx, tx, x, field, now); err != nil {
			return false, err
		}
	}
	return written, nil
}

// window is how many values src applied of field in its window and how many of them a person rejected. The values applied in it
// are the ones counted in it (applied or rejected since it starts) and every value src still applies of field now, however long ago
// it was first applied: a value held for months is one the source applies today, so a box past its first month is weighed by all it
// holds, not by the rejected values alone. A rejected value counts as applied too, so the share never passes 100 %. A demoted field
// holds nothing (its values were withdrawn): its frozen window counts what it held when it was demoted (kept with the mark).
func window(ctx context.Context, q querier, src AppliedSource, field, now string) (applied, rejected int, err error) {
	cut, err := windowStart(ctx, q, src, field, now)
	if err != nil {
		return 0, 0, err
	}
	_, frozen, err := demotedState(ctx, q, src, field)
	if err != nil {
		return 0, 0, err
	}
	defer func() { applied = max(applied, frozen) }() // a demoted field holds nothing now: its window counts what it held then
	err = q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM (SELECT asset_id, value_key FROM inv_identity_tally WHERE source = ?1 AND field = ?2 AND (applied_at >= ?3 OR rejected_at >= ?3)
			UNION SELECT asset_id, value_key FROM inv_identity_applied WHERE source = ?1 AND field = ?2)),
		(SELECT count(*) FROM inv_identity_tally WHERE source = ?1 AND field = ?2 AND rejected_at >= ?3)`, string(src), field, cut).Scan(&applied, &rejected)
	if err != nil {
		return 0, 0, fmt.Errorf("inventory: read the window of applied values: %w", err)
	}
	return applied, rejected, nil
}

// overBar says people's answers make a field a suggestion: at least identityDemoteAt rejections that are at least identitySharePct
// percent of the values in the window.
func overBar(applied, rejected int) bool {
	return rejected >= identityDemoteAt && rejected*100 >= identitySharePct*applied
}

// fieldDemoted says src's field acts as a suggestion: people's answers passed the bar (overBar) and no one lifted it since.
func fieldDemoted(ctx context.Context, q querier, src AppliedSource, field string) (bool, error) {
	at, err := demotedAt(ctx, q, src, field)
	return at != "", err
}

// judge weighs the window of each of srcs' field after people's answers changed it (a rejection, an undo, a merge): a field that
// passes the bar becomes a suggestion everywhere (every value it applies is withdrawn, one audit row); a demoted one whose window no
// longer passes it applies again (one audit row; the caller has the texts read again). It reports whether a field was lifted.
func (s *Service) judge(ctx context.Context, tx *sql.Tx, o *outbox, actor string, srcs []AppliedSource, field string) (lifted bool, err error) {
	now := s.now()
	for _, x := range srcs {
		at, err := demotedAt(ctx, tx, x, field)
		if err != nil {
			return false, err
		}
		applied, rejected, err := window(ctx, tx, x, field, now)
		if err != nil {
			return false, err
		}
		switch over := overBar(applied, rejected); {
		case at == "" && over:
			if err := putDemoted(ctx, tx, x, field, now, applied); err != nil {
				return false, err
			}
			n, err := s.withdrawField(ctx, tx, o, x, field)
			if err != nil {
				return false, err
			}
			if err := s.auditTx(ctx, tx, systemActor, "inventory.identity_source_demoted", "-", fmt.Sprintf("%s %s: people said %d of its %d values in %d days were wrong; it is a suggestion until an admin resets it (withdrawn from %d devices)", sourceName(x), fieldWord[field], rejected, applied, identityWindowDays, n)); err != nil {
				return false, err
			}
		case at != "" && !over:
			if err := putDemoted(ctx, tx, x, field, "", 0); err != nil {
				return false, err
			}
			if err := s.auditTx(ctx, tx, actor, "inventory.identity_source_restored", "-", fmt.Sprintf("%s %s: %d of its %d values are rejected now; it applies again", sourceName(x), fieldWord[field], rejected, applied)); err != nil {
				return false, err
			}
			lifted = true
		}
	}
	return lifted, nil
}

// RejectApplied records a person's "Not this" of the value they saw (valueKey: the key the page showed, or the value; normalised
// again by ValueKey) for src and every source ranked below it, then runs the rules again over the device: the value is withdrawn
// at once and never applied again from those sources. The rejection counts against the window of each source that applied the
// value; a source's field that reaches identityDemoteAt rejections becomes a suggestion everywhere (its values are withdrawn from
// every device, one audit row says so). Audited. 400 for a field or source that is none, 404 for no device.
func (s *Service) RejectApplied(ctx context.Context, actor, assetID, field, valueKey string, src AppliedSource) error {
	key, err := rejectionKey(field, valueKey, src)
	if err != nil {
		return err
	}
	if err := s.requireDevice(ctx, assetID); err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		srcs := atOrBelow(src)
		seen := key
		if rows, err := appliedRowsOf(ctx, tx, assetID, src); err != nil {
			return err
		} else if r, ok := rows[field]; ok && (r.key == key || ValueKey(field, r.value) == key) {
			seen = r.value
		}
		written, err := rejectValue(ctx, tx, actor, assetID, field, key, srcs, s.now())
		if err != nil {
			return err
		}
		if !written { // said before (a second click): nothing changes, no audit row
			return nil
		}
		if err := s.auditTx(ctx, tx, actor, "inventory.identity_rejected", deviceName(ctx, tx, assetID), fmt.Sprintf("%s %s, from %s", fieldWord[field], seen, sourcesWord(srcs))); err != nil {
			return err
		}
		if _, err := s.judge(ctx, tx, o, actor, srcs, field); err != nil {
			return err
		}
		return s.recheckApplied(ctx, tx, o, assetID, "a person said it is not this")
	})
}

// UndoRejectApplied takes a person's "Not this" back for src and every source ranked below it (also the suggestions' own record of
// it): Recog applies the value again at once from the device's readings (the AI layer when it next says it), and every device's
// when the undo lifted a demotion. Audited.
func (s *Service) UndoRejectApplied(ctx context.Context, actor, assetID, field, valueKey string, src AppliedSource) error {
	key, err := rejectionKey(field, valueKey, src)
	if err != nil {
		return err
	}
	if err := s.requireDevice(ctx, assetID); err != nil {
		return err
	}
	lifted, undone := false, false
	err = s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		lifted, undone = false, false // a write tried again starts over
		srcs := atOrBelow(src)
		var n int64
		for _, x := range srcs {
			// The rejection counted against the tally row of the value the source applied, which may sit under another key than
			// the one the person gave (an OS named by its name, applied as a catalogue line): that row carries the same stamp.
			var stamp string
			if err := tx.QueryRowContext(ctx, `SELECT rejected_at FROM inv_identity_rejected WHERE asset_id = ? AND field = ? AND source = ? AND value_key = ?`,
				assetID, field, string(x), key).Scan(&stamp); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("inventory: read a rejection: %w", err)
			}
			r, err := tx.ExecContext(ctx, `DELETE FROM inv_identity_rejected WHERE asset_id = ? AND field = ? AND source = ? AND value_key = ?`, assetID, field, string(x), key)
			if err != nil {
				return fmt.Errorf("inventory: undo a rejection: %w", err)
			}
			c, _ := r.RowsAffected()
			n += c
			if _, err := tx.ExecContext(ctx, `UPDATE inv_identity_tally SET rejected_at = '' WHERE source = ?1 AND field = ?2 AND asset_id = ?3 AND rejected_at <> ''
				AND (value_key = ?4 OR (?5 <> '' AND rejected_at = ?5))`,
				string(x), field, assetID, key, stamp); err != nil {
				return fmt.Errorf("inventory: uncount a rejected value: %w", err)
			}
		}
		if slices.Contains(srcs, SourceRecog) { // the suggestions' own record of the answer (inv_recog_dismissed) goes too
			if err := s.forgetDismissed(ctx, tx, assetID, field, key); err != nil {
				return err
			}
		}
		if n == 0 {
			return nil
		}
		if err := s.auditTx(ctx, tx, actor, "inventory.identity_reject_undone", deviceName(ctx, tx, assetID), fmt.Sprintf("%s %s, from %s", fieldWord[field], key, sourcesWord(srcs))); err != nil {
			return err
		}
		undone = true
		if lifted, err = s.judge(ctx, tx, o, actor, srcs, field); err != nil {
			return err
		}
		// the device itself is read again by the hook below; a lifted field asks the next pass to read every kept text again too
		if lifted && slices.Contains(srcs, SourceRecog) {
			return recogPassAgain(ctx, tx)
		}
		return nil
	})
	if err != nil || !undone {
		return err
	}
	s.reapplied(ctx, atOrBelow(src), assetID)
	if lifted { // the field applies again on every device
		s.reapplied(ctx, atOrBelow(src), "")
	}
	return nil
}

// rejectionKey checks a person's "Not this" and gives its key.
func rejectionKey(field, valueKey string, src AppliedSource) (string, error) {
	if !src.valid() {
		return "", apierr.New(http.StatusBadRequest, apierr.CodeInvalid, "There is no such source of an identity.")
	}
	if !slices.Contains(appliedFields, field) {
		return "", apierr.New(http.StatusBadRequest, "bad_field", "The field is the maker, the model, the system or the type.")
	}
	key := ValueKey(field, valueKey)
	if key == "" || !cleanText(valueKey) {
		return "", apierr.New(http.StatusBadRequest, apierr.CodeInvalid, "Name the value that is not this device's.")
	}
	return key, nil
}

func sourcesWord(srcs []AppliedSource) string {
	words := make([]string, len(srcs))
	for i, x := range srcs {
		words[i] = sourceName(x)
	}
	return strings.Join(words, " and ")
}

func sourceName(src AppliedSource) string {
	if src == SourceAI {
		return "the AI"
	}
	return "Recog"
}

// withdrawField deletes every value src applies of field, on every device, and announces the devices whose OS line it took.
func (s *Service) withdrawField(ctx context.Context, tx *sql.Tx, o *outbox, src AppliedSource, field string) (int64, error) {
	if field == "os" && o != nil {
		rows, err := tx.QueryContext(ctx, `SELECT asset_id FROM inv_identity_applied WHERE source = ? AND field = 'os' AND product <> ''`, string(src))
		if err != nil {
			return 0, fmt.Errorf("inventory: read applied lines: %w", err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return 0, err
			}
			o.add(EventAssetUpdated, AssetEvent{AssetID: id, Match: true})
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return 0, err
		}
	}
	r, err := tx.ExecContext(ctx, `DELETE FROM inv_identity_applied WHERE source = ? AND field = ?`, string(src), field)
	if err != nil {
		return 0, fmt.Errorf("inventory: withdraw a source's field: %w", err)
	}
	return r.RowsAffected()
}

// IdentityGate is the state of one source's field (contract.ts IdentityGate): whether the gate table applies it, its window of
// applied values and the rejections among them, and whether that made it a suggestion.
type IdentityGate struct {
	Source    string `json:"source"`
	Field     string `json:"field"`
	On        bool   `json:"on"`
	Applied   int    `json:"applied"`
	Rejected  int    `json:"rejected"`
	Window    int    `json:"window"` // days
	Limit     int    `json:"limit"`  // rejections
	Share     int    `json:"share"`  // percent of the values in the window
	Demoted   bool   `json:"demoted"`
	DemotedAt string `json:"demoted_at,omitempty"`
}

func (s *Service) gateOf(ctx context.Context, q querier, src AppliedSource, field string) (IdentityGate, error) {
	applied, rejected, err := window(ctx, q, src, field, s.now())
	if err != nil {
		return IdentityGate{}, err
	}
	at, err := demotedAt(ctx, q, src, field)
	if err != nil {
		return IdentityGate{}, err
	}
	on, err := sourceOn(ctx, q, src)
	return IdentityGate{Source: string(src), Field: field, On: on && s.gates.on(src, field), Applied: applied, Rejected: rejected,
		Window: identityWindowDays, Limit: identityDemoteAt, Share: identitySharePct, Demoted: at != "", DemotedAt: at}, err
}

// IdentityGates is the state of every source's field, sources by rank, fields in order.
func (s *Service) IdentityGates(ctx context.Context) ([]IdentityGate, error) {
	var out []IdentityGate
	for _, src := range appliedSources {
		for _, f := range appliedFields {
			g, err := s.gateOf(ctx, s.db.Reader(), src, f)
			if err != nil {
				return nil, err
			}
			out = append(out, g)
		}
	}
	return out, nil
}

// ResetIdentityGate empties the window of src's field (admin): the rejections counted so far stop counting, a demoted field applies
// again at once (Recog from every device's readings) and the source reads its texts again at its next pass. The rejections of each
// value stay. Audited.
func (s *Service) ResetIdentityGate(ctx context.Context, actor string, src AppliedSource, field string) (IdentityGate, error) {
	if !src.valid() || !slices.Contains(appliedFields, field) {
		return IdentityGate{}, apierr.New(http.StatusNotFound, apierr.CodeNotFound, "There is no such source or field of an identity.")
	}
	var g IdentityGate
	err := s.db.Write(ctx, func(tx *sql.Tx) error {
		before, err := s.gateOf(ctx, tx, src, field)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_identity_tally WHERE source = ? AND field = ?`, string(src), field); err != nil {
			return fmt.Errorf("inventory: reset the window of a source: %w", err)
		}
		if err := putDemoted(ctx, tx, src, field, "", 0); err != nil {
			return err
		}
		if src == SourceRecog {
			if err := recogPassAgain(ctx, tx); err != nil {
				return err
			}
		}
		state := "it applied"
		if before.Demoted {
			state = "it was a suggestion"
		}
		if err := s.auditTx(ctx, tx, actor, "inventory.identity_gate_reset", "-", fmt.Sprintf("%s %s: %d of its %d values in %d days were rejected, %s", sourceName(src), fieldWord[field], before.Rejected, before.Applied, identityWindowDays, state)); err != nil {
			return err
		}
		g, err = s.gateOf(ctx, tx, src, field)
		return err
	})
	if err == nil {
		s.reapplied(ctx, []AppliedSource{src}, "")
	}
	return g, err
}

// identityPage is how many devices one transaction of the lapse job or a source's withdrawal handles.
const identityPage = 200

// IdentityLapse is the job "identity-lapse": it gives the suggestions' older "Not this" rows their shared rejection (copyDismissed,
// idempotent), then runs the rules again over every device that holds an applied value, a page at a time: a value whose text was
// not heard for SaysTTL, that a person rejected, whose source's field is a suggestion now or that the gate table no longer applies
// is withdrawn, with an audit row per device.
func (s *Service) IdentityLapse(ctx context.Context) error {
	n, err := s.copyDismissed(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		s.log.InfoContext(ctx, "inventory: the suggestions' Not this answers were given their shared rejection", "rows", n)
	}
	return s.pageApplied(ctx, "", func(tx *sql.Tx, o *outbox, id string) error {
		return s.recheckApplied(ctx, tx, o, id, "rule revision")
	})
}

// WithdrawSource switches src off and withdraws every value it applies, from every device, a page at a time, with one audit row and
// the count. The source stays off (nothing it says applies, and the lapse job withdraws what slipped in) until SetSourceOn. It
// returns how many devices lost a value.
func (s *Service) WithdrawSource(ctx context.Context, actor string, src AppliedSource, why string) (int, error) {
	if !src.valid() {
		return 0, fmt.Errorf("inventory: %q is no applying source", src)
	}
	// the state first: a value a pass or a late answer gives while the devices are paged is refused by the rules inside its own write
	if err := s.db.Write(ctx, func(tx *sql.Tx) error { return putSourceState(ctx, tx, actor, src, false, s.now()) }); err != nil {
		return 0, err
	}
	devices := 0
	err := s.pageApplied(ctx, src, func(tx *sql.Tx, o *outbox, id string) error {
		rows, err := appliedRowsOf(ctx, tx, id, src)
		if err != nil {
			return err
		}
		if r, ok := rows["os"]; ok && r.product != "" {
			o.add(EventAssetUpdated, AssetEvent{AssetID: id, Match: true})
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_identity_applied WHERE asset_id = ? AND source = ?`, id, string(src)); err != nil {
			return fmt.Errorf("inventory: withdraw a source: %w", err)
		}
		devices++
		return nil
	})
	if err != nil || devices == 0 {
		return devices, err
	}
	return devices, s.db.Write(ctx, func(tx *sql.Tx) error {
		return s.auditTx(ctx, tx, actor, "inventory.identity_withdrawn", "-", fmt.Sprintf("%s: every value withdrawn from %d devices (%s)", sourceName(src), devices, why))
	})
}

// SetSourceOn switches an applying source on or off (a source starts on, its gates decide what applies). Off applies nothing
// from it, with no withdrawal (WithdrawSource does both); on lets it apply again, and Recog reads its texts again. Audited.
func (s *Service) SetSourceOn(ctx context.Context, actor string, src AppliedSource, on bool) error {
	if !src.valid() {
		return fmt.Errorf("inventory: %q is no applying source", src)
	}
	if err := s.db.Write(ctx, func(tx *sql.Tx) error {
		if err := putSourceState(ctx, tx, actor, src, on, s.now()); err != nil {
			return err
		}
		if on && src == SourceRecog {
			if err := recogPassAgain(ctx, tx); err != nil {
				return err
			}
		}
		return s.auditTx(ctx, tx, actor, "inventory.identity_source_switched", "-", sourceName(src)+": "+map[bool]string{true: "on", false: "off"}[on])
	}); err != nil {
		return err
	}
	if on {
		s.reapplied(ctx, []AppliedSource{src}, "")
	}
	return nil
}

// OnReapply registers what to do when src's values should be derived again at once: fn(ctx, assetID) runs after the write of a
// person's undone "Not this" commits (assetID the device; for the source the person saw and every source ranked below it), and after
// an admin's reset of one of src's fields and src switched on commit ("": every device). It runs outside the transaction and must not
// block (Recog re-reads one device in the request, a short write, and every device in the background); a failed write calls
// nothing. Registered once per source while the binary wires the services, before any write.
func (s *Service) OnReapply(src AppliedSource, fn func(ctx context.Context, assetID string)) {
	if s.reapply == nil {
		s.reapply = map[AppliedSource]func(ctx context.Context, assetID string){}
	}
	s.reapply[src] = fn
}

// reapplied calls the hook of each of srcs that has one (OnReapply), after a write committed.
func (s *Service) reapplied(ctx context.Context, srcs []AppliedSource, assetID string) {
	for _, x := range srcs {
		if fn := s.reapply[x]; fn != nil {
			fn(ctx, assetID)
		}
	}
}

// pageApplied calls fn for every device that holds a value of src ("" for any source), identityPage devices per write.
func (s *Service) pageApplied(ctx context.Context, src AppliedSource, fn func(tx *sql.Tx, o *outbox, id string) error) error {
	after := ""
	for {
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT asset_id FROM inv_identity_applied WHERE asset_id > ? AND (? = '' OR source = ?) ORDER BY asset_id LIMIT ?`,
			after, string(src), string(src), identityPage)
		if err != nil {
			return fmt.Errorf("inventory: list devices with applied values: %w", err)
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
		if len(ids) == 0 {
			return nil
		}
		if err := s.write(ctx, func(tx *sql.Tx, o *outbox) error {
			for _, id := range ids {
				if err := fn(tx, o, id); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		after = ids[len(ids)-1]
		if len(ids) < identityPage {
			return nil
		}
	}
}

// moveApplied gives device into the applied values, rejections and counted values of device from, which joins it (rows into has
// stay; a counted value both hold stays rejected if either was), and runs the rules again over into: a value whose text did not
// come along, or that into's card or maker contradicts, is withdrawn. A field whose demotion the merge lifts or brings says so in
// the audit log. A split moves none: each side's texts are read again.
func (s *Service) moveApplied(ctx context.Context, tx *sql.Tx, o *outbox, from, into string) error {
	for _, q := range []string{
		`UPDATE inv_identity_tally SET rejected_at = (SELECT f.rejected_at FROM inv_identity_tally f WHERE f.asset_id = ?2 AND f.source = inv_identity_tally.source
			AND f.field = inv_identity_tally.field AND f.value_key = inv_identity_tally.value_key)
			WHERE asset_id = ?1 AND rejected_at = '' AND EXISTS (SELECT 1 FROM inv_identity_tally f WHERE f.asset_id = ?2 AND f.source = inv_identity_tally.source
			AND f.field = inv_identity_tally.field AND f.value_key = inv_identity_tally.value_key AND f.rejected_at <> '')`,
		`UPDATE OR IGNORE inv_identity_applied SET asset_id = ?1 WHERE asset_id = ?2`,
		`UPDATE OR IGNORE inv_identity_rejected SET asset_id = ?1 WHERE asset_id = ?2`,
		`UPDATE OR IGNORE inv_identity_tally SET asset_id = ?1 WHERE asset_id = ?2`,
		`DELETE FROM inv_identity_applied WHERE asset_id = ?2`, // what into applies of a source wins: its texts were read again
		`DELETE FROM inv_identity_rejected WHERE asset_id = ?2`,
		`DELETE FROM inv_identity_tally WHERE asset_id = ?2`,
	} {
		if _, err := tx.ExecContext(ctx, q, into, from); err != nil {
			return fmt.Errorf("inventory: move applied values to the kept device: %w", err)
		}
	}
	if err := s.recheckApplied(ctx, tx, o, into, "merged"); err != nil {
		return err
	}
	for _, f := range appliedFields { // a demotion a merge lifts applies again at the next pass over the texts
		lifted, err := s.judge(ctx, tx, o, systemActor, appliedSources, f)
		if err != nil {
			return err
		}
		if lifted {
			if err := recogPassAgain(ctx, tx); err != nil {
				return err
			}
		}
	}
	return nil
}

// IdentityValue is one field of a device's identity as a page shows it: what the sources observed, or an applied value where none
// of them states the field.
type IdentityValue struct {
	Value  string `json:"value"`
	Source string `json:"source"` // the observation's source, "manual" for a person's OS, or the applying source
	// Applied: the value comes from an applying source (not confirmed); ValueKey is what "Not this" sends back.
	Applied   bool    `json:"applied"`
	ValueKey  string  `json:"value_key,omitempty"`
	Evidence  string  `json:"evidence,omitempty"`
	Certainty float64 `json:"certainty,omitempty"`
	HeardAt   string  `json:"heard_at,omitempty"`
	// TextKind is the kind of text a Recog value was read from (sysdescr, lldp, ...), taken from its reading when the value is read.
	TextKind string `json:"-"`
}

// EffectiveIdentity is a device's maker, model, OS and type as the pages show them (nil: none).
type EffectiveIdentity struct {
	Vendor *IdentityValue `json:"vendor"`
	Model  *IdentityValue `json:"model"`
	OS     *IdentityValue `json:"os"`
	Kind   *IdentityValue `json:"kind"`
}

// EffectiveIdentity reads the device's effective identity. 404 for no device.
func (s *Service) EffectiveIdentity(ctx context.Context, id string) (EffectiveIdentity, error) {
	q := s.db.Reader()
	items, err := s.loadDevices(ctx, q, "WHERE a.id = ?", 0, id)
	if err != nil {
		return EffectiveIdentity{}, err
	}
	if len(items) == 0 {
		return EffectiveIdentity{}, notFoundDevice()
	}
	osc, err := osCorrection(ctx, q, id)
	if err != nil {
		return EffectiveIdentity{}, err
	}
	applied := map[AppliedSource]map[string]appliedRow{}
	for _, src := range appliedSources {
		if applied[src], err = appliedRowsOf(ctx, q, id, src); err != nil {
			return EffectiveIdentity{}, err
		}
	}
	return effectiveIdentity(items[0].AssetCore, osc, applied), nil
}

// effectiveIdentity is the rank of the pages (CONTRACT INV-44, INV-67): per field, an applied value shows only where no source states the
// field, Recog's above the AI layer's:
//
//	maker  a person > agent > SNMP > a card's maker the device's vouched announcement states (vendorStated) > applied > the card's
//	       IEEE maker (nmap's and the passive sensor's maker)
//	model  a person > agent > SNMP > nmap, scan > passive > applied
//	OS     a person (the OS they set, or a manual observation) > agent > SNMP > an OS the device states > nmap stated > applied >
//	       nmap's fingerprint guess > a passive hint that states nothing
//	type   a person > agent > SNMP > passive (the device's own statement) > applied > nmap, scan (a network scan's guess)
//
// The fold of the observations (RecomputeAsset) is unchanged: a card maker or a guess is still the device's value for matching.
func effectiveIdentity(a AssetCore, osc *OSCorrection, applied map[AppliedSource]map[string]appliedRow) EffectiveIdentity {
	best := func(field string) *IdentityValue {
		for _, src := range appliedSources {
			if r, ok := applied[src][field]; ok {
				v := &IdentityValue{Value: r.value, Source: string(src), Applied: true, ValueKey: r.key, Evidence: r.evidence, Certainty: r.certainty, HeardAt: r.heardAt}
				if src == SourceRecog {
					v.TextKind, _, _ = recogReadingOf(r.evidence)
				}
				return v
			}
		}
		return nil
	}
	observed := func(o *Observed) *IdentityValue {
		if o == nil {
			return nil
		}
		return &IdentityValue{Value: o.Value, Source: o.Source, Certainty: o.Confidence, HeardAt: o.SeenAt}
	}
	pick := func(o *Observed, weak bool, field string) *IdentityValue {
		if o != nil && !weak {
			return observed(o)
		}
		if v := best(field); v != nil {
			return v
		}
		return observed(o)
	}
	var out EffectiveIdentity
	// a card's maker is below an applied one, unless the device's own vouched announcement states it (vendorStated)
	out.Vendor = pick(a.Vendor, a.Vendor != nil && CardVendor(a.Vendor.Source) && a.Vendor.Basis != basisStated, "vendor")
	out.Model = pick(a.Model, false, "model")
	if osc != nil {
		out.OS = &IdentityValue{Value: osc.Value, Source: "manual", HeardAt: osc.SetAt}
	} else {
		out.OS = pick(a.OS, a.OS != nil && (a.OS.Basis == basisGuess || (a.OS.Source == "passive" && a.OS.Basis == "")), "os")
	}
	var kind *Observed
	if a.Kind != "" && a.Kind != "unknown" {
		kind = &Observed{Value: a.Kind}
		if a.KindSource != nil {
			kind.Source = *a.KindSource
		}
	}
	out.Kind = pick(kind, kind != nil && scanKind(obs{field: "kind", source: kind.Source}), "kind")
	return out
}

// AppliedShown is one field of a device's identity that its pages show from an applying source, not confirmed (contract.ts
// AppliedValue): where effectiveIdentity ranks the applied value above what the sources observed.
type AppliedShown struct {
	Value     string  `json:"value"`
	Source    string  `json:"source"`    // the applying source: recog or ai
	ValueKey  string  `json:"value_key"` // what Not this sends back
	TextKind  string  `json:"text_kind,omitempty"`
	Certainty float64 `json:"certainty"`
	HeardAt   string  `json:"heard_at"`
}

// AppliedIdentity is what a device's pages show from an applying source, per field (nil: the field shows what the sources observed).
type AppliedIdentity struct {
	Vendor *AppliedShown `json:"vendor,omitempty"`
	Model  *AppliedShown `json:"model,omitempty"`
	OS     *AppliedShown `json:"os,omitempty"`
	Kind   *AppliedShown `json:"kind,omitempty"`
}

// Fields are the shown values by field, in the order of an audit row.
func (a AppliedIdentity) Fields() [][2]string {
	var out [][2]string
	for _, f := range []struct {
		name string
		v    *AppliedShown
	}{{"vendor", a.Vendor}, {"model", a.Model}, {"os", a.OS}, {"kind", a.Kind}} {
		if f.v != nil {
			out = append(out, [2]string{f.name, f.v.Value})
		}
	}
	return out
}

// Sources are the applying sources the device's page shows a value of.
func (a AppliedIdentity) Sources() []string {
	var out []string
	for _, v := range []*AppliedShown{a.Vendor, a.Model, a.OS, a.Kind} {
		if v != nil && !slices.Contains(out, v.Source) {
			out = append(out, v.Source)
		}
	}
	return out
}

// shownOf is the applied part of an effective identity.
func shownOf(e EffectiveIdentity) AppliedIdentity {
	one := func(v *IdentityValue) *AppliedShown {
		if v == nil || !v.Applied {
			return nil
		}
		return &AppliedShown{Value: v.Value, Source: v.Source, ValueKey: v.ValueKey, TextKind: v.TextKind, Certainty: v.Certainty, HeardAt: v.HeardAt}
	}
	return AppliedIdentity{Vendor: one(e.Vendor), Model: one(e.Model), OS: one(e.OS), Kind: one(e.Kind)}
}

// appliedShown is what the pages show from an applying source for each device of cores that holds an applied value (the one rank,
// effectiveIdentity); a device whose every applied value is outranked is absent.
func (s *Service) appliedShown(ctx context.Context, q querier, cores []*AssetCore) (map[string]AppliedIdentity, error) {
	out := map[string]AppliedIdentity{}
	if len(cores) == 0 {
		return out, nil
	}
	ids := make([]string, len(cores))
	for i, c := range cores {
		ids[i] = c.ID
	}
	raw, _ := json.Marshal(ids)
	rows, err := q.QueryContext(ctx, `SELECT asset_id, source, field, value, value_key, evidence, product, version, certainty, heard_at, applied_at
		FROM inv_identity_applied WHERE asset_id IN (SELECT value FROM json_each(?))`, string(raw))
	if err != nil {
		return nil, fmt.Errorf("inventory: read applied values: %w", err)
	}
	held := map[string]map[AppliedSource]map[string]appliedRow{}
	for rows.Next() {
		var id, src string
		var r appliedRow
		if err := rows.Scan(&id, &src, &r.field, &r.value, &r.key, &r.evidence, &r.product, &r.version, &r.certainty, &r.heardAt, &r.appliedAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read applied values: %w", err)
		}
		if held[id] == nil {
			held[id] = map[AppliedSource]map[string]appliedRow{}
		}
		if held[id][AppliedSource(src)] == nil {
			held[id][AppliedSource(src)] = map[string]appliedRow{}
		}
		held[id][AppliedSource(src)][r.field] = r
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read applied values: %w", err)
	}
	for _, c := range cores {
		applied, ok := held[c.ID]
		if !ok {
			continue
		}
		var osc *OSCorrection
		if hasOS := slices.ContainsFunc(appliedSources, func(x AppliedSource) bool { _, ok := applied[x]["os"]; return ok }); hasOS {
			if osc, err = osCorrection(ctx, q, c.ID); err != nil {
				return nil, err
			}
		}
		if a := shownOf(effectiveIdentity(*c, osc, applied)); len(a.Fields()) > 0 {
			out[c.ID] = a
		}
	}
	return out, nil
}

// appliedShownAll is appliedShown over every device that holds an applied value (the search's source: filter and its text).
func (s *Service) appliedShownAll(ctx context.Context, q querier) (map[string]AppliedIdentity, error) {
	items, err := s.loadDevices(ctx, q, "WHERE a.id IN (SELECT asset_id FROM inv_identity_applied)", 0)
	if err != nil {
		return nil, err
	}
	cores := make([]*AssetCore, len(items))
	for i := range items {
		cores[i] = &items[i].AssetCore
	}
	return s.appliedShown(ctx, q, cores)
}

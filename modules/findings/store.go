package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// querier is what both *sql.DB (reads) and *sql.Tx (inside a write) offer.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type scanner interface{ Scan(dest ...any) error }

// evidenceDoc is the JSON of fnd_finding.evidence (display only) and of the evidence field of the API.
type evidenceDoc struct {
	Summary   string       `json:"summary"`
	Template  string       `json:"template,omitempty"`
	Request   string       `json:"request,omitempty"`
	Response  string       `json:"response,omitempty"`
	CheckedAt time.Time    `json:"checked_at"`
	Agent     bool         `json:"agent,omitempty"`      // The version compared is the one the device's agent reports
	AgentRow  bool         `json:"agent_row,omitempty"`  // A product-only match on a row the agent reported with its version
	Source    string       `json:"source,omitempty"`     // snmp or agent: the device itself stated the version (Evidence.Source)
	Read      *readDoc     `json:"read,omitempty"`       // Stored only (Evidence.Read); apiEvidence leaves it out
	Identity  *identityDoc `json:"identity,omitempty"`   // Evidence.Identity: the chosen product of the line the finding rests on (the AI's or the package metadata's)
	Held      GateCause    `json:"held,omitempty"`       // Stored only (Evidence.Held): the closing gate's cause a finding is held open by
	HeldWhy   string       `json:"held_why,omitempty"`   // Stored only (Evidence.HeldWhy): the newest held event's note
	Recheck   bool         `json:"recheck,omitempty"`    // Stored only (Evidence.Recheck): the closing gate's one look at an older close is still to come
	Community bool         `json:"community,omitempty"`  // Stored only (Evidence.Community): the reading the finding rests on is the shared feed's; the lists read it (CveRow.community)
	Hardware  *hardwareDoc `json:"hardware,omitempty"`   // Stored only (Evidence.Hardware): the View and the lists read it (View.other_hardware, CveRow.other_hardware)
	ByReading bool         `json:"by_reading,omitempty"` // Stored only (Evidence.ByReading): the verification of the view and the lists reads it
	OnSystem  bool         `json:"on_system,omitempty"`  // Stored only (Evidence.OnSystem)
	// Stored only (Evidence.MitigationSilence): the network went quiet on the finding while a person's mitigation held it
	MitigationSilence bool `json:"mitigation_silence,omitempty"`
}

// hardwareDoc is the JSON of Evidence.Hardware.
type hardwareDoc struct {
	Vendor string   `json:"vendor"`
	Listed []string `json:"listed"`
	Model  string   `json:"model"`
	Kept   string   `json:"kept"`
}

// identityDoc is the JSON of Evidence.Identity.
type identityDoc struct {
	Method    string `json:"method"`
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Title     string `json:"title"`
	Publisher string `json:"publisher"`
	Name      string `json:"name"`
	Basis     string `json:"basis,omitempty"`
	// ConfirmedBy and ConfirmedAt: IdentityNote's (a person confirmed the product for the line); absent otherwise.
	ConfirmedBy string    `json:"confirmed_by,omitempty"`
	ConfirmedAt time.Time `json:"confirmed_at,omitzero"`
	// Shared: IdentityNote's (the identity feed's product, another box's AI chose it); absent otherwise.
	Shared bool `json:"shared,omitempty"`
}

// readDoc is the JSON of Evidence.Read.
type readDoc struct {
	Software string    `json:"software,omitempty"`
	Source   string    `json:"source,omitempty"`
	Version  string    `json:"version,omitempty"`
	Pkg      string    `json:"pkg,omitempty"`
	At       time.Time `json:"at,omitzero"`
}

func newEvidenceDoc(e *Evidence) *evidenceDoc {
	if e == nil {
		return nil
	}
	d := &evidenceDoc{Summary: e.Summary, Template: e.Template, Request: e.Request, Response: e.Response, CheckedAt: e.CheckedAt.UTC(), Agent: e.Agent, AgentRow: e.AgentRow, Source: e.Source, Held: e.Held, HeldWhy: e.HeldWhy, Recheck: e.Recheck, ByReading: e.ByReading, OnSystem: e.OnSystem, Community: e.Community,
		MitigationSilence: e.MitigationSilence}
	if n := e.Identity; n != nil {
		d.Identity = &identityDoc{Method: n.Method, Vendor: n.Vendor, Product: n.Product, Title: n.Title, Publisher: n.Publisher, Name: n.Name, Basis: n.Basis,
			ConfirmedBy: n.ConfirmedBy, ConfirmedAt: n.ConfirmedAt.UTC(), Shared: n.Shared}
	}
	if n := e.Hardware; n != nil {
		d.Hardware = &hardwareDoc{Vendor: n.Vendor, Listed: slices.Clone(n.Listed), Model: n.Model, Kept: n.Kept}
	}
	if r := e.Read; r != nil {
		d.Read = &readDoc{Software: r.Software, Source: r.Source, Version: r.Version, Pkg: r.Pkg, At: r.At.UTC()}
		if r.At.IsZero() {
			d.Read.At = time.Time{}
		}
	}
	return d
}

// apiEvidence is the evidence as the API shows it: without what is only stored.
func apiEvidence(e *Evidence) *evidenceDoc {
	d := newEvidenceDoc(e)
	if d != nil {
		// the identity is the View's (View.identity); the held cause is the View's (View.held); the community mark is the row's (CveRow.community)
		// and the hardware note the View's (View.other_hardware)
		d.Read, d.Identity, d.Held, d.Recheck, d.Community, d.MitigationSilence, d.Hardware, d.HeldWhy, d.ByReading, d.OnSystem = nil, nil, "", false, false, false, nil, "", false, false
	}
	return d
}

func (d *evidenceDoc) evidence() *Evidence {
	if d == nil {
		return nil
	}
	e := &Evidence{Summary: d.Summary, Template: d.Template, Request: d.Request, Response: d.Response, CheckedAt: d.CheckedAt, Agent: d.Agent, AgentRow: d.AgentRow, Source: d.Source, Held: d.Held, HeldWhy: d.HeldWhy, Recheck: d.Recheck, ByReading: d.ByReading, OnSystem: d.OnSystem, Community: d.Community,
		MitigationSilence: d.MitigationSilence}
	if n := d.Identity; n != nil {
		e.Identity = &IdentityNote{Method: n.Method, Vendor: n.Vendor, Product: n.Product, Title: n.Title, Publisher: n.Publisher, Name: n.Name, Basis: n.Basis,
			ConfirmedBy: n.ConfirmedBy, ConfirmedAt: n.ConfirmedAt, Shared: n.Shared}
	}
	if n := d.Hardware; n != nil {
		e.Hardware = &HardwareNote{Vendor: n.Vendor, Listed: slices.Clone(n.Listed), Model: n.Model, Kept: n.Kept}
	}
	if r := d.Read; r != nil {
		e.Read = &Reading{Software: r.Software, Source: r.Source, Version: r.Version, Pkg: r.Pkg, At: r.At}
	}
	return e
}

func encodeEvidence(e *Evidence) (any, error) {
	if e == nil {
		return nil, nil
	}
	b, err := json.Marshal(newEvidenceDoc(e))
	if err != nil {
		return nil, fmt.Errorf("findings: encoding evidence: %w", err)
	}
	return string(b), nil
}

// markPortsText is mitigation_ports of a mark's ports ("22,443"; "" when none was known), with mitigation_ports_at, the mark's time;
// both NULL when the ports are not taken (an older build's mark).
func markPortsText(p *MarkPorts) (ports, at any) {
	if p == nil {
		return nil, nil
	}
	words := make([]string, len(p.Ports))
	for i, n := range p.Ports {
		words[i] = strconv.Itoa(n)
	}
	return strings.Join(words, ","), store.FormatTS(p.At)
}

// readMarkPorts reads mitigation_ports and mitigation_ports_at.
func readMarkPorts(ports, at string) (*MarkPorts, error) {
	t, err := parseTS(at)
	if err != nil {
		return nil, fmt.Errorf("mitigation_ports_at: %w", err)
	}
	var out []int
	for _, w := range strings.Split(ports, ",") {
		if w == "" {
			continue
		}
		n, err := strconv.Atoi(w)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("mitigation_ports: %q is no port", w)
		}
		out = append(out, n)
	}
	return markPorts(t, out), nil
}

const findingColumns = `id, asset_id, cve, software_id, detected, basis, verified, range_origin, matched_version, fix_kind, fix_version, fix_ref,
	fix_key, evidence, state, resolution, via, resolved_by, resolved_at, note, accepted_until, from_version, to_version, urgency, urgency_at,
	first_seen, last_seen, updated_at, fix_channel, review_at, review_told, mitigation_seen_at, mitigation_seen, mitigation_ports, mitigation_ports_at`

// findingSelect is findingColumns as read, with Finding.byEntry from the history: a finding confirmed by a person whose newest
// confirmed event is Vedette's (only the version a person entered makes Vedette confirm one at that level).
const findingSelect = findingColumns + `, (verified = 'person' AND ifnull((SELECT e.actor FROM fnd_finding_event e
	WHERE e.finding_id = fnd_finding.id AND e.kind = 'confirmed' ORDER BY e.id DESC LIMIT 1), '') = '` + SystemUser + `')`

func scanFinding(s scanner) (Finding, error) {
	var (
		f                                           Finding
		basis, verified, fixKind, state, channel    string
		softwareID, matched, fixVersion, fixRef     sql.NullString
		evidence, resolution, via, resolvedBy, note sql.NullString
		resolvedAt, until, from, to                 sql.NullString
		review, seenAt, seen, ports, portsAt        sql.NullString
		urgencyAt, first, last, updated             string
	)
	if err := s.Scan(&f.ID, &f.AssetID, &f.CVE, &softwareID, &f.Detected, &basis, &verified, &f.RangeOrigin, &matched, &fixKind, &fixVersion, &fixRef,
		&f.FixKey, &evidence, &state, &resolution, &via, &resolvedBy, &resolvedAt, &note, &until, &from, &to, &f.Urgency, &urgencyAt,
		&first, &last, &updated, &channel, &review, &f.ReviewTold, &seenAt, &seen, &ports, &portsAt, &f.byEntry); err != nil {
		return Finding{}, err
	}
	f.SoftwareID, f.MatchedVersion = softwareID.String, matched.String
	f.Basis, f.Verified, f.State = DetectionBasis(basis), Verified(verified), State(state)
	f.Fix = Fix{Kind: FixKind(fixKind), Version: fixVersion.String, Ref: fixRef.String}
	if FixChannel(channel) != ChannelPublic {
		f.Fix.Channel = FixChannel(channel)
	}
	f.Resolution, f.Via, f.ResolvedBy, f.Note = Resolution(resolution.String), Via(via.String), resolvedBy.String, note.String
	f.FromVersion, f.ToVersion = from.String, to.String
	if evidence.Valid {
		var d evidenceDoc
		if err := json.Unmarshal([]byte(evidence.String), &d); err != nil {
			return Finding{}, fmt.Errorf("evidence: %w", err)
		}
		f.Evidence = d.evidence()
	}
	var err error
	for _, p := range []struct {
		dst *time.Time
		src string
	}{{&f.UrgencyAt, urgencyAt}, {&f.FirstSeen, first}, {&f.LastSeen, last}, {&f.UpdatedAt, updated}, {&f.ResolvedAt, resolvedAt.String},
		{&f.MitigationSeenAt, seenAt.String}} {
		if p.src == "" {
			continue
		}
		if *p.dst, err = parseTS(p.src); err != nil {
			return Finding{}, err
		}
	}
	if until.Valid {
		if f.AcceptedUntil, err = time.Parse(time.DateOnly, until.String); err != nil {
			return Finding{}, fmt.Errorf("accepted_until: %w", err)
		}
	}
	if review.Valid {
		if f.ReviewAt, err = time.Parse(time.DateOnly, review.String); err != nil {
			return Finding{}, fmt.Errorf("review_at: %w", err)
		}
	}
	f.MitigationSeen = seen.String
	if ports.Valid && portsAt.Valid {
		if f.MitigationPorts, err = readMarkPorts(ports.String, portsAt.String); err != nil {
			return Finding{}, err
		}
	}
	f.healMitigation()
	return f, nil
}

func findingArgs(f Finding) ([]any, error) {
	ev, err := encodeEvidence(f.Evidence)
	if err != nil {
		return nil, err
	}
	ports, portsAt := markPortsText(f.MitigationPorts)
	return []any{f.ID, f.AssetID, f.CVE, nullString(f.SoftwareID), f.Detected, string(f.Basis), string(f.Verified), f.RangeOrigin, nullString(f.MatchedVersion),
		string(f.Fix.Kind), nullString(f.Fix.Version), nullString(f.Fix.Ref), f.FixKey, ev, string(f.State), nullString(string(f.Resolution)),
		nullString(string(f.Via)), nullString(f.ResolvedBy), nullTS(f.ResolvedAt), nullString(f.Note), nullDay(f.AcceptedUntil),
		nullString(f.FromVersion), nullString(f.ToVersion), f.Urgency, store.FormatTS(f.UrgencyAt), store.FormatTS(f.FirstSeen),
		store.FormatTS(f.LastSeen), store.FormatTS(f.UpdatedAt), string(f.Fix.Chan()), nullDay(f.ReviewAt), f.ReviewTold, nullTS(f.MitigationSeenAt),
		nullString(f.MitigationSeen), ports, portsAt}, nil
}

func parseTS(s string) (time.Time, error) {
	t, err := time.Parse(tsLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("timestamp: %w", err)
	}
	return t, nil
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullDay(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(time.DateOnly)
}

func nullTS(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return store.FormatTS(t)
}

// loadFinding returns one finding, or an error wrapping ErrNotFound.
func loadFinding(ctx context.Context, q querier, id string) (Finding, error) {
	f, err := scanFinding(q.QueryRowContext(ctx, `SELECT `+findingSelect+` FROM fnd_finding WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Finding{}, fmt.Errorf("findings: loading finding: %w", ErrNotFound)
	}
	if err != nil {
		return Finding{}, fmt.Errorf("findings: loading finding: %w", err)
	}
	return f, nil
}

// queryFindings returns the findings a WHERE clause selects, newest first (findings of one match keep their order).
func queryFindings(ctx context.Context, q querier, where string, args ...any) ([]Finding, error) {
	return selectFindings(ctx, q, where+` ORDER BY first_seen DESC, rowid ASC`, args...)
}

// selectFindings returns the findings of a WHERE clause with its own order (and limit).
func selectFindings(ctx context.Context, q querier, whereOrder string, args ...any) ([]Finding, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+findingSelect+` FROM fnd_finding WHERE `+whereOrder, args...)
	if err != nil {
		return nil, fmt.Errorf("findings: reading findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, fmt.Errorf("findings: reading findings: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings: reading findings: %w", err)
	}
	return out, nil
}

// findingsOf returns the findings of one device.
func findingsOf(ctx context.Context, q querier, assetID string) ([]Finding, error) {
	if assetID == "" {
		return nil, errNoDevice
	}
	return queryFindings(ctx, q, "asset_id = ?1", assetID)
}

// allFindings returns every finding of the box, every state. Only the passes that rate or judge every device read it
// (TestWholeTableReadsAreNamed lists them); a reader that needs one CVE or a count has a narrow read in narrowreads.go.
func allFindings(ctx context.Context, q querier) ([]Finding, error) {
	return queryFindings(ctx, q, "1 = 1")
}

// eqOrAll is the condition "col = param" when v is set, else one that holds for every row ("param = ”", which keeps the parameter
// bound). SQLite plans a statement before it sees the value, so "(param = ” OR col = param)" reads the whole table even for one value:
// every device of a match pass read every finding and question of the box (TestNoFilterReadsTheWholeTableForOneValue).
func eqOrAll(col, param, v string) string {
	if v == "" {
		return param + " = ''"
	}
	return col + " = " + param
}

// oneOfOrAll is the condition that column col is one of the ids of the parameter param, a JSON list (idList), or no condition when ids
// is empty.
func oneOfOrAll(col, param string, ids []string) string {
	if len(ids) == 0 {
		return param + " = '[]'"
	}
	return col + " IN (SELECT value FROM json_each(" + param + "))"
}

// idList is ids as the JSON list oneOfOrAll reads.
func idList(ids []string) string {
	b, _ := json.Marshal(nonNilStrings(ids)) // strings always encode
	return string(b)
}

// writeFinding inserts a new finding or updates the row, and appends its events. A fix_changed event to the fix stored now keeps that
// fix's release as written (EventDetail.ToFix): its key folds the letter case, and the history names the vendor's spelling.
func writeFinding(ctx context.Context, tx *sql.Tx, f Finding, isNew bool, evs []Event) error {
	for i := range evs {
		if e := &evs[i]; e.Kind == EvFixChanged && e.Detail.ToFix == "" && e.Detail.To == f.FixKey {
			e.Detail.ToFix = f.Fix.Version
		}
	}
	args, err := findingArgs(f)
	if err != nil {
		return err
	}
	if isNew {
		err = execKept(ctx, tx, `INSERT INTO fnd_finding (`+findingColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, args...)
	} else {
		err = execKept(ctx, tx, `UPDATE fnd_finding SET software_id = ?4, detected = ?5, basis = ?6, verified = ?7, range_origin = ?8,
			matched_version = ?9, fix_kind = ?10, fix_version = ?11, fix_ref = ?12, fix_key = ?13, evidence = ?14, state = ?15, resolution = ?16,
			via = ?17, resolved_by = ?18, resolved_at = ?19, note = ?20, accepted_until = ?21, from_version = ?22, to_version = ?23, urgency = ?24,
			urgency_at = ?25, first_seen = ?26, last_seen = ?27, updated_at = ?28, fix_channel = ?29, review_at = ?30, review_told = ?31,
			mitigation_seen_at = ?32, mitigation_seen = ?33, mitigation_ports = ?34, mitigation_ports_at = ?35 WHERE id = ?1`, args...)
	}
	if err != nil {
		return fmt.Errorf("findings: writing finding: %w", err)
	}
	return insertEvents(ctx, tx, evs)
}

func insertEvents(ctx context.Context, tx *sql.Tx, evs []Event) error {
	for _, e := range evs {
		d, err := json.Marshal(e.Detail)
		if err != nil {
			return fmt.Errorf("findings: encoding an event: %w", err)
		}
		var detail any
		if string(d) != "{}" {
			detail = string(d)
		}
		if err := execKept(ctx, tx, `INSERT INTO fnd_finding_event (finding_id, ts, actor, kind, detail) VALUES (?, ?, ?, ?, ?)`,
			e.FindingID, store.FormatTS(e.TS), e.Actor, string(e.Kind), detail); err != nil {
			return fmt.Errorf("findings: inserting an event: %w", err)
		}
	}
	return nil
}

// apply runs Transition on f and writes the result; isNew says f has no row yet. It returns the finding after the trigger and its
// events (none when nothing changed: then nothing is written).
func apply(ctx context.Context, tx *sql.Tx, f Finding, isNew bool, t Trigger) (Finding, []Event, error) {
	g, evs, err := Transition(f, t)
	if err != nil {
		return f, nil, err
	}
	if g.State == "" || sameFinding(f, g) && len(evs) == 0 {
		return g, nil, nil
	}
	if err := writeFinding(ctx, tx, g, isNew, evs); err != nil {
		return f, nil, err
	}
	return g, evs, nil
}

// eventsOf returns the events of the findings a WHERE clause on fnd_finding selects (alias f), by finding, oldest first.
func eventsOf(ctx context.Context, q querier, where string, args ...any) (map[string][]Event, error) {
	rows, err := q.QueryContext(ctx, `SELECT e.id, e.finding_id, e.ts, e.actor, e.kind, e.detail FROM fnd_finding_event e
		JOIN fnd_finding f ON f.id = e.finding_id WHERE `+where+` ORDER BY e.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("findings: reading events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]Event{}
	for rows.Next() {
		var (
			e      Event
			ts     string
			kind   string
			detail sql.NullString
		)
		if err := rows.Scan(&e.ID, &e.FindingID, &ts, &e.Actor, &kind, &detail); err != nil {
			return nil, fmt.Errorf("findings: reading events: %w", err)
		}
		if e.TS, err = parseTS(ts); err != nil {
			return nil, err
		}
		e.Kind = EventKind(kind)
		if detail.Valid {
			if err := json.Unmarshal([]byte(detail.String), &e.Detail); err != nil {
				return nil, fmt.Errorf("findings: reading an event: %w", err)
			}
		}
		out[e.FindingID] = append(out[e.FindingID], e)
	}
	return out, rows.Err()
}

const questionColumns = `id, asset_id, software_id, cve, kind, detail, cves, asked_at, answer, answered_by, answered_at, check_key, answered_how`

func scanQuestion(s scanner) (Question, error) {
	q, _, err := scanQuestionRaw(s)
	return q, err
}

// scanQuestionRaw is scanQuestion that also returns the detail as stored ("" for NULL).
func scanQuestionRaw(s scanner) (Question, string, error) {
	q, detail, err := scanQuestionRow(s)
	return q, detail.String, err
}

func scanQuestionRow(s scanner) (Question, sql.NullString, error) {
	var (
		q                                            Question
		kind, asked                                  string
		softwareID, cve, detail, answer, by, at, how sql.NullString
	)
	if err := s.Scan(&q.ID, &q.AssetID, &softwareID, &cve, &kind, &detail, &q.Cves, &asked, &answer, &by, &at, &q.CheckKey, &how); err != nil {
		return Question{}, detail, err
	}
	q.SoftwareID, q.CVE, q.Kind, q.Answer, q.AnsweredBy = softwareID.String, cve.String, QuestionKind(kind), answer.String, by.String
	if answer.Valid {
		q.AnsweredHow = how.String
	}
	var err error
	if q.AskedAt, err = parseTS(asked); err != nil {
		return Question{}, detail, err
	}
	if at.Valid {
		if q.AnsweredAt, err = parseTS(at.String); err != nil {
			return Question{}, detail, err
		}
	}
	if detail.Valid {
		if err := json.Unmarshal([]byte(detail.String), &q.Detail); err != nil {
			return Question{}, detail, fmt.Errorf("findings: reading a question: %w", err)
		}
	}
	return q, detail, nil
}

// questionsOf returns the questions of one device, or of every device when assetID is "", the most CVEs first.
func questionsOf(ctx context.Context, q querier, assetID string) ([]Question, error) {
	out, _, err := questionsRaw(ctx, q, assetID)
	return out, err
}

// questionsRaw is questionsOf with each question's detail as stored, by question id.
func questionsRaw(ctx context.Context, q querier, assetID string) ([]Question, map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+questionColumns+` FROM fnd_question WHERE `+eqOrAll("asset_id", "?1", assetID)+`
		ORDER BY asset_id, cves DESC, kind, ifnull(cve, ''), rowid`, assetID)
	if err != nil {
		return nil, nil, fmt.Errorf("findings: reading questions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Question
	raw := map[string]string{}
	for rows.Next() {
		x, d, err := scanQuestionRaw(rows)
		if err != nil {
			return nil, nil, fmt.Errorf("findings: reading questions: %w", err)
		}
		out = append(out, x)
		raw[x.ID] = d
	}
	return out, raw, rows.Err()
}

// replaceQuestions makes qs the questions of the device: a question that still holds keeps its row (its id, when it was asked and
// its answer), one that no longer holds goes, a new one is added. A person's answer to one CVE holds whatever kind of question it
// answered, while it applies (answeredFor): a CVE asked again under another kind keeps the answered question instead, and a CVE whose
// own question a person answered leaves a question of several CVEs (older_line; a group that keeps no CVE is not asked). An answered
// group asks again when a CVE joins it that the person did not answer for, and an answered question asks again when the line moved to
// another version than the one answered for: it returns those answers as they were (cleared), so a finding one closed opens again,
// and the questions it added (asked for the first time, with their ids).
func replaceQuestions(ctx context.Context, tx *sql.Tx, assetID string, qs []Question, now time.Time) (cleared, added []Question, err error) {
	old, stored, err := questionsRaw(ctx, tx, assetID)
	if err != nil {
		return nil, nil, err
	}
	have := make(map[string]Question, len(old))
	for _, q := range old {
		have[q.key()] = q
	}
	keep := map[string]bool{}
	qs = slices.Clone(qs)
	for i, q := range qs {
		if q.Kind != QuestionOlderLine || q.CVE != "" { // a group of a whole line (as earlier builds asked): its answered CVEs leave it
			continue
		}
		var left []string
		for _, c := range q.Detail.CVEList {
			if was, ok := answeredFor(old, q.SoftwareID, c, q.Detail.Version); ok {
				keep[was.key()] = true // the person's answer to this CVE's own question holds
				continue
			}
			left = append(left, c)
		}
		qs[i].Detail.CVEList, qs[i].Cves = left, len(left)
	}
	for _, q := range qs {
		if q.Kind == QuestionOlderLine && q.CVE == "" && len(q.Detail.CVEList) == 0 {
			continue
		}
		q.AssetID = assetID
		k := q.key()
		if keep[k] {
			continue
		}
		if _, asked := have[k]; !asked && q.CVE != "" {
			if was, ok := answeredFor(old, q.SoftwareID, q.CVE, q.Detail.Version); ok {
				keep[was.key()] = true // the CVE is asked under another kind now; the person's answer to it holds
				continue
			}
		}
		keep[k] = true
		detail, err := json.Marshal(q.Detail)
		if err != nil {
			return nil, nil, fmt.Errorf("findings: encoding a question: %w", err)
		}
		if q.Cves < 1 {
			q.Cves = 1
		}
		if was, ok := have[k]; ok {
			if was.Answer != "" && (slices.ContainsFunc(q.Detail.CVEList, func(c string) bool { return !slices.Contains(was.Detail.CVEList, c) }) ||
				was.Detail.Version != "" && was.Detail.Version != q.Detail.Version) {
				// a CVE the person did not answer for joined a group they answered, or the line moved to another version than the one they
				// answered for (answeredFor: an answer is the person's word on that version only): asked again, never decided by that answer
				if _, err := tx.ExecContext(ctx, `UPDATE fnd_question SET detail = ?, cves = ?, check_key = ?, answer = NULL, answered_by = NULL, answered_at = NULL, answered_how = NULL, asked_at = ?
					WHERE id = ?`, string(detail), q.Cves, q.CheckKey, store.FormatTS(now), was.ID); err != nil {
					return nil, nil, fmt.Errorf("findings: asking a question again: %w", err)
				}
				if was.Detail.Version != q.Detail.Version {
					cleared = append(cleared, was)
				}
				continue
			}
			if sameQuestion(was, stored[was.ID], detail, q) {
				continue // still holds as stored: no write (a pass rewrote every question of every device it matched)
			}
			if err := execKept(ctx, tx, `UPDATE fnd_question SET detail = ?, cves = ?, check_key = ? WHERE id = ?`, string(detail), q.Cves, q.CheckKey, was.ID); err != nil {
				return nil, nil, fmt.Errorf("findings: updating a question: %w", err)
			}
			continue
		}
		q.ID, q.AskedAt = store.NewID("q"), now
		if err := execKept(ctx, tx, `INSERT INTO fnd_question (id, asset_id, software_id, cve, kind, detail, cves, asked_at, check_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			q.ID, assetID, nullString(q.SoftwareID), nullString(q.CVE), string(q.Kind), string(detail), q.Cves, store.FormatTS(now), q.CheckKey); err != nil {
			return nil, nil, fmt.Errorf("findings: adding a question: %w", err)
		}
		added = append(added, q)
	}
	for k, q := range have {
		if keep[k] {
			continue
		}
		if err := execKept(ctx, tx, `DELETE FROM fnd_question WHERE id = ?`, q.ID); err != nil {
			return nil, nil, fmt.Errorf("findings: removing a question: %w", err)
		}
	}
	return cleared, added, nil
}

// sameQuestion says the stored question (was, its detail as stored) already holds what the UPDATE would write: q's detail (encoded),
// count and check key. The detail is compared as stored: a row this build wrote matches byte for byte (the encoding is
// deterministic); a row an older build wrote in another form (a key dropped since, another order, NULL) is rewritten once.
func sameQuestion(was Question, stored string, detail []byte, q Question) bool {
	return was.Cves == q.Cves && was.CheckKey == q.CheckKey && stored == string(detail)
}

// answeredFor is the person's answer to CVE cve on software line sw that still applies to the line at version: the latest answered
// question of that CVE on that line, whatever its kind, asked about that version (a question stored without its version applies to
// any). An answer given for another version is not the person's word on this one.
func answeredFor(old []Question, sw, cve, version string) (Question, bool) {
	var best Question
	found := false
	for _, q := range old {
		// an answer to an older_line question of a whole line (stored before each CVE was its own question) holds for each CVE it listed
		of := q.CVE == cve || q.CVE == "" && q.Kind == QuestionOlderLine && slices.Contains(q.Detail.CVEList, cve)
		if q.Answer == "" || !of || q.SoftwareID != sw || (q.Detail.Version != "" && q.Detail.Version != version) {
			continue
		}
		if !found || q.AnsweredAt.After(best.AnsweredAt) {
			best, found = q, true
		}
	}
	return best, found
}

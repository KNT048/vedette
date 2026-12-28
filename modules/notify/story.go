package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
)

// An access incident is the latest state of one story of the logs (logs.story.changed). The state is whole and comes at least once, also
// out of order after a restart: rev decides which is newest, every write is an upsert, and severity never falls.

const (
	maxStepText  = 400
	maxStepKey   = 64
	maxSteps     = 200
	maxAccount   = 64
	maxObject    = 200
	accessTitle  = "Sign-ins and changes"
	newSinceText = "New since this incident was last resolved."
	checkSteps   = "Check that you know what these steps are."
)

type storyStep struct {
	Key      string `json:"key"`
	At       string `json:"at"`
	Until    string `json:"until"`
	News     string `json:"news"` // when what is new in it was told, when that is later than At
	N        int    `json:"n"`
	Type     string `json:"type"`
	Level    string `json:"level"`
	Text     string `json:"text"`
	Detail   string `json:"detail"`
	Account  string `json:"account"`
	Address  string `json:"address"`
	SourceID string `json:"source_id"`
	Source   string `json:"source"`
	Line     string `json:"line"`
	LineAt   string `json:"line_at"`
	Activity string `json:"activity"`
	Tell     bool   `json:"tell"`
}

type storyQuestion struct {
	Kind     string `json:"kind"`
	Account  string `json:"account,omitempty"`
	Address  string `json:"address,omitempty"`
	SourceID string `json:"source_id,omitempty"`
	Source   string `json:"source,omitempty"`
	Class    string `json:"class,omitempty"`
	What     string `json:"what,omitempty"` // noticed: what the AI thinks it is
	Level    string `json:"level,omitempty"`
	// IfNot is what to do once the person answered no, one a line, in the words the story will use.
	IfNot string `json:"if_not,omitempty"`
}

// askNoticed is the question of a story that only what the AI noticed made serious: "is this expected?".
const askNoticed = "noticed"

// storyState is the data of logs.story.changed as documented in modules/logs/storyevent.go.
type storyState struct {
	Story       string         `json:"story"`
	Rev         int64          `json:"rev"`
	Level       Severity       `json:"level"`
	Title       string         `json:"title"`
	What        string         `json:"what"`
	Action      string         `json:"action"`
	Account     string         `json:"account"`
	Address     string         `json:"address"`
	Link        string         `json:"link"`
	First       string         `json:"first"`
	Last        string         `json:"last"`
	Weighty     string         `json:"weighty"`
	Once        bool           `json:"once"`
	Devices     []Device       `json:"devices"`
	MoreDevices int            `json:"more_devices"`
	Steps       []storyStep    `json:"steps"`
	MoreSteps   int            `json:"more_steps"`
	Question    *storyQuestion `json:"question"`
}

var stepType = regexp.MustCompile(`^[a-z_]{1,40}$`)

// readStory decodes a state. Only what a correct producer can never send is refused (a refused event is lost): no story, or no level that
// makes an incident. Everything too long is cut, so the database takes it.
func (s *Service) readStory(data any) (storyState, error) {
	var e storyState
	if err := decode(data, &e); err != nil {
		return e, err
	}
	if e.Story == "" || e.Level.rank() < Medium.rank() {
		return e, fmt.Errorf("%w: a story event needs a story and a level of medium or higher", ErrInvalidNotice)
	}
	now := s.now()
	e.Story = clip(e.Story, maxObject)
	e.Title = clip(strings.TrimSpace(e.Title), 200)
	if e.Title == "" {
		e.Title = accessTitle
	}
	e.What, e.Action = clipOr(e.What, maxIncidentText), clipOr(e.Action, maxIncidentText)
	e.Account, e.Address = clipOr(e.Account, maxAccount), clipOr(e.Address, maxAccount)
	e.Link = logsLink(e.Link)
	e.First, e.Last = fixTS(e.First, now), fixTS(e.Last, now)
	if e.Weighty != "" {
		e.Weighty = fixTS(e.Weighty, now)
	}
	devs := e.Devices[:0]
	for _, d := range e.Devices {
		if d.Name = clipOr(strings.TrimSpace(d.Name), 253); d.ID != "" && len(d.ID) <= 96 && d.Name != "" && len(devs) < maxNoticeItems {
			devs = append(devs, d)
		}
	}
	e.Devices, e.MoreDevices, e.MoreSteps = devs, max(e.MoreDevices, 0), max(e.MoreSteps, 0)
	if over := len(e.Steps) - maxSteps; over > 0 {
		e.Steps, e.MoreSteps = e.Steps[over:], e.MoreSteps+over
	}
	for i := range e.Steps {
		t := &e.Steps[i]
		if t.Key == "" || len(t.Key) > maxStepKey { // cutting could make two steps one
			h := sha256.Sum256([]byte(t.Key + t.At + t.Text))
			t.Key = hex.EncodeToString(h[:])
		}
		t.At = fixTS(t.At, now)
		if t.Until != "" {
			t.Until = fixTS(t.Until, now)
		}
		if t.News != "" {
			t.News = fixTS(t.News, now)
		}
		if t.LineAt != "" {
			t.LineAt = fixTS(t.LineAt, now)
		}
		t.N = max(t.N, 1)
		if !stepType.MatchString(t.Type) {
			t.Type = "other"
		}
		if t.Level != "" && !Severity(t.Level).Valid() {
			t.Level = ""
		}
		if t.Level == string(Info) {
			t.Level = ""
		}
		t.Text = clipOr(strings.TrimSpace(t.Text), maxStepText)
		if t.Text == "" {
			t.Text = t.Type
		}
		t.Detail = clipOr(strings.TrimSpace(t.Detail), maxObject)
		t.Account, t.Address = clipOr(t.Account, maxAccount), clipOr(t.Address, maxAccount)
		t.SourceID, t.Source, t.Line = clipOr(t.SourceID, 96), clipOr(t.Source, maxObject), clipOr(t.Line, maxObject)
		t.Activity = clipOr(t.Activity, 64)
	}
	if q := e.Question; q != nil {
		if q.Kind != "signin" && q.Kind != "scan" && q.Kind != "learned" && q.Kind != askNoticed {
			e.Question = nil
		} else {
			q.Account, q.Address = clipOr(q.Account, maxAccount), clipOr(q.Address, maxAccount)
			q.SourceID, q.Source = clipOr(q.SourceID, 96), clipOr(q.Source, maxObject)
			if !slices.Contains([]string{"admin", "vpn", "server", "other"}, q.Class) {
				q.Class = ""
			}
			q.What = clipOr(q.What, 40)
			q.IfNot = clipOr(q.IfNot, maxIncidentText)
			if !Severity(q.Level).Valid() {
				q.Level = ""
			}
		}
	}
	return e, nil
}

// clipOr is clip that leaves "" alone.
func clipOr(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return clip(s, n)
}

func fixTS(v string, or time.Time) string {
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		t = or
	}
	return store.FormatTS(t)
}

// accessRow is an access incident as applyStory and the answers need it.
type accessRow struct {
	id, status, title, what, action, link, story string
	severity                                     Severity
	rev                                          int64
	question, answer                             string
	firstRun                                     bool
}

const accessCols = `id, status, title, what, action, link, ifnull(story, ''), severity, story_rev, ifnull(question, ''), ifnull(answer, ''), first_run`

func readAccess(ctx context.Context, q dbtx, where string, args ...any) (r accessRow, err error) {
	err = q.QueryRowContext(ctx, `SELECT `+accessCols+` FROM notify_incident WHERE `+where, args...).
		Scan(&r.id, &r.status, &r.title, &r.what, &r.action, &r.link, &r.story, &r.severity, &r.rev, &r.question, &r.answer, &r.firstRun)
	return r, err
}

// answered says whether a person answered the question yes or no: unsure is a mark, the question stays open.
func answered(answer string) bool { return answer == AnswerYes || answer == AnswerNo }

// newsAt is when a step was news: what a person resolved before that they have not seen, however old its line is.
func (t *storyStep) newsAt() string { return max(t.At, t.News) }

// words is what an incident says of a state: the story's own, or, once an earlier incident of the story was resolved at cut, those of
// the most serious (of equals the newest) step after it, so what was handled is not told again.
type words struct {
	severity            Severity
	title, what, action string
	account, address    string
}

func storyWords(e storyState, cut string) words {
	w := words{severity: e.Level, title: e.Title, what: e.What, action: e.Action, account: e.Account, address: e.Address}
	if cut == "" {
		return w
	}
	var best *storyStep
	for i := range e.Steps {
		t := &e.Steps[i]
		if t.newsAt() <= cut || Severity(t.Level).rank() < Medium.rank() {
			continue
		}
		if best == nil || Severity(t.Level).rank() > Severity(best.Level).rank() || t.Level == best.Level && t.newsAt() >= best.newsAt() {
			best = t
		}
	}
	if best == nil {
		return w
	}
	sev := Severity(best.Level)
	if sev.rank() >= e.Level.rank() {
		sev = e.Level
	} else {
		w.action = checkSteps
	}
	w.severity, w.title, w.what, w.account, w.address = sev, clip(best.Text, 200), newSinceText, best.Account, best.Address
	return w
}

// storyEvent is the handler of logs.story.changed.
func (s *Service) storyEvent(ctx context.Context, data any) error {
	if !s.on() {
		return ErrModuleOff
	}
	e, err := s.readStory(data)
	if err != nil {
		return err
	}
	// INV-23: a medium incident of the first-run window that asks nothing waits for the summary.
	held := false
	if e.Level.rank() <= Medium.rank() && e.Question == nil {
		if held, err = s.firstDiscovery(ctx); err != nil {
			return err
		}
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if claimed, err := events.Claim(ctx, tx); err != nil || !claimed {
			return err
		}
		return s.applyStory(ctx, tx, e, held)
	})
}

// applyStory writes one state of a story to the open incident of the story, or opens one, and queues the message it calls for.
func (s *Service) applyStory(ctx context.Context, tx *sql.Tx, e storyState, hold bool) error {
	key := dedupeKey(IncidentInput{Kind: IncidentAccess, Source: e.Story})
	var cut string // when an earlier incident of the story was last resolved
	if err := tx.QueryRowContext(ctx, `SELECT ifnull(max(handled_at), '') FROM notify_incident WHERE story = ? AND status = 'resolved'`, e.Story).Scan(&cut); err != nil {
		return fmt.Errorf("notify: read the resolved incidents of a story: %w", err)
	}
	var earlierAnswer bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM notify_incident WHERE story = ? AND status = 'resolved' AND answer IN ('yes', 'no'))`, e.Story).Scan(&earlierAnswer); err != nil {
		return fmt.Errorf("notify: read the answers of a story: %w", err)
	}
	if earlierAnswer {
		e.Question = nil
	}
	cur, err := readAccess(ctx, tx, `dedupe_key = ? AND status <> 'resolved'`, key)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if cut != "" && (e.Once || e.Weighty <= cut) {
			return nil // nothing new since a person handled it
		}
		return s.openAccess(ctx, tx, e, key, cut, hold)
	case err != nil:
		return fmt.Errorf("notify: find the incident of a story: %w", err)
	case e.Rev < cur.rev:
		return nil
	}
	return s.updateAccess(ctx, tx, cur, e, cut)
}

func (s *Service) openAccess(ctx context.Context, tx *sql.Tx, e storyState, key, cut string, hold bool) error {
	w := storyWords(e, cut)
	first := e.First
	if cut != "" {
		earliest := ""
		for _, t := range e.Steps {
			if at := t.newsAt(); at > cut && (earliest == "" || at < earliest) {
				earliest = at
			}
		}
		if earliest != "" {
			first = earliest
		}
	}
	if hold {
		trs, err := loadTriggers(ctx, tx)
		if err != nil {
			return err
		}
		if off, _ := trs.holds(Notice{Kind: KindIncident, IncidentKind: string(IncidentAccess), Severity: w.severity}); off {
			hold = false
		}
	}
	id := store.NewID("in")
	if _, err := tx.ExecContext(ctx, `INSERT INTO notify_incident (id, kind, title, link, severity, what, action, first_seen, last_seen, dedupe_key, first_run, active_at, story) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, string(IncidentAccess), w.title, e.Link, string(w.severity), w.what, w.action, first, max(first, e.Last), key, boolInt(hold), store.FormatTS(s.now()), e.Story); err != nil {
		return fmt.Errorf("notify: save incident: %w", err)
	}
	if _, err := s.saveState(ctx, tx, id, e, w, cut); err != nil {
		return err
	}
	if e.Question != nil {
		if err := setQuestion(ctx, tx, id, e.Question); err != nil {
			return err
		}
	}
	if err := s.record(ctx, tx, systemUser, "notify.incident_open", clip(w.title, 400), string(IncidentAccess)); err != nil {
		return err
	}
	if !hold {
		if err := s.tellAccess(ctx, tx, id, id, cut != "", nil); err != nil {
			return err
		}
	}
	return s.announce(ctx, tx, events.Event{Name: "notify.incident.created", Data: map[string]string{"id": id, "kind": string(IncidentAccess), "severity": string(w.severity)}})
}

func setQuestion(ctx context.Context, tx *sql.Tx, id string, q *storyQuestion) error {
	var v any
	if q != nil {
		raw, err := json.Marshal(q)
		if err != nil {
			return fmt.Errorf("notify: encode a question: %w", err)
		}
		v = string(raw)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET question = ? WHERE id = ?`, v, id); err != nil {
		return fmt.Errorf("notify: save a question: %w", err)
	}
	return nil
}

func (s *Service) updateAccess(ctx context.Context, tx *sql.Tx, cur accessRow, e storyState, cut string) error {
	w := storyWords(e, cut)
	rose := w.severity.rank() > cur.severity.rank()
	if w.severity.rank() >= cur.severity.rank() {
		// after a no the incident keeps what it said to do: a state from before the answer still asks whether it was them
		if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET severity = ?, title = ?, what = ?, action = CASE WHEN answer = 'no' THEN action ELSE ? END, link = ?, account = ?, address = ? WHERE id = ?`,
			string(w.severity), w.title, w.what, w.action, e.Link, nullable(w.account), nullable(w.address), cur.id); err != nil {
			return fmt.Errorf("notify: update the incident of a story: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET last_seen = max(last_seen, ?), active_at = ? WHERE id = ?`, e.Last, store.FormatTS(s.now()), cur.id); err != nil {
		return fmt.Errorf("notify: update the incident of a story: %w", err)
	}
	added, err := s.saveState(ctx, tx, cur.id, e, w, cut)
	if err != nil {
		return err
	}
	// An answer is never written by an event; a question only while there is none.
	asked := false
	if !answered(cur.answer) {
		switch {
		case e.Question != nil:
			// what the AI noticed is asked by phone only when it is high enough to be told at all
			asked = cur.question == "" && (e.Question.Kind != askNoticed || w.severity.rank() >= High.rank())
			if err := setQuestion(ctx, tx, cur.id, e.Question); err != nil {
				return err
			}
		case cur.question != "" && e.Rev > cur.rev: // the story stopped asking
			if err := setQuestion(ctx, tx, cur.id, nil); err != nil {
				return err
			}
			if err := s.dropQuestion(ctx, tx, cur.id); err != nil {
				return err
			}
		}
	}
	title := w.title
	if rose {
		if err := s.backToNew(ctx, tx, cur.id, title, "raised to "+string(w.severity)); err != nil {
			return err
		}
	} else if slices.ContainsFunc(added, func(t storyStep) bool { return t.Tell }) {
		if err := s.backToNew(ctx, tx, cur.id, title, "a new step"); err != nil {
			return err
		}
	}
	if cur.firstRun {
		if (!rose || w.severity.rank() < High.rank()) && !asked {
			return nil // the summary tells it
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET first_run = 0, summary_id = NULL WHERE id = ?`, cur.id); err != nil {
			return fmt.Errorf("notify: release a held incident: %w", err)
		}
		return s.tellAccess(ctx, tx, cur.id, cur.id, cut != "", nil)
	}
	sev := cur.severity
	if rose {
		sev = w.severity
	}
	switch {
	case rose:
		// what still waits at a lower severity says less than this message
		if err := dropBelow(ctx, tx, cur.id, sev); err != nil {
			return err
		}
		return s.tellAccess(ctx, tx, cur.id, raisedNoticeID(cur.id, sev), cut != "", nil)
	case asked:
		return s.tellAccess(ctx, tx, cur.id, cur.id+"-more-question", cut != "", nil)
	}
	return s.tellSteps(ctx, tx, cur.id, sev, added, e.Rev)
}

// saveState adds the devices and steps of a state and keeps its counts and rev; it returns the steps the incident did not hold.
func (s *Service) saveState(ctx context.Context, tx *sql.Tx, id string, e storyState, w words, cut string) (added []storyStep, err error) {
	if _, err := addDevices(ctx, tx, id, e.Devices); err != nil {
		return nil, err
	}
	for _, t := range e.Steps {
		var known bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM notify_incident_step WHERE incident_id = ? AND key = ?)`, id, t.Key).Scan(&known); err != nil {
			return nil, fmt.Errorf("notify: read a step: %w", err)
		}
		if !known {
			added = append(added, t)
		}
		var told any // a step an earlier incident of the story already showed is not told again
		if cut != "" && t.newsAt() <= cut {
			told = cut
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_incident_step (incident_id, key, at, until, count, type, level, text, detail, account, address, source_id, source, line, line_at, activity, told_at, sent_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (incident_id, key) DO UPDATE SET at = excluded.at, until = excluded.until, count = max(count, excluded.count), type = excluded.type,
				level = excluded.level, text = excluded.text, detail = excluded.detail, account = excluded.account, address = excluded.address, source_id = excluded.source_id,
				source = excluded.source, line = excluded.line, line_at = excluded.line_at, activity = excluded.activity`,
			id, t.Key, t.At, nullable(t.Until), t.N, t.Type, t.Level, t.Text, nullable(t.Detail), nullable(t.Account), nullable(t.Address), nullable(t.SourceID), nullable(t.Source),
			nullable(t.Line), nullable(t.LineAt), nullable(t.Activity), told, told); err != nil {
			return nil, fmt.Errorf("notify: save a step: %w", err)
		}
	}
	// past maxSteps the least serious go first, the oldest of them first
	trim, err := tx.ExecContext(ctx, `DELETE FROM notify_incident_step WHERE incident_id = ?1 AND key IN (SELECT key FROM notify_incident_step WHERE incident_id = ?1
		ORDER BY CASE level WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 0 END DESC, at DESC, rowid DESC LIMIT -1 OFFSET ?2)`, id, maxSteps)
	if err != nil {
		return nil, fmt.Errorf("notify: trim the steps: %w", err)
	}
	trimmed, err := trim.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("notify: trim the steps: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET story_rev = ?1,
		account = ifnull(account, ?2), address = ifnull(address, ?3),
		more_devices = max(0, ?4 - (SELECT count(*) FROM notify_incident_device WHERE incident_id = ?6)),
		more_steps = max(more_steps + ?7, ?5 - (SELECT count(*) FROM notify_incident_step WHERE incident_id = ?6)),
		count = max(1, ?5, (SELECT count(*) FROM notify_incident_step WHERE incident_id = ?6))
		WHERE id = ?6`, e.Rev, nullable(w.account), nullable(w.address), len(e.Devices)+e.MoreDevices, len(e.Steps)+e.MoreSteps, id, trimmed); err != nil {
		return nil, fmt.Errorf("notify: update the incident of a story: %w", err)
	}
	return added, nil
}

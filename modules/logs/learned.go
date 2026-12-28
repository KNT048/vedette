package logs

// What the box learned about reading a device nobody wrote rules for (learn, logs_learned): what a person sees of it and what they
// decide. Which source is due, the lines a model labels and the rules derived from its labels are in learnrun.go, the device type the
// lines look like in learnlike.go, and lines are read by the rules in learnedread.go.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/learn"
)

// What waits for a person about a source, or is in use (Coverage.Learned, LearnedWaits.State).
const (
	LearnedNone  = "none"
	LearnedUsed  = "used"
	LearnedReady = "ready"
	LearnedLike  = "like"
)

// What a try to learn ended with (logs_learned.outcome).
const (
	LearnReady    = "ready"    // rules wait for a person
	LearnSame     = "same"     // only lines that are read already
	LearnNothing  = "nothing"  // no line about a sign-in
	LearnUnproven = "unproven" // there are some, but no rule was safe enough
	LearnNoLines  = "no_lines" // too few lines are stored
)

// What a person can decide (Service.DecideLearned).
const (
	LearnedDoUse     = "use"
	LearnedDoNotNow  = "not_now"
	LearnedDoStop    = "stop"
	LearnedDoNotLike = "not_like"
)

// LearnedRule is one kind of line the box learned to read, as a person sees it.
type LearnedRule struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	OK      bool            `json:"ok"`
	Lines   int             `json:"lines"`
	Example *LearnedExample `json:"example"`
	Others  []string        `json:"others"`
}

// LearnedExample is a stored line a rule reads, and what is read from it.
type LearnedExample struct {
	At      string `json:"at"`
	Text    string `json:"text"`
	Account string `json:"account"`
	From    string `json:"from"`
	Object  string `json:"object"`
}

// LearnedRules are rules that wait for a person.
type LearnedRules struct {
	At    string        `json:"at"`
	Rules []LearnedRule `json:"rules"`
}

// UsedRules are rules a person said to use.
type UsedRules struct {
	At    string        `json:"at"`
	By    string        `json:"by"`
	Rules []LearnedRule `json:"rules"`
}

// LearnTried is the last try.
type LearnTried struct {
	At      string `json:"at"`
	Outcome string `json:"outcome"`
	Lines   int    `json:"lines"`
}

// LearnedView is GET /logs/sources/{id}/learned.
type LearnedView struct {
	Learnable bool          `json:"learnable"`
	Like      *string       `json:"like"`
	Ready     *LearnedRules `json:"ready"`
	Used      *UsedRules    `json:"used"`
	Tried     *LearnTried   `json:"tried"`
}

// LearnedWaits is a source of which something waits for a person (GET /logs/learned).
type LearnedWaits struct {
	SourceID string  `json:"source_id"`
	Name     string  `json:"name"`
	State    string  `json:"state"`
	Kind     *string `json:"kind"`
}

// LabelPack are the lines of a source a model is to label.
type LabelPack struct {
	Source string // its name
	Kind   string
	Lines  []ReadLine
	Since  int // how many of the first lines came since the moment asked
}

// LineLabel is what a model says about one line of a pack: the texts as they stood in the line it was given.
type LineLabel struct {
	Ref                            string
	Type                           string // signin | signout | account_added
	OK                             bool
	Account, Address, Object, Says string
}

// Learnt is what came of labels.
type Learnt struct {
	Outcome string // Learn…
	Rules   int    // how many wait for a person
}

// Bounds of what is kept of one source.
const (
	maxUsedRules   = 60
	maxStoredRules = 200000 // bytes of the JSON of one set of rules (the column's own bound)
)

// learnedVersion is the version of the rules as they are stored. A build that reads a line in another way than the one that stored them
// raises it: rules of another version are not used, and the source is learned again (TestStoredRulesReadTheSameLines holds the reading).
const learnedVersion = 1

// storedRules is the JSON of logs_learned.used and ready. It holds field names and words of the device's sentences and a reference to a
// stored line, never a line (the example a rule was made from is left out) and never the name or the address of an event.
type storedRules struct {
	Version int          `json:"v"`
	Rules   []storedRule `json:"rules"`
	// Since is when the accepted sign-ins of the source were first read by rules in use, "" while none are.
	Since string `json:"since,omitempty"`
}

// storedRule is one rule with how many lines it read when it was derived and a reference to the newest of them.
type storedRule struct {
	ID    string     `json:"id"`
	Lines int        `json:"lines"`
	Ref   string     `json:"ref"`
	Rule  learn.Rule `json:"rule"`
}

// ruleID names a rule by what it reads: one that reads a little more or less is another, and stands beside it.
func ruleID(r learn.Rule) string {
	r.Example, r.Others = "", nil
	raw, err := json.Marshal(r)
	if err != nil { // strings, numbers and booleans always encode
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// encodeRules is the column for rules, "" for none; the oldest go until it fits.
func encodeRules(rules []storedRule, since string) (string, error) {
	for len(rules) > 0 {
		raw, err := json.Marshal(storedRules{Version: learnedVersion, Rules: rules, Since: since})
		if err != nil {
			return "", fmt.Errorf("logs: encoding learned rules: %w", err)
		}
		if len(raw) <= maxStoredRules {
			return string(raw), nil
		}
		rules = rules[1:]
	}
	return "", nil
}

// decodeRules is what a column holds; none for rules of a version this build does not know.
func decodeRules(column string) storedRules {
	var out storedRules
	if column == "" || json.Unmarshal([]byte(column), &out) != nil || out.Version != learnedVersion {
		return storedRules{}
	}
	return out
}

// readsAccepted says whether one of the rules reads accepted sign-ins.
func readsAccepted(rules []storedRule) bool {
	return slices.ContainsFunc(rules, func(r storedRule) bool { return r.Rule.OK })
}

// readingOf is the reading of stored rules.
func readingOf(rules []storedRule) *learn.Reading {
	out := &learn.Reading{Rules: make([]learn.Rule, len(rules))}
	for i, r := range rules {
		out.Rules[i] = r.Rule
	}
	return out
}

// learnedRow is one row of logs_learned.
type learnedRow struct {
	used, ready                     []storedRule
	stale                           bool   // used rules of another version are stored: not used
	taught                          string // storedRules.Since of used
	usedAt, usedBy, readyAt         string
	triedAt, outcome, like, notLike string
	decidedAt, lookedAt             string
	tries, lines                    int
}

// waits is what of a row waits for a person: LearnedLike, LearnedReady or "".
func (r learnedRow) waits() string {
	switch {
	case r.like != "" && r.like != r.notLike:
		return LearnedLike
	case len(r.ready) > 0:
		return LearnedReady
	}
	return ""
}

const learnedColumns = `source_id, used, COALESCE(used_at, ''), used_by, ready, COALESCE(ready_at, ''), COALESCE(tried_at, ''), COALESCE(decided_at, ''), tries,
	outcome, lines, like_kind, not_like, COALESCE(looked_at, '')`

func scanLearned(rows *sql.Rows) (map[string]learnedRow, error) {
	defer func() { _ = rows.Close() }()
	out := map[string]learnedRow{}
	for rows.Next() {
		var id, used, ready string
		var r learnedRow
		if err := rows.Scan(&id, &used, &r.usedAt, &r.usedBy, &ready, &r.readyAt, &r.triedAt, &r.decidedAt, &r.tries, &r.outcome, &r.lines, &r.like, &r.notLike,
			&r.lookedAt); err != nil {
			return nil, fmt.Errorf("logs: reading what was learned: %w", err)
		}
		inUse := decodeRules(used)
		r.used, r.taught, r.ready = inUse.Rules, inUse.Since, decodeRules(ready).Rules
		r.stale = used != "" && r.used == nil
		out[id] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("logs: reading what was learned: %w", err)
	}
	return out, nil
}

// learnedByID reads what was learned, by source.
func (s *Service) learnedByID(ctx context.Context) (map[string]learnedRow, error) {
	rows, err := s.cfg.Config.Reader().QueryContext(ctx, `SELECT `+learnedColumns+` FROM logs_learned`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading what was learned: %w", err)
	}
	return scanLearned(rows)
}

// learnedOf is the row of one source, the zero row when there is none; db is a reader or a transaction.
func learnedOf(ctx context.Context, db querier, source string) (learnedRow, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+learnedColumns+` FROM logs_learned WHERE source_id = ?`, source)
	if err != nil {
		return learnedRow{}, fmt.Errorf("logs: reading what was learned: %w", err)
	}
	got, err := scanLearned(rows)
	return got[source], err
}

// learnSource is a declared source and whether something can be learned of it: its kind has no reader and its lines are kept.
func (s *Service) learnSource(ctx context.Context, id string) (sourceRow, bool, error) {
	rows, err := s.loadSources(ctx)
	if err != nil {
		return sourceRow{}, false, err
	}
	i := slices.IndexFunc(rows, func(r sourceRow) bool { return r.ID == id })
	if i < 0 {
		return sourceRow{}, false, notFound()
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return sourceRow{}, false, err
	}
	return rows[i], s.sigs.Unwritten(rows[i].Kind) && pol[id].SaveLines, nil
}

// Learnable refuses a source nothing can be learned of: 404 not_found, 409 not_learnable (its kind has a reader, or it keeps no line).
func (s *Service) Learnable(ctx context.Context, source string) error {
	_, err := s.toLearn(ctx, source)
	return err
}

// toLearn is a source something can be learned of, else what Learnable says.
func (s *Service) toLearn(ctx context.Context, source string) (sourceRow, error) {
	src, ok, err := s.learnSource(ctx, source)
	if err == nil && !ok {
		err = apierr.New(409, "not_learnable", "Vedette has a reader for this device type, or keeps none of its lines.")
	}
	return src, err
}

// LearnedWaiting are the sources of which something waits for a person.
func (s *Service) LearnedWaiting(ctx context.Context) ([]LearnedWaits, error) {
	rows, err := s.loadSources(ctx)
	if err != nil {
		return nil, err
	}
	learned, err := s.learnedByID(ctx)
	if err != nil {
		return nil, err
	}
	out := []LearnedWaits{}
	for _, src := range rows {
		row := learned[src.ID]
		state := row.waits()
		if state == "" {
			continue
		}
		w := LearnedWaits{SourceID: src.ID, Name: src.Name, State: state}
		if state == LearnedLike {
			w.Kind = &row.like
		}
		out = append(out, w)
	}
	return out, nil
}

// Learned is what the box learned about a source.
func (s *Service) Learned(ctx context.Context, source string) (LearnedView, error) {
	_, learnable, err := s.learnSource(ctx, source)
	if err != nil {
		return LearnedView{}, err
	}
	row, err := learnedOf(ctx, s.cfg.Config.Reader(), source)
	if err != nil {
		return LearnedView{}, err
	}
	v := LearnedView{Learnable: learnable}
	if row.waits() == LearnedLike {
		v.Like = &row.like
	}
	if len(row.ready) > 0 {
		v.Ready = &LearnedRules{At: row.readyAt}
		if v.Ready.Rules, err = s.shownRules(ctx, row.ready, slices.Concat(row.ready, row.used)); err != nil {
			return LearnedView{}, err
		}
	}
	if len(row.used) > 0 {
		v.Used = &UsedRules{At: row.usedAt, By: row.usedBy}
		if v.Used.Rules, err = s.shownRules(ctx, row.used, row.used); err != nil {
			return LearnedView{}, err
		}
	}
	if row.triedAt != "" {
		v.Tried = &LearnTried{At: row.triedAt, Outcome: row.outcome, Lines: row.lines}
	}
	return v, nil
}

// shownRules are stored rules as a person sees them, each with the line it names while that is kept. What one of all reads is not said to be
// left out by another.
func (s *Service) shownRules(ctx context.Context, rules, all []storedRule) ([]LearnedRule, error) {
	out := make([]LearnedRule, len(rules))
	for i, r := range rules {
		others := slices.DeleteFunc(append([]string{}, r.Rule.Others...), func(pair string) bool {
			return slices.ContainsFunc(all, func(o storedRule) bool { return o.Rule.Asks(pair) })
		})
		out[i] = LearnedRule{ID: r.ID, Type: r.Rule.Type, OK: r.Rule.OK, Lines: r.Lines, Others: others}
		lines, err := s.storedLines(ctx, []string{r.Ref})
		if err != nil {
			return nil, err
		}
		if len(lines) == 0 {
			continue
		}
		e, by := readingOf(rules[i : i+1]).Read(lines[0].text)
		if by == nil {
			continue
		}
		out[i].Example = &LearnedExample{At: store.FormatTS(lines[0].at), Text: lines[0].text, Account: e.Account, From: addrText(e.From), Object: e.Object}
	}
	return out, nil
}

func nothingReady() error { return apierr.New(409, "nothing_ready", "Nothing waits for you here.") }

// DecideLearned is what a person decides about it; rules are the ids of the rules to use.
func (s *Service) DecideLearned(ctx context.Context, by, source, do string, rules []string) (LearnedView, error) {
	src, _, err := s.learnSource(ctx, source)
	if err != nil {
		return LearnedView{}, err
	}
	now := store.FormatTS(s.ts())
	err = s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		row, err := learnedOf(ctx, tx, source)
		if err != nil {
			return err
		}
		var action, detail string
		switch do {
		case LearnedDoUse:
			used, chosen, err := useRules(row, rules)
			if err != nil {
				return err
			}
			since := row.taught
			if since == "" && readsAccepted(used) {
				since = now
			}
			column, err := encodeRules(used, since)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE logs_learned SET used = ?1, used_at = ?2, used_by = ?3, ready = '', ready_at = NULL, tries = 1, decided_at = ?2 WHERE source_id = ?4`,
				column, now, by, source); err != nil {
				return fmt.Errorf("logs: using learned rules: %w", err)
			}
			action, detail = "logs.learned_use", strconv.Itoa(chosen)+" kinds of line, "+strconv.Itoa(len(used))+" in use"
		case LearnedDoNotNow:
			if len(row.ready) == 0 {
				return nothingReady()
			}
			if _, err := tx.ExecContext(ctx, `UPDATE logs_learned SET ready = '', ready_at = NULL, decided_at = ? WHERE source_id = ?`, now, source); err != nil {
				return fmt.Errorf("logs: dropping learned rules: %w", err)
			}
			action = "logs.learned_not_now"
		case LearnedDoStop:
			if len(row.used) == 0 && !row.stale {
				return nil // it is not in use: nothing changes
			}
			if _, err := tx.ExecContext(ctx, `UPDATE logs_learned SET used = '', used_at = NULL, used_by = '', decided_at = ? WHERE source_id = ?`, now, source); err != nil {
				return fmt.Errorf("logs: stopping learned rules: %w", err)
			}
			action = "logs.learned_stop"
		case LearnedDoNotLike:
			if row.waits() != LearnedLike {
				return nothingReady()
			}
			if _, err := tx.ExecContext(ctx, `UPDATE logs_learned SET not_like = like_kind, like_kind = '' WHERE source_id = ?`, source); err != nil {
				return fmt.Errorf("logs: noting what a device is not: %w", err)
			}
			action, detail = "logs.learned_not_like", row.like
		default:
			return apierr.New(400, "invalid", "That is not something to decide.")
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: by, Action: action, Target: src.Name, Detail: detail})
	})
	if err != nil {
		return LearnedView{}, err
	}
	s.forgetInUse()
	s.missed.forget(source)
	s.wakeStories()
	return s.Learned(ctx, source)
}

// useRules adds the chosen rules that wait to those in use: at most maxUsedRules, the oldest go.
func useRules(row learnedRow, ids []string) (used []storedRule, chosen int, err error) {
	if len(row.ready) == 0 {
		return nil, 0, nothingReady()
	}
	var add []storedRule
	for _, r := range row.ready {
		if slices.Contains(ids, r.ID) {
			add = append(add, r)
		}
	}
	unknown := slices.ContainsFunc(ids, func(id string) bool {
		return !slices.ContainsFunc(row.ready, func(r storedRule) bool { return r.ID == id })
	})
	if len(add) == 0 || unknown {
		return nil, 0, apierr.New(400, "bad_rules", "Choose what to use from what waits for you.")
	}
	used = slices.DeleteFunc(slices.Clone(row.used), func(r storedRule) bool { return slices.Contains(ids, r.ID) })
	used = append(used, add...)
	return used[max(0, len(used)-maxUsedRules):], len(add), nil
}

// errGone says that a source was deleted, or is of another type now, while something was learned of it.
var errGone = errors.New("logs: the source changed while it was learned")

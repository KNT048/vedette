package ai

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/ai/provider"
)

// The questions the box asks by itself (ai_asked, CONTRACT INV-4c). Every background AI call (actor "system") names the questions it
// asks: a kind (the asking job's own list), an item (the question's stable key, the caller's words) and a print (what the answer is
// read from: the caller's fingerprint of the input). A question is asked once per print. It is asked again only when its print
// changes (once per new print), when a person asks, when a stored answer is not the one the module holds (once), when its
// research stopped halfway (once, the missing layer only), or after a failure, under a backoff kept in the database:
//
//   - the gate claims the question before anything is sent (state asking), so a second caller, a restart or a crash cannot send it
//     twice; a claim older than askStale is a paid try that failed;
//   - an answer leaves the claim asking with its answer time: only the caller, once it kept the answer (AskDone), makes it kept, so an
//     answer the caller lost is never taken for one it holds;
//   - a call the box did not send (a budget, a share, the fuse, the box stopping) gives the claim back: it costs the question nothing;
//   - a provider that refused before any answer (unreachable, overloaded, a key it does not accept) gives the claim back and holds the
//     job (askHoldSteps, kept in ai_setting): it is the provider's state, not the question's; only a hold a 403 set whose message
//     names no account, key or project (a refusal a provider may send for the content, forbiddenOnly) is the questions' when the same
//     questions get such a 403 again by the first call after the step
//     (askHoldRec.Claim, Cause): a batch is asked again item by item at once, an item alone is a refusal of its request, so one
//     question can never hold the job for good;
//   - a provider that refused the request itself (a 4xx other than a key or rate problem: a schema or a parameter it does not take, its
//     content filter or moderation, whatever the status: provider.ErrContentRefused) cost nothing but would be refused the same way: it
//     waits askBackoff as a transient failure does and is final at askMaxTries, so a scheduler's next pass sends nothing; a new build
//     asks it once more (askNewBuild);
//   - a call that may have been paid and gave nothing usable counts a try: a deterministic failure (cut off, out of format, a hook on
//     the answer, the run limit, the model declined) is final for a one-question call and tried once more alone for a batch; a
//     transient one (a timeout, hooks that could not finish) waits askBackoff and is final at askMaxTries;
//   - a final question waits for a person, a new print, or a new AI profile for the job (an administrator changed the model: once);
//     one the provider refused or whose answer the box could not read also for a new build (once).
//
// A person's call skips the gate and is recorded the same way.

// AskKind is the job that asks a question by itself: a closed list (askKinds).
type AskKind string

// The kinds of questions the box asks by itself.
const (
	AskResearch     AskKind = "research"          // a CVE's release line (findings)
	AskSoftware     AskKind = "software-identity" // an installed program's catalogue product (findings)
	AskDeviceText   AskKind = "device-text"       // what a device says about itself (inventory)
	AskResponsePlan AskKind = "response-plan"     // a finding's response plan (response)
	AskFirstMatch   AskKind = "first-match"       // the NVD name and CVEs of a product line whose first match found none (findings)
)

var askKinds = []AskKind{AskResearch, AskSoftware, AskDeviceText, AskResponsePlan, AskFirstMatch}

// job is the AI job a kind's calls run as (its routed profile names a new model).
func (k AskKind) job() Job {
	switch k {
	case AskResearch:
		return JobResearchCVEs
	case AskResponsePlan:
		return JobResponsePlan
	}
	return JobExplainFinding
}

// Asked is one question: its kind, its stable key and the fingerprint of its input, as the caller writes them (kept hashed).
type Asked struct {
	Kind        AskKind
	Item, Print string
}

func (a Asked) item() string  { return HashContent("ask1\x1f" + string(a.Kind) + "\x1f" + a.Item) }
func (a Asked) print() string { return HashContent("ask1\x1f" + a.Print) }

// AskQuery is a question as a caller asks the gate about it: Have says the caller holds the answer stored for this print (a caller
// that keeps the print with its answer; true when it does not tell).
type AskQuery struct {
	Asked
	Have bool
}

// AskState is how a question stands for the gate.
type AskState struct {
	Known  bool      // the item has a row, for any print
	Due    bool      // the box may ask it now
	Kept   bool      // this print's answer is kept
	Alone  bool      // ask it in a call of its own: a batch it was in failed in a way one item may cause
	Final  bool      // the box does not ask it by itself: a person, a new print or a new AI profile
	Asking bool      // a call claimed it and is running now (Until: when an unsettled claim counts as failed)
	Resume string    // its research stopped halfway: the layer still to run
	Until  time.Time // held until then (zero when due or final)
	Fail   string    // the last failure's kind ("" when none)
	Mark   string    // the caller's change marker of its last refusal (AskMark)
}

// The limits of the ledger.
const (
	askStale    = 3 * time.Hour // a claim older than this is a call cut by a restart or lost on its way: a paid try that failed
	askMaxTries = 3             // paid transient tries before a question is final
	askPrints   = 4             // the newest prints kept per item: a print that flips back asks nothing
	askFreeWait = 24 * time.Hour
)

// askBackoff is the wait after the 1st and 2nd paid transient failure.
var askBackoff = []time.Duration{time.Hour, 6 * time.Hour, 24 * time.Hour}

// askHoldSteps is how long a job's background calls wait after its provider refused before any answer, step by step, cleared by the
// next answer: never more than a day.
var askHoldSteps = []time.Duration{15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}

// The failure kinds of ai_asked.fail.
const (
	failCutOff     = "cut_off"
	failBadFormat  = "bad_format"
	failHookAnswer = "hook_answer"
	failRunLimit   = "run_limit"
	failRefused    = "model_refused"
	failNotKept    = "not_kept"
	failTimeout    = "timeout"
	failHooksLate  = "hooks_late"
	failProvider   = "provider"
	failLost       = "lost"
	failHookAsk    = "hook_question"
	failRequest    = "request_refused"
	failRepeat     = "repeat_limit"
)

// AskFailDeterministic says a failure kind is a deterministic one: the same input fails the same way, so it is not asked again soon.
func AskFailDeterministic(f string) bool {
	return slices.Contains([]string{failCutOff, failBadFormat, failHookAnswer, failRunLimit, failRefused, failNotKept}, f)
}

// adminRearm runs in the write of an administrator's change to the jobs' providers (a profile saved: its key, model or address; the
// routing of a job): the change is what can end a provider's refusal of the request or of the account. For each of jobs it makes due
// once the failed questions the provider refused (request_refused, final ones too; their tries stay, so one more refusal is final
// again) and lifts the job's provider hold (askHoldSteps).
func adminRearm(ctx context.Context, tx *sql.Tx, jobs []Job, now time.Time) error {
	var kinds []any
	for _, k := range askKinds {
		if slices.Contains(jobs, k.job()) {
			kinds = append(kinds, string(k))
		}
	}
	ts := store.FormatTS(now.UTC())
	if len(kinds) > 0 {
		//nolint:gosec // G202: only "?" placeholders are joined; every value stays a bound parameter
		if _, err := tx.ExecContext(ctx, `UPDATE ai_asked SET next_at = ? WHERE state = 'failed' AND fail = ? AND (next_at IS NULL OR next_at > ?) AND kind IN (?`+
			strings.Repeat(", ?", len(kinds)-1)+`)`, append([]any{ts, failRequest, ts}, kinds...)...); err != nil {
			return fmt.Errorf("ai: mark the refused questions of the changed jobs: %w", err)
		}
	}
	holds, err := readHolds(ctx, tx)
	if err != nil {
		return err
	}
	lifted := false
	for _, j := range jobs {
		if _, ok := holds[string(j)]; ok {
			delete(holds, string(j))
			lifted = true
		}
	}
	if !lifted {
		return nil
	}
	return upsertSetting(ctx, tx, askHoldKey, holds, now, "system")
}

// askBuildKey keeps, in ai_setting, the build that last started (askNewBuild).
const askBuildKey = "ask_build"

// askNewBuild makes due once, on the first start of a new build, the failed questions a build can change: the provider refused the
// request (request_refused) or the box could not read the answer (bad_format). Their tries stay: one more failure is final or waits as
// before. Nothing happens on a restart of the same build or without a build.
func (s *Service) askNewBuild(ctx context.Context) error {
	if s.cfg.Build == "" {
		return nil
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		var raw string
		err := tx.QueryRowContext(ctx, `SELECT value FROM ai_setting WHERE key = ?`, askBuildKey).Scan(&raw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("ai: read the last build: %w", err)
		}
		var last string
		if raw != "" && json.Unmarshal([]byte(raw), &last) == nil && last == s.cfg.Build {
			return nil
		}
		now := store.FormatTS(s.cfg.Clock().UTC())
		if _, err := tx.ExecContext(ctx, `UPDATE ai_asked SET next_at = ? WHERE state = 'failed' AND fail IN (?, ?) AND (next_at IS NULL OR next_at > ?)`,
			now, failRequest, failBadFormat, now); err != nil {
			return fmt.Errorf("ai: mark the questions a new build asks again: %w", err)
		}
		return upsertSetting(ctx, tx, askBuildKey, s.cfg.Build, s.cfg.Clock().UTC(), "system")
	})
}

type askRow struct {
	kind, item, print, state, fail string
	tries                          int
	lost                           bool
	resume                         string
	nextAt                         *time.Time
	mark, profile, askedBy         string
	answeredAt                     *time.Time
	firstAt, lastAt                time.Time
	activity                       string
}

const askCols = `kind, item, print, state, fail, tries, lost, resume, next_at, mark, profile, asked_by, answered_at, first_at, last_at, ifnull(activity_id, '')`

func scanAsk(sc rowScanner) (askRow, error) {
	var r askRow
	var next, answered sql.NullString
	var first, last string
	if err := sc.Scan(&r.kind, &r.item, &r.print, &r.state, &r.fail, &r.tries, &r.lost, &r.resume, &next, &r.mark, &r.profile, &r.askedBy, &answered,
		&first, &last, &r.activity); err != nil {
		return r, err //nolint:wrapcheck // wrapped by the caller
	}
	r.firstAt, r.lastAt = parseAskTS(first), parseAskTS(last)
	if next.Valid {
		t := parseAskTS(next.String)
		r.nextAt = &t
	}
	if answered.Valid {
		t := parseAskTS(answered.String)
		r.answeredAt = &t
	}
	return r, nil
}

func parseAskTS(s string) time.Time {
	t, err := time.Parse("2006-01-02T15:04:05.000Z", s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func tsOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return store.FormatTS(*t)
}

type askQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// askRows reads every row of the items of kind, by item.
func askRows(ctx context.Context, q askQuerier, kind AskKind, items []string) (map[string][]askRow, error) {
	out := map[string][]askRow{}
	items = slices.Compact(slices.Sorted(slices.Values(items)))
	for chunk := range slices.Chunk(items, 400) {
		args := []any{string(kind)}
		for _, it := range chunk {
			args = append(args, it)
		}
		rows, err := q.QueryContext(ctx, `SELECT `+askCols+` FROM ai_asked WHERE kind = ? AND item IN (`+strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")+`)
			ORDER BY last_at DESC`, args...)
		if err != nil {
			return nil, fmt.Errorf("ai: read asked questions: %w", err)
		}
		for rows.Next() {
			r, err := scanAsk(rows)
			if err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("ai: read asked questions: %w", err)
			}
			out[r.item] = append(out[r.item], r)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("ai: read asked questions: %w", err)
		}
	}
	return out, nil
}

// stale turns a claim older than askStale into the paid transient failure it was (the row as the gate reads it; claim writes it).
func (r askRow) stale(now time.Time) askRow {
	if r.state != "asking" || now.Sub(r.lastAt) < askStale {
		return r
	}
	r.state, r.fail, r.tries = "failed", failLost, r.tries+1
	if r.answeredAt == nil {
		r.fail = failTimeout
	}
	r.nextAt = transientNext(r.lastAt.Add(askStale), r.tries)
	return r
}

// splitOut says a row is a batch's question split out after the provider refused the same batch again by the first call after a hold
// step (settle): a refused request due at the moment it was refused, which no other path writes (a refusal waits askBackoff; a
// profile save or a new build makes a row due long after its last call). It is asked alone, at once.
func (r askRow) splitOut() bool {
	return r.state == "failed" && r.fail == failRequest && r.nextAt != nil && r.nextAt.Equal(r.lastAt)
}

func transientNext(at time.Time, tries int) *time.Time {
	if tries >= askMaxTries {
		return nil
	}
	t := at.Add(askBackoff[min(tries, len(askBackoff))-1])
	return &t
}

// decide is the gate's word on row r (nil: no row for the print) for a caller that holds (have) the answer of the print or not, at now,
// with profile the job's routed profile now.
func decide(r *askRow, have bool, now time.Time, profile string) AskState {
	if r == nil {
		return AskState{Due: true}
	}
	x := r.stale(now)
	st := AskState{Known: true, Fail: x.fail, Mark: x.mark}
	switch x.state {
	case "asking":
		st.Asking, st.Until = true, x.lastAt.Add(askStale) // in flight
	case "kept":
		st.Kept = true
		switch {
		case x.resume != "":
			st.Due, st.Resume = true, x.resume
		case !have && !x.lost:
			st.Due = true // the module holds another print's answer (a person's undo flipped it back): asked once
		}
	case "failed":
		switch {
		case x.nextAt == nil && profile != "" && x.profile != "" && profile != x.profile:
			st.Due = true // an administrator routed another model to the job: once
		case x.nextAt == nil:
			st.Final = true
		case now.Before(*x.nextAt):
			st.Until = *x.nextAt
		default:
			st.Due = true
		}
		// a batch that failed in a way one item may cause is asked again item by item: a deterministic failure once, a hook's refusal
		// of the item's own text each time, so one item never holds the others back. A provider's refusal of the request is most often
		// the request's (its schema or parameters), the same for every item: the batch waits together, and only its last try is item by
		// item, so an item whose content the provider refuses (a content filter, a prompt over a limit) goes final alone. A batch the
		// provider refused as an account problem twice across a hold step is asked item by item at once (splitOut).
		st.Alone = AskFailDeterministic(x.fail) && x.nextAt != nil || x.fail == failHookAsk ||
			x.fail == failRequest && x.nextAt != nil && x.tries == askMaxTries-1 || x.splitOut()
	}
	return st
}

// currentProfile is the id of the profile the kind's job runs on now ("" when none).
func (s *Service) currentProfile(kind AskKind) string {
	p, ok := s.router.SlotProfile(kind.job(), false)
	if !ok {
		return ""
	}
	return p.ID
}

// AskStates is the gate's word on each question (read only): due, kept, held until, or final. The callers ask it before a background
// call and send only what is due.
func (s *Service) AskStates(ctx context.Context, qs []AskQuery) (map[Asked]AskState, error) {
	out := make(map[Asked]AskState, len(qs))
	by := map[AskKind][]AskQuery{}
	for _, q := range qs {
		if !slices.Contains(askKinds, q.Kind) {
			return nil, fmt.Errorf("ai: unknown question kind %q", q.Kind)
		}
		by[q.Kind] = append(by[q.Kind], q)
	}
	now := s.cfg.Clock().UTC()
	for kind, list := range by {
		items := make([]string, len(list))
		for i, q := range list {
			items[i] = q.item()
		}
		rows, err := askRows(ctx, s.cfg.DB.Reader(), kind, items)
		if err != nil {
			return nil, err
		}
		profile := s.currentProfile(kind)
		for _, q := range list {
			rs := rows[q.item()]
			i := slices.IndexFunc(rs, func(r askRow) bool { return r.print == q.print() })
			var r *askRow
			if i >= 0 {
				r = &rs[i]
			}
			st := decide(r, q.Have, now, profile)
			st.Known = len(rs) > 0
			out[q.Asked] = st
		}
	}
	return out, nil
}

// AskHeld is how each item of kind stands by its newest row, whatever the print (a scheduler that does not know the print yet, and the
// lists that say why the box leaves an item): only items with a row are in the map.
func (s *Service) AskHeld(ctx context.Context, kind AskKind, items []string) (map[string]AskState, error) {
	hashed := make(map[string]string, len(items))
	for _, it := range items {
		hashed[Asked{Kind: kind, Item: it}.item()] = it
	}
	rows, err := askRows(ctx, s.cfg.DB.Reader(), kind, slices.Collect(maps.Keys(hashed)))
	if err != nil {
		return nil, err
	}
	now, profile := s.cfg.Clock().UTC(), s.currentProfile(kind)
	out := map[string]AskState{}
	for h, rs := range rows {
		st := decide(&rs[0], true, now, profile)
		st.Known = true
		out[hashed[h]] = st
	}
	return out, nil
}

// AskAdopt records each question as answered for its print without asking: the caller holds an answer that stands for this input
// (a reading the box kept when the record or page changed in a way that does not touch it, or an answer from before the ledger). A
// print that has a row is left as it is.
func (s *Service) AskAdopt(ctx context.Context, as []Asked) error {
	if len(as) == 0 {
		return nil
	}
	now := store.FormatTS(s.cfg.Clock())
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, a := range as {
			if !slices.Contains(askKinds, a.Kind) {
				return fmt.Errorf("ai: unknown question kind %q", a.Kind)
			}
			res, err := tx.ExecContext(ctx, `INSERT INTO ai_asked (kind, item, print, state, asked_by, first_at, last_at, answered_at)
				VALUES (?, ?, ?, 'kept', 'system', ?, ?, ?) ON CONFLICT (kind, item, print) DO NOTHING`, string(a.Kind), a.item(), a.print(), now, now, now)
			if err != nil {
				return fmt.Errorf("ai: adopt a question: %w", err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				if err := pruneAsk(ctx, tx, a.Kind, a.item()); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// AskDone records that the caller kept the answers of the questions: an answered claim becomes kept (its tries start again). A
// question whose answer the caller did not keep is left alone: its claim goes stale and counts as a failed try.
func (s *Service) AskDone(ctx context.Context, as []Asked) error {
	if len(as) == 0 {
		return nil
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, a := range as {
			if _, err := tx.ExecContext(ctx, `UPDATE ai_asked SET state = 'kept', tries = 0, fail = '', next_at = NULL
				WHERE kind = ? AND item = ? AND print = ? AND state = 'asking' AND answered_at IS NOT NULL`, string(a.Kind), a.item(), a.print()); err != nil {
				return fmt.Errorf("ai: keep an answer: %w", err)
			}
		}
		return nil
	})
}

// AskDiscard records that the caller threw the answers away (its own checks refused them): a paid failure of the kind not_kept.
func (s *Service) AskDiscard(ctx context.Context, as []Asked) error {
	if len(as) == 0 {
		return nil
	}
	now := s.cfg.Clock().UTC()
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, a := range as {
			var tries int
			err := tx.QueryRowContext(ctx, `SELECT tries FROM ai_asked WHERE kind = ? AND item = ? AND print = ?`, string(a.Kind), a.item(), a.print()).Scan(&tries)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return fmt.Errorf("ai: discard an answer: %w", err)
			}
			next := deterministicNext(now, tries+1, len(as) > 1)
			if _, err := tx.ExecContext(ctx, `UPDATE ai_asked SET state = 'failed', fail = ?, tries = ?, next_at = ?, resume = '', last_at = ?
				WHERE kind = ? AND item = ? AND print = ?`, failNotKept, tries+1, tsOrNil(next), store.FormatTS(now), string(a.Kind), a.item(), a.print()); err != nil {
				return fmt.Errorf("ai: discard an answer: %w", err)
			}
		}
		return nil
	})
}

// AskMark keeps the caller's change marker on the newest row of each item (a scheduler's "seen with this input": a final question
// is not taken again until the marker changes).
func (s *Service) AskMark(ctx context.Context, kind AskKind, items []string, mark string) error {
	if len(items) == 0 {
		return nil
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, it := range items {
			if _, err := tx.ExecContext(ctx, `UPDATE ai_asked SET mark = ? WHERE kind = ? AND item = ? AND last_at = (SELECT max(last_at) FROM ai_asked
				WHERE kind = ? AND item = ?)`, clip64(mark), string(kind), Asked{Kind: kind, Item: it}.item(), string(kind), Asked{Kind: kind, Item: it}.item()); err != nil {
				return fmt.Errorf("ai: mark a question: %w", err)
			}
		}
		return nil
	})
}

// AskForget deletes the rows of items the caller no longer has (a text no device keeps): if it comes back, it is a new question.
func (s *Service) AskForget(ctx context.Context, kind AskKind, items []string) error {
	if len(items) == 0 {
		return nil
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		return forgetAsk(ctx, tx, kind, items)
	})
}

func forgetAsk(ctx context.Context, tx *sql.Tx, kind AskKind, items []string) error {
	for _, it := range items {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ai_asked WHERE kind = ? AND item = ?`, string(kind), Asked{Kind: kind, Item: it}.item()); err != nil {
			return fmt.Errorf("ai: forget a question: %w", err)
		}
	}
	return nil
}

// clip64 is s cut to the 64 bytes a mark or a profile id may take in ai_asked.
func clip64(s string) string {
	if len(s) <= 64 {
		return s
	}
	return s[:64]
}

func pruneAsk(ctx context.Context, tx *sql.Tx, kind AskKind, item string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM ai_asked WHERE kind = ? AND item = ? AND print NOT IN (SELECT print FROM ai_asked WHERE kind = ? AND item = ?
		ORDER BY last_at DESC LIMIT ?)`, string(kind), item, string(kind), item, askPrints); err != nil {
		return fmt.Errorf("ai: prune asked questions: %w", err)
	}
	return nil
}

func deterministicNext(now time.Time, tries int, batch bool) *time.Time {
	if batch && tries == 1 {
		t := now.Add(askFreeWait)
		return &t
	}
	return nil
}

// askClaim is the questions one call claimed, with each row as it was before (given back when the call sends nothing).
type askClaim struct {
	kind   AskKind
	as     []Asked
	prev   []*askRow
	person bool
	resume string // the layer the claimed research still has to run (one question only)
	done   bool
}

// print is the fingerprint of the claimed questions, whatever their order (askHoldRec.Claim).
func (cl *askClaim) print() string {
	keys := make([]string, len(cl.as))
	for i, a := range cl.as {
		keys[i] = string(a.Kind) + "\x1f" + a.item() + "\x1f" + a.print()
	}
	slices.Sort(keys)
	return HashContent(strings.Join(keys, "\x1e"))
}

// splitOut says the claim is one question split out of a batch the provider refused twice across a hold step (askRow.splitOut).
func (cl *askClaim) splitOut() bool {
	return len(cl.prev) == 1 && cl.prev[0] != nil && cl.prev[0].splitOut()
}

// errAlreadyAsked is the gate's refusal of a background call whose question is not due: nothing is sent and no row is written.
func errAlreadyAsked(msg string) error {
	return apierr.New(http.StatusConflict, "already_asked", msg)
}

// ErrAskHeld marks the refusal of a background call while its job's provider is held (askHoldSteps): the run stops until RetryAfter.
var ErrAskHeld = errors.New("ai: the job waits after its provider refused")

type askHeldError struct{ api *apierr.Error }

func (e askHeldError) Error() string   { return e.api.Error() }
func (e askHeldError) Unwrap() []error { return []error{e.api, ErrAskHeld} }

// askHoldRec is the job's provider hold as kept in ai_setting (key ask_hold). Claim is the print of the questions whose call set it
// (askClaim.print) and Cause why (askOutcome.cause): the same questions refused with a 403 again by the first call after a step that
// a 403 set are refused for themselves (settle). Any other cause holds the job, step after step, as the provider's state.
type askHoldRec struct {
	Until time.Time `json:"until"`
	Step  int       `json:"step"`
	Claim string    `json:"claim,omitempty"`
	Cause string    `json:"cause,omitempty"`
}

const askHoldKey = "ask_hold"

func readHolds(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (map[string]askHoldRec, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT value FROM ai_setting WHERE key = ?`, askHoldKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]askHoldRec{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ai: read the provider hold: %w", err)
	}
	out := map[string]askHoldRec{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return map[string]askHoldRec{}, nil //nolint:nilerr // a hold that cannot be read holds nothing
	}
	return out, nil
}

// HeldUntil is until when the background calls of job wait because its provider refused the last one before it answered
// (askHoldSteps); zero when they do not wait, or the hold cannot be read.
func (s *Service) HeldUntil(ctx context.Context, job Job) time.Time {
	holds, err := readHolds(ctx, s.cfg.DB.Reader())
	if err != nil {
		return time.Time{}
	}
	if h, ok := holds[string(job)]; ok && s.cfg.Clock().Before(h.Until) {
		return h.Until.UTC()
	}
	return time.Time{}
}

// claim is the gate: for a background call (person false) it refuses a call with a question that is not due (409 already_asked) or
// while the job's provider is held (429 rate_limited, ErrAskHeld), else it marks every question asking; a person's call claims
// whatever the state. One write: two callers never claim one question.
func (s *Service) claim(ctx context.Context, job Job, qs []AskQuery, person bool) (*askClaim, error) {
	if len(qs) == 0 {
		return nil, nil //nolint:nilnil // no question named: nothing claimed
	}
	kind := qs[0].Kind
	for _, q := range qs {
		if q.Kind != kind || !slices.Contains(askKinds, q.Kind) {
			return nil, fmt.Errorf("ai: run job: questions of kind %q in a %s call", q.Kind, job)
		}
	}
	now := s.cfg.Clock().UTC()
	profile := s.currentProfile(kind)
	cl := &askClaim{kind: kind, person: person}
	who := "system"
	if person {
		who = "person"
	}
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		cl.as, cl.prev = nil, nil
		if !person {
			holds, err := readHolds(ctx, tx)
			if err != nil {
				return err
			}
			if h, ok := holds[string(job)]; ok && now.Before(h.Until) {
				wait := int(h.Until.Sub(now).Seconds()) + 1
				return askHeldError{apierr.New(http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("The AI provider of %s refused the last background call before it answered, so the background calls of the job wait about %d minutes; a person's request still runs.",
					job.Name(), (wait+59)/60)).With("retry_after", wait)}
			}
		}
		items := make([]string, len(qs))
		for i, q := range qs {
			items[i] = q.item()
		}
		rows, err := askRows(ctx, tx, kind, items)
		if err != nil {
			return err
		}
		for _, q := range qs {
			var prev *askRow
			for _, r := range rows[q.item()] {
				if r.print == q.print() {
					prev = &r
					break
				}
			}
			st := decide(prev, q.Have, now, profile)
			if !person && !st.Due {
				return errAlreadyAsked(fmt.Sprintf("The background AI call of %s was not sent: it would ask a question the box already asked for the same input.", job.Name()))
			}
			lost := false
			resume := ""
			if prev != nil {
				x := prev.stale(now)
				lost = x.lost || (x.state == "kept" && x.resume == "" && !q.Have)
				resume = x.resume
				if person {
					resume = ""
				}
			}
			if len(qs) == 1 {
				cl.resume = resume
			}
			cl.as, cl.prev = append(cl.as, q.Asked), append(cl.prev, prev)
			tries, fail, mark := 0, "", ""
			first := store.FormatTS(now)
			if prev != nil {
				x := prev.stale(now)
				tries, fail, mark, first = x.tries, x.fail, x.mark, store.FormatTS(x.firstAt)
				if person {
					tries = 0
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO ai_asked (kind, item, print, state, fail, tries, lost, resume, next_at, mark, profile, asked_by, answered_at,
				first_at, last_at, activity_id) VALUES (?, ?, ?, 'asking', ?, ?, ?, ?, NULL, ?, ?, ?, NULL, ?, ?, NULL)
				ON CONFLICT (kind, item, print) DO UPDATE SET state = 'asking', fail = excluded.fail, tries = excluded.tries, lost = excluded.lost,
				resume = excluded.resume, next_at = NULL, profile = excluded.profile, asked_by = excluded.asked_by, answered_at = NULL, last_at = excluded.last_at`,
				string(kind), q.item(), q.print(), fail, tries, lost, resume, mark, clip64(profile), who, first, store.FormatTS(now)); err != nil {
				return fmt.Errorf("ai: claim a question: %w", err)
			}
			if prev == nil {
				if err := pruneAsk(ctx, tx, kind, q.item()); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // the gate's own errors, or wrapped above
	}
	return cl, nil
}

// askVerdict is what a call's outcome does to the questions it claimed.
type askVerdict int

const (
	askRelease  askVerdict = iota // nothing was sent, or the box's own state stopped it: the claim is given back
	askAnswered                   // a usable answer: waits for the caller's AskDone
	askHold                       // the provider refused before any answer: the claim is given back and the job is held
	askFree                       // the question itself was refused for free (a hook on the question, the provider's request refusal)
	askDeterministic
	askTransient
	askRepeat // the repeat limit: the rest of the day
)

type askOutcome struct {
	v        askVerdict
	fail     string
	profile  string
	activity string
	resume   string // askAnswered: the layer a research still has to run
	// cause is, for askHold, holdForbidden when every refusal was a 403 that names nothing of the account (forbiddenOnly): the one hold a
	// provider's refusal of the content can hide behind (a moderation the client does not know). Empty for any other cause.
	cause string
}

// holdForbidden is the cause of a hold set by HTTP 403 refusals only (askOutcome.cause, askHoldRec.Cause).
const holdForbidden = "forbidden"

// forbiddenOnly says every attempt that was sent ended, before any answer, in a 403 the client read as the key's (ErrAuth) whose message
// is the provider's own JSON error and names nothing of the account, the key, the project, a permission, the access or a place
// (provider.NamesAccount): a refusal that could be of the content. A network, server, rate, 401 or payment refusal, a 403 that names
// the account ("Your API key does not have permission ...", "Project ... does not have access to model ...", "... API ... is disabled")
// and a 403 page or text of a gateway or web filter in front of the provider (the box's address blocked) are the provider's state
// whatever the questions.
func forbiddenOnly(res CallResult) bool {
	sent := 0
	for _, a := range res.Attempts {
		if a.Skipped {
			continue
		}
		sent++
		var pe *provider.Error
		if !errors.As(a.Err, &pe) || !errors.Is(a.Err, provider.ErrAuth) || pe.Status != http.StatusForbidden || pe.Started || pe.NotJSON ||
			provider.NamesAccount(pe.Message) {
			return false
		}
	}
	return sent > 0
}

// providerRefusal says an attempt's error is a provider's refusal before any answer: nothing was produced, so nothing was paid.
func providerRefusal(err error) bool {
	return errors.Is(err, provider.ErrAuth) || errors.Is(err, provider.ErrRateLimited) || errors.Is(err, provider.ErrServer) ||
		errors.Is(err, provider.ErrNetwork) || errors.Is(err, provider.ErrNoWorkspace) || accountState(err)
}

// accountWords are the words of a provider's 4xx about the account or the key rather than the request: Anthropic's "Your credit balance
// is too low", Gemini's "API key not valid" (API_KEY_INVALID), OpenAI's insufficient_quota, a gateway's billing message.
var accountWords = []string{"credit balance", "credits", "billing", "quota", "payment", "api key", "api_key", "apikey"}

// accountState says a request refusal (a 4xx the client calls ErrRequest) is the state of the provider's account or model, not of the
// request: 402 Payment Required, 404 (the model was retired or renamed), or a message about credits, billing, quota or the API key. It
// holds the job as a key or rate problem does (askHold) and counts no try of the questions: an administrator fixes it on the profile.
func accountState(err error) bool {
	var pe *provider.Error
	if !errors.As(err, &pe) || !errors.Is(err, provider.ErrRequest) || provider.Started(err) || errors.Is(err, provider.ErrContentRefused) {
		return false // a content filter's refusal is the request's, even when its message names credits ("no credits were charged")
	}
	if pe.Status == http.StatusPaymentRequired || pe.Status == http.StatusNotFound {
		return true
	}
	m := strings.ToLower(pe.Message)
	return slices.ContainsFunc(accountWords, func(w string) bool { return strings.Contains(m, w) })
}

// callOutcome sorts a call that failed with err after the router returned res: whether a request reached the provider and could have
// been paid decides, never the error's code alone.
func callOutcome(err error, res CallResult) askOutcome {
	o := askOutcome{profile: lastSentProfile(res)}
	sent, paid, request := false, spentTokens(res) > 0, false
	for _, a := range res.Attempts {
		if a.Skipped {
			continue
		}
		sent = true
		switch {
		case errors.Is(a.Err, provider.ErrRequest) && !provider.Started(a.Err) && !accountState(a.Err):
			request = true
		case a.Err == nil || !providerRefusal(a.Err) || provider.Started(a.Err):
			// an answer, a timeout, a response that could not be read, the model's refusal, an answer cut mid-stream (a refusal's kind
			// after the provider began its answer): tokens may be spent
			paid = true
		}
	}
	switch {
	case errors.Is(err, ErrRunLimit):
		o.v, o.fail = askDeterministic, failRunLimit
	case !sent && !paid:
		o.v = askRelease
	case errors.Is(err, errAskDeadline):
		o.v, o.fail = askTransient, failTimeout
	case errors.Is(err, ErrBadOutput):
		o.v, o.fail = askDeterministic, failBadFormat
	case (errors.Is(err, ErrBudgetHeld) || errors.Is(err, ErrCapped)) && !paid:
		o.v = askRelease // the budget stopped it before anything was paid: the box's state, not the question's
	case paid && slices.ContainsFunc(res.Attempts, func(a Attempt) bool { return !a.Skipped && a.Refused() }):
		o.v, o.fail = askDeterministic, failRefused
	case paid:
		o.v, o.fail = askTransient, failProvider
	case request:
		o.v, o.fail = askFree, failRequest
	default:
		o.v = askHold
		if forbiddenOnly(res) {
			o.cause = holdForbidden
		}
	}
	return o
}

func lastSentProfile(res CallResult) string {
	if res.ProfileID != "" {
		return res.ProfileID
	}
	for i := len(res.Attempts) - 1; i >= 0; i-- {
		if !res.Attempts[i].Skipped {
			return res.Attempts[i].ProfileID
		}
	}
	return ""
}

// settle writes the outcome of a claimed call (in tx when given, else in its own write).
func (s *Service) settle(ctx context.Context, tx *sql.Tx, cl *askClaim, job Job, o askOutcome) error {
	if cl == nil || cl.done {
		return nil
	}
	now := s.cfg.Clock().UTC()
	write := func(tx *sql.Tx) error {
		split := false // the batch is asked again item by item at once, no try counted
		if o.v == askHold || o.v == askAnswered {
			holds, err := readHolds(ctx, tx)
			if err != nil {
				return err
			}
			h, had := holds[string(job)]
			// A 403 that comes back for the same questions on the first call after a hold step a 403 set, or for a question split out
			// of such a batch, is the questions' own (a refusal of their content the provider answers with 403 and words in no way
			// the client knows): it does not hold the job again, or the same question would be sent first after every step and the
			// job's background calls would stop for good. A batch is split, an item alone is a refused request (the request ladder).
			// Every other hold (unreachable, a server error, a rate limit, 401, payment, account words at any status, a 403 that names
			// the account, the key or the project, a gateway's 403 page) is the provider's state and holds the job step after step
			// whatever the questions: none of them ever makes a question fail.
			if o.v == askHold && o.cause == holdForbidden && (cl.splitOut() ||
				had && h.Cause == holdForbidden && h.Claim != "" && h.Claim == cl.print() && !now.Before(h.Until)) {
				o.v, o.fail, split = askFree, failRequest, len(cl.as) > 1
			}
			switch {
			case o.v == askHold:
				h.Until, h.Step, h.Claim, h.Cause = now.Add(askHoldSteps[min(h.Step, len(askHoldSteps)-1)]), min(h.Step+1, len(askHoldSteps)), cl.print(), o.cause
				holds[string(job)] = h
			case o.v == askAnswered && had:
				delete(holds, string(job))
			}
			if o.v == askHold || o.v == askAnswered && had {
				if err := upsertSetting(ctx, tx, askHoldKey, holds, now, "system"); err != nil {
					return err
				}
			}
		}
		for i, a := range cl.as {
			key := []any{string(a.Kind), a.item(), a.print()}
			prev := cl.prev[i]
			var err error
			switch o.v {
			case askRelease, askHold:
				if prev == nil {
					_, err = tx.ExecContext(ctx, `DELETE FROM ai_asked WHERE kind = ? AND item = ? AND print = ?`, key...)
				} else {
					_, err = tx.ExecContext(ctx, `UPDATE ai_asked SET state = ?, fail = ?, tries = ?, lost = ?, resume = ?, next_at = ?, profile = ?, asked_by = ?,
						answered_at = ?, last_at = ? WHERE kind = ? AND item = ? AND print = ?`, append([]any{prev.state, prev.fail, prev.tries, prev.lost, prev.resume,
						tsOrNil(prev.nextAt), prev.profile, prev.askedBy, tsOrNil(prev.answeredAt), store.FormatTS(prev.lastAt)}, key...)...)
				}
			case askAnswered:
				_, err = tx.ExecContext(ctx, `UPDATE ai_asked SET answered_at = ?, activity_id = nullif(?, ''), profile = ?, resume = ?, fail = '', next_at = NULL, last_at = ?
					WHERE kind = ? AND item = ? AND print = ?`, append([]any{store.FormatTS(now), o.activity, clip64(o.profile), o.resume, store.FormatTS(now)}, key...)...)
			default:
				var tries int
				if err := tx.QueryRowContext(ctx, `SELECT tries FROM ai_asked WHERE kind = ? AND item = ? AND print = ?`, key...).Scan(&tries); err != nil {
					return fmt.Errorf("ai: settle a question: %w", err)
				}
				var next *time.Time
				switch o.v {
				case askFree:
					if split { // due at once, alone (askRow.splitOut: next_at is last_at)
						t := now
						next = &t
						break
					}
					if o.fail == failRequest { // the provider refused the request: the same request is refused again, so it waits
						tries++
						next = transientNext(now, tries)
						break
					}
					// a hook stopped the question (free): a batch's items are asked again alone at once, an item alone a day later
					t := now.Add(askFreeWait)
					if len(cl.as) > 1 {
						t = now
					}
					next = &t
				case askRepeat:
					t := s.nextDay(now)
					next = &t
				case askDeterministic:
					tries++
					next = deterministicNext(now, tries, len(cl.as) > 1)
				case askTransient:
					tries++
					next = transientNext(now, tries)
				}
				_, err = tx.ExecContext(ctx, `UPDATE ai_asked SET state = 'failed', fail = ?, tries = ?, next_at = ?, resume = '', profile = CASE WHEN ? = '' THEN profile ELSE ? END,
					activity_id = coalesce(nullif(?, ''), activity_id), last_at = ? WHERE kind = ? AND item = ? AND print = ?`,
					append([]any{o.fail, tries, tsOrNil(next), o.profile, clip64(o.profile), o.activity, store.FormatTS(now)}, key...)...)
			}
			if err != nil {
				return fmt.Errorf("ai: settle a question: %w", err)
			}
		}
		return nil
	}
	var err error
	if tx != nil {
		err = write(tx)
	} else {
		wctx, cancel := detached(ctx)
		defer cancel()
		err = s.cfg.DB.Write(wctx, write)
	}
	if err == nil {
		cl.done = true
	}
	return err
}

// nextDay is the start of the next day in the box time zone.
func (s *Service) nextDay(now time.Time) time.Time {
	l := now.In(s.loc)
	return time.Date(l.Year(), l.Month(), l.Day()+1, 0, 0, 0, 0, s.loc).UTC()
}

// askTally collects, for a research run of several RunJob layers, what its calls did: the research settles its question once.
type askTally struct {
	mu   sync.Mutex
	last *askOutcome // the last failed call's outcome
	paid bool        // a call could have been paid
	prof string
}

type askTallyKey struct{}

func withAskTally(ctx context.Context, t *askTally) context.Context {
	return context.WithValue(ctx, askTallyKey{}, t)
}

func askTallyOf(ctx context.Context) *askTally {
	t, _ := ctx.Value(askTallyKey{}).(*askTally)
	return t
}

func (t *askTally) note(o askOutcome, answered bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if o.profile != "" {
		t.prof = o.profile
	}
	if answered {
		t.paid = true
		return
	}
	if o.v == askDeterministic || o.v == askTransient {
		t.paid = true
	}
	t.last = &o
}

// research is the outcome of a whole research from its calls: the last failure, a failure that cost nothing when an earlier layer
// was paid counted as transient (the research was paid and gave nothing).
func (t *askTally) research() askOutcome {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.last == nil {
		if t.paid {
			return askOutcome{v: askTransient, fail: failProvider, profile: t.prof}
		}
		return askOutcome{v: askRelease}
	}
	o := *t.last
	if t.paid && (o.v == askRelease || o.v == askHold || o.v == askFree) {
		o.v, o.fail = askTransient, cmpStr(o.fail, failProvider)
	}
	return o
}

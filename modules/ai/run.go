package ai

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/chain/chainhead"
	"github.com/knt048/vedette/core/conn/read"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/ai/provider"
)

// ErrBadOutput means the model answered, but not in the format the job asked for (POST-5 status schema_error). The answer is not shown
// and not stored; the call is still logged with its tokens.
var ErrBadOutput = errors.New("ai: the answer does not match the expected format")

// JobSpec describes one call of a job. The caller supplies the job's own instructions and its data; RunJob adds everything that
// belongs to every call: the built-in rules, the before and after hooks, the fenced untrusted data, routing with fallback, the
// token meter, and the activity row.
type JobSpec struct {
	Job   Job
	Actor string      // email of the person who asked, "system" for a scheduled job
	Task  Instruction // the job's instructions (skill prompt): a constant of the job
	// Question is what is asked, and Data the untrusted text that goes with it (feed items, device data, log lines): Data is the
	// only way untrusted text reaches the prompt, between the per-call markers (INV-21).
	Question Instruction
	Data     []DataBlock
	// aboutLogs: the question may be about who did what in the log lines, so the names in it are not masked (HookRunner.runQuestion).
	aboutLogs bool
	// KnowledgeQuery is the text the documents of the knowledge base are searched with (S-AI-7); "" = the question and the data.
	KnowledgeQuery string
	knowledge      *knowCall // the passages a caller retrieved already; nil = RunJob retrieves
	// tools is the read-tool loop of a job that lets the model read the box (ask-my-data); nil = one call, no tools.
	tools *toolSession
	// call replaces the router's one call with the caller's own conversation (the research of a CVE: provider-side web tools or the
	// box's page fetch tool, research.go). Each request it sends goes through the router (privacy rule, caps, meter); it returns the
	// last response with the usage of every turn, its Text the answer to check. The prompt has a fence for tool results.
	call func(ctx context.Context, hooks *HookRunner, prompt Prompt, req provider.Request) (CallResult, error)
	// callTools, with call, says which tools the conversation offered and used, for the activity row (INV-17).
	callTools func() []ActivityTool
	// publicOnly is a call on public text only that runs under a job carrying internal data (a check of possible findings runs as
	// explain-finding): it gets neither the memory nor knowledge documents, like the public jobs.
	publicOnly bool
	// countTag marks every activity row of the call, answered or failed, by starting its summary with it, so a daily number of calls
	// (AutoReadState) counts each call that reached the provider; "" for a call no daily number counts.
	countTag string
	// AnswerWhenBlocked makes an answer that an after_ai hook stops a result (JobResult.Blocked, text = the hook's message) instead of
	// a 409; the row of the call still says blocked_by_hook.
	AnswerWhenBlocked bool
	Schema            *provider.Schema
	MaxTokens         int
	Summary           string // what the activity row says on success; no secrets, no customer data
	// Check validates the answer before anything is stored; an error is ErrBadOutput.
	Check func(text string) error
	// Store runs in the same transaction as the activity row, so a result and its record commit together.
	Store func(ctx context.Context, tx *sql.Tx, r JobResult) error
	// Ask names the questions the call asks (asked.go): required for a background call (Actor "system"), which is refused when one of
	// them is not due; a person's call with Ask is recorded the same way. The caller keeps the answer and then calls AskDone.
	Ask []AskQuery
	// askInner marks a call that is one layer of a research: the research claims and settles its question, the call reports to it.
	askInner bool
	// Answer is the one tool the job answers with, instead of text: the arguments of its call are what Check and Store get. With lookups
	// (tools) a call it refuses, or an answer in words, is sent back once; without lookups, or on a model that takes no tools, it is one
	// request with Answer.Schema as structured output. Not with Schema.
	Answer *AnswerTool
	// LogRun marks a run of the AI watch or the AI check (and of the test of their model). ai_log_run is its ledger, so a background one
	// names no question (Ask); it stops at its share of the month, not where other scheduled work does; it carries no knowledge document
	// and little memory; and a model that did not read the whole prompt fails it (ErrPromptCut).
	LogRun bool
	// noRepeat: the test of a model sends the same input on purpose. fullRead: the case of full size, judged strictly on what the
	// model reports to have read.
	noRepeat, fullRead bool
}

// AnswerTool is the tool a job answers with.
type AnswerTool struct {
	Name        string          // letters, digits and underscores, 64 at most
	Description string          // a constant of the job
	Schema      json.RawMessage // every property required, additionalProperties false; the job's Check enforces it
	MaxBytes    int             // of the arguments of one call; 0: answerMaxArgs
}

// JobResult is the answer of one call.
type JobResult struct {
	Text       string
	Model      string
	Profile    string
	TokensIn   int
	TokensOut  int
	Fallback   bool
	ActivityID string
	// Hits are the hooks that acted on the answer (after_ai); Blocked is set when one stopped it (AnswerWhenBlocked).
	Hits    []HookHit
	Blocked bool
	// Documents are the file names of the knowledge documents whose pieces went with the call (S-AI-7), for the answer's sources.
	Documents []string
	// ProfileID is the id of the profile that answered, the fallback when it did.
	ProfileID string
	// Charged is the tokens of the call as the budget counts them: cached input one tenth.
	Charged int
	// Withheld is the number of lines of the logs an administrator's hook kept from the model.
	Withheld int
	// NoTools: the model takes no tools, so it answered from what it was sent alone and could not look further.
	NoTools bool
}

func apiUnavailable(msg string) error { return apierr.New(http.StatusConflict, "ai_unavailable", msg) }

// The errors of a call that was made, or stopped by a rule, each with its own code so neither the API nor the page calls them "not set
// up" (ai_unavailable, which stays for: module off, no profile, none assigned, the privacy rule, a skill turned off).
func apiBlocked(msg string) error   { return apierr.New(http.StatusConflict, "blocked_by_hook", msg) }
func apiCutOff(msg string) error    { return apierr.New(http.StatusBadGateway, "ai_cut_off", msg) }
func apiBadFormat(msg string) error { return apierr.New(http.StatusBadGateway, "ai_bad_format", msg) }
func apiTimeout(msg string) error   { return apierr.New(http.StatusGatewayTimeout, "ai_timeout", msg) }

// apiHooksLate is the block of a call whose hooks could not finish in time: they decided nothing, so the same call may pass later
// (retry_after says when to try again; a hook's decision carries none, and a background run holds such items for an hour, not a day).
func apiHooksLate(msg string) error {
	return apierr.New(http.StatusConflict, "blocked_by_hook", msg).With("retry_after", hooksLateRetry)
}

// hooksLateRetry is the seconds after which a call whose hooks ran out of time is worth trying again.
const hooksLateRetry = 60

// hooksHint ends every message about a hook: what the person can do, and who can change the hook.
const hooksHint = " Rephrase and try again; an administrator can adjust the hooks in Settings, AI, Hooks."

// unavailable says why no profile can run the job, in the words of the mock (INV-3: never a silent switch to cloud).
func (s *Service) unavailable(job Job, reasons []string) error {
	var lost []string
	for _, r := range reasons {
		if name, ok := strings.CutSuffix(r, ": "+keyLostReason); ok {
			lost = append(lost, fmt.Sprintf("%q", name))
		}
	}
	if len(lost) > 0 {
		// #847: the profile meant for the job cannot be called with the key it was saved with; never a silent switch, never a send.
		return apierr.New(http.StatusConflict, read.CodeSecretLost, fmt.Sprintf("The saved API key of the AI model %s was not restored (the backup was restored without its decryption key, or the box key changed), so %s did not run and nothing was sent. An administrator opens Settings, AI, presses Edit on the profile and enters the key again.", strings.Join(lost, " and "), job.Name()))
	}
	sn := s.snap.Load()
	usable := false
	for _, p := range sn.profiles {
		usable = usable || p.Usable()
	}
	switch {
	case !usable:
		return apiUnavailable("No AI model is set up. An administrator adds one in Settings, AI.")
	case len(reasons) == 0:
		return apiUnavailable(fmt.Sprintf("No AI model is assigned to %s. Assign one in Settings, AI.", job.Name()))
	}
	for _, r := range reasons {
		if strings.Contains(r, "privacy rule") {
			return apiUnavailable(fmt.Sprintf("This job sends internal data, but the privacy rule only allows internal AI models for it. Assign an internal model for %s or switch the rule off in Settings, AI.", job.Name()))
		}
	}
	return apiUnavailable(fmt.Sprintf("No AI model could answer %s (%s). Check the AI models in Settings, AI, or add a fallback.", job.Name(), strings.Join(reasons, "; ")))
}

// Ready reports why a job cannot run now: nil when its skill is on and a profile is assigned, usable and allowed for it.
func (s *Service) Ready(job Job) error {
	if err := s.skillOff(job); err != nil {
		return err
	}
	cands, reasons := s.router.Candidates(job)
	if len(cands) > 0 {
		return nil
	}
	return s.unavailable(job, reasons)
}

// attemptReasons lists, per profile tried, why it did not answer. A provider error is named by its kind only: its own text is
// not shown to the person who asked.
func attemptReasons(res CallResult, ue *UnavailableError) []string {
	var out []string
	for _, a := range res.Attempts {
		var pe *provider.Error
		switch {
		case errors.As(a.Err, &pe):
			r := a.Profile + ": " + pe.Kind.Error()
			if pe.Status != 0 { // the status is the box's own reading of the answer, never the provider's words
				r += fmt.Sprintf(" (HTTP %d)", pe.Status)
			}
			out = append(out, r)
		case a.Err != nil:
			out = append(out, a.Profile+": "+a.Err.Error())
		}
	}
	if len(out) == 0 && ue != nil {
		out = ue.Reasons
	}
	return out
}

// appendActivity adds one row to ai_activity inside tx and moves the chain head (INV-17, INV-18). The caller holds the write
// transaction, which serialises the chain.
func (s *Service) appendActivity(ctx context.Context, tx *sql.Tx, e ActivityEntry) (ActivityEntry, error) {
	prev := Genesis
	err := tx.QueryRowContext(ctx, `SELECT hash FROM ai_activity ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	// No row means a new log. A prune never removes the newest row (chainhead.Prune), so the table is not empty after one.
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ActivityEntry{}, fmt.Errorf("ai: read activity head: %w", err)
	}
	now := s.cfg.Clock()
	e.ID, e.TS = store.NewID("act"), FormatTS(now)
	if e.countTag != "" && !strings.HasPrefix(e.Summary, e.countTag) {
		e.Summary = e.countTag + ": " + e.Summary
	}
	e.Summary = clipRunes(e.Summary, 600)
	sealed, err := Seal(prev, e)
	if err != nil {
		return ActivityEntry{}, err
	}
	hooks, _ := json.Marshal(sealed.Hooks)
	tools, _ := json.Marshal(sealed.Tools)
	var links any
	if len(sealed.Links) > 0 {
		b, _ := json.Marshal(sealed.Links)
		links = string(b)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ai_activity (id, ts, job, profile, profile_id, outcome, stop, retried, tokens_cached, model, trigger, hooks, tools, input_hash, output_hash, summary, tokens_in, tokens_out, result, links, prev_hash, hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sealed.ID, sealed.TS, sealed.Job, sealed.Profile, nullable(e.ProfileID), nullable(e.Outcome), nullable(e.Stop), e.Retried, e.TokensCached, sealed.Model, sealed.Trigger, string(hooks), string(tools), sealed.InputHash, sealed.OutputHash, sealed.Summary,
		sealed.TokensIn, sealed.TokensOut, string(sealed.Result), links, sealed.PrevHash, sealed.Hash); err != nil {
		return ActivityEntry{}, fmt.Errorf("ai: write activity: %w", err)
	}
	if err := chainhead.Advance(ctx, tx, "ai_activity", sealed.Hash, now); err != nil {
		return ActivityEntry{}, err
	}
	return sealed, nil
}

// record writes the activity row of a call that produced no stored result (blocked, capped, failed).
func (s *Service) record(ctx context.Context, e ActivityEntry) error {
	ctx, cancel := detached(ctx)
	defer cancel()
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := s.appendActivity(ctx, tx, e)
		return err
	})
}

// writeTimeout bounds a write that must happen even though the request that caused it is gone.
const writeTimeout = 10 * time.Second

// detached returns a context that outlives the request but not by long. Once the request has reached the provider, the device
// data has left the box and the tokens are spent, so the activity row (INV-17) is written whether or not anybody still waits.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(store.Detach(ctx), writeTimeout)
}

// guard runs the before_ai hooks on the question and on every data block, separately, so a mask never touches the markers around
// them; a block of public text the box fetched itself (DataBlock.public) goes through the customer's own hooks only, the question through
// all of them, but for the names in one that may be about the logs (runQuestion). A block of log lines is read line by line (checkLines): a line a hook stops is left out and counted in withheld,
// never a stop. Any other block, hold or failed run stops the call (fail closed): nothing is sent. stop says which part was stopped (the question,
// or the data from a named source) and why; matched is set when a hook matched it (a rephrase or a change of the hook helps), not
// when the hooks could not run; late when they could not finish in time (they decided nothing: the same call may pass later).
func (s *Service) guard(ctx context.Context, hooks *HookRunner, spec JobSpec) (question Instruction, data []DataBlock, names []string, withheld int, stop string, matched, late bool) {
	// The same deadline as the after_ai pass, for the whole pass: a hook that cannot finish is a block (fail closed).
	ctx, cancel := context.WithTimeout(ctx, s.hookTimeout())
	defer cancel()
	run := func(text, where string, check func(context.Context, string) (HookResult, error)) (string, bool) {
		r, err := check(ctx, text)
		if errors.Is(err, ErrHookInputTooLarge) {
			stop = "The text of " + where + " is too long to check against the hooks, so it was not sent."
			return "", false
		}
		if err != nil {
			stop, late = "The text of "+where+" could not be checked against the hooks in time, so it was not sent. Try again.", true
			return "", false
		}
		names = append(names, r.Names()...)
		if r.Outcome == OutcomeBlocked || r.Outcome == OutcomeHeld {
			stop, matched = "a hook stopped "+where+". "+r.Text, true
			return "", false
		}
		return r.Text, true
	}
	all := func(ctx context.Context, text string) (HookResult, error) { return hooks.Run(ctx, BeforeAI, text) }
	q, ok := run(string(spec.Question), "the question", func(ctx context.Context, text string) (HookResult, error) {
		return hooks.runQuestion(ctx, text, spec.aboutLogs)
	})
	if !ok {
		return "", nil, dedupe(names), 0, stop, matched, late
	}
	for _, d := range spec.Data {
		d.Text = cleanUntrusted(d.Text) // a block a caller changed after Untrusted is checked in the form it is sent
		if d.Kind == SourceLogLines {
			c, err := hooks.checkLines(ctx, d.Text, s.cfg.MaskLine)
			if err != nil {
				return "", nil, dedupe(names), 0, "The log lines sent with it could not be checked against the hooks in time, so it was not sent. Try again.", false, true
			}
			for _, h := range c.Hits {
				names = append(names, h.Name)
			}
			d.Text, withheld = c.Text, withheld+c.Withheld
			if spec.tools != nil {
				spec.tools.seen.show(d.Text) // the lines of a pack have their numbers in the same list as those of the lookups
			}
			data = append(data, d)
			continue
		}
		check := all
		if d.public { // text the box fetched itself from a public source: the customer's own hooks only (DataBlock.public)
			check = hooks.runPublic
		}
		t, ok := run(d.Text, fmt.Sprintf("the data sent with it (%s)", clipRunes(cleanLine(d.Source, 80), 80)), check)
		if !ok {
			return "", nil, dedupe(names), 0, stop, matched, late
		}
		d.Text = t
		data = append(data, d)
	}
	return maskedInstruction(q), data, dedupe(names), withheld, "", false, false
}

func dedupe(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, n := range in {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// RunJob runs one job call (S-AI-2, S-AI-6): hooks, prompt, routing, meter, hooks again on the answer, the format check, and one
// activity row for the call, written with the result in one transaction. Errors that a person should see are *apierr.Error:
// 409 ai_unavailable (also when a hook stopped the request or the answer was not usable) and 429 budget_reached (this month's budget,
// or a scheduled job past where its automatic work stops) or rate_limited (the runaway fuse, or calls in flight holding the rest of the budget).
func (s *Service) RunJob(ctx context.Context, spec JobSpec) (out JobResult, err error) {
	a := spec.Answer
	if !spec.Job.Valid() || spec.Actor == "" || spec.MaxTokens <= 0 || a != nil && (spec.Schema != nil || a.Name == "" || !json.Valid(a.Schema)) {
		return JobResult{}, fmt.Errorf("ai: run job: invalid spec")
	}
	if spec.Actor == "system" && len(spec.Ask) == 0 && !spec.askInner && !spec.LogRun {
		return JobResult{}, fmt.Errorf("ai: run job: a background %s call must name the questions it asks", spec.Job)
	}
	if spec.tools != nil && len(jobPowers[spec.Job].classes) == 0 && spec.Answer == nil {
		return JobResult{}, fmt.Errorf("ai: run job: %s may not use tools", spec.Job)
	}
	if err := s.Ready(spec.Job); err != nil {
		return JobResult{}, err // nothing was attempted: no activity row
	}
	if spec.Actor == "system" {
		pause := s.scheduledPause
		if spec.LogRun {
			pause = s.logPause
		}
		if err := pause(ctx, spec.Job); err != nil {
			return JobResult{}, err // a scheduled job past its share of the budget: nothing attempted, no row
		}
		if err := s.checkHourly(ctx, spec.Job); err != nil {
			return JobResult{}, err // background jobs paused by the hourly limit: nothing attempted, no row
		}
	}
	if err := s.checkFuse(ctx, spec.Job); err != nil {
		return JobResult{}, err // the runaway fuse: nothing was attempted, the trip is in the audit log
	}
	// The questions the call asks are claimed before anything is sent (asked.go): a background call whose question is not due is
	// refused here; the outcome of the call settles them on every way out (a call that sent nothing gives them back).
	cl, err := s.claim(ctx, spec.Job, spec.Ask, spec.Actor != "system")
	if err != nil {
		return JobResult{}, err
	}
	var res CallResult
	outcome := askOutcome{v: askRelease}
	defer func() {
		if cl == nil || cl.done {
			return
		}
		if err != nil && outcome.v == askRelease && len(res.Attempts) > 0 {
			outcome = callOutcome(err, res)
		}
		if serr := s.settle(ctx, nil, cl, spec.Job, outcome); serr != nil {
			s.cfg.Log.WarnContext(ctx, "ai: could not record the outcome of a question", "job", spec.Job, "error", serr)
		}
	}()
	report := func(o askOutcome, answered bool) { // a research layer reports to its research instead
		if spec.askInner {
			askTallyOf(ctx).note(o, answered)
		}
		outcome = o
	}
	if spec.Actor == "system" && !spec.noRepeat {
		if err := s.checkRepeat(ctx, spec); err != nil {
			report(askOutcome{v: askRepeat, fail: failRepeat}, false)
			// the same input again past the day's limit: nothing attempted, the first refusal is in the audit log; a question is held
			// for the rest of the day, the run goes on with the next one
			return JobResult{}, err
		}
	}
	ctx = withRunMeter(ctx, s.snap.Load().cfg.RunLimit) // every request of this run, together, stays under the run limit
	trigger := "user:" + spec.Actor
	if spec.Actor == "system" {
		trigger = "system:schedule"
	}
	entry := ActivityEntry{Job: string(spec.Job), Trigger: trigger, Hooks: []string{}, InputHash: HashContent(""), OutputHash: HashContent(""), Result: ResultError,
		countTag: spec.countTag}

	// One generation of the rules and hooks for the whole call: the answer is checked by the hooks that checked the question.
	har := s.harness.Load()
	hooks := har.runner
	// What an administrator keeps in memory goes with the data, line by line through the before-AI hooks (INV-8): a line a hook stops
	// is left out and named in the row, the rest is sent.
	var mem memCall
	if !spec.publicOnly {
		var err error
		if mem, err = s.memoryForCall(ctx, hooks, spec.Job); err != nil {
			return JobResult{}, err
		}
	}
	if spec.LogRun {
		mem = mem.capped(logMemoryChars)
	}
	// The memory block is not in guard's pass: each of its lines was checked by these same hooks, and a second pass over the joined
	// block would let a pattern match across a line break and stop the call for two memories that touch. It is added after the pass,
	// first, with the same fencing as any data block.
	// The documents of the knowledge base come the same way: pieces found for this job, each one through the hooks alone, added after
	// the pass as a data block (S-AI-7, INV-10).
	know := spec.knowledge // already retrieved by a caller that needed it for its cache key (explain): one retrieval, one hook pass
	if know == nil && (spec.publicOnly || spec.LogRun) {
		know = &knowCall{}
	}
	if know == nil {
		k, err := s.knowledgeForCall(ctx, hooks, spec.Job, knowledgeQuery(spec))
		if err != nil {
			return JobResult{}, err
		}
		know = &k
	}
	question, data, hookNames, withheld, stop, matched, late := s.guard(ctx, hooks, spec)
	entry.Hooks = dedupe(append(append(append(append(hookNames, mem.names...), mem.leftNames...), know.names...), know.leftNames...))
	if stop == "" && len(know.refs) > 0 {
		data = append([]DataBlock{know.block}, data...)
	}
	if stop == "" && len(mem.ids) > 0 {
		data = append([]DataBlock{mem.block}, data...)
	}
	if stop != "" {
		if !late {
			report(askOutcome{v: askFree, fail: failHookAsk}, false) // a hook stopped this question's text: free, and the question's own
		}
		entry.Result, entry.Summary, entry.InputHash = ResultBlockedByHook, "Not sent: "+stop, HashContent(stop)
		if err := s.record(ctx, entry); err != nil {
			return JobResult{}, err
		}
		msg := "The AI was not asked: " + stop
		if matched {
			msg += hooksHint
		}
		if late {
			return JobResult{}, apiHooksLate(msg)
		}
		return JobResult{}, apiBlocked(msg)
	}
	prompt, err := PromptBuilder{}.Build(PromptInput{Job: spec.Job, Task: spec.Task, Rules: har.rules, Question: question, Zone: s.loc.String(), Data: data, WithTools: spec.tools != nil || spec.call != nil})
	if err != nil {
		return JobResult{}, fmt.Errorf("ai: build prompt: %w", err)
	}
	entry.InputHash = HashContent(prompt.System + "\n" + prompt.User)
	req := provider.Request{System: prompt.System, Messages: []provider.Message{{Role: provider.RoleUser, Text: prompt.User}}, Schema: spec.Schema, MaxTokens: spec.MaxTokens}
	if spec.Actor == "system" || spec.tools != nil || spec.call != nil {
		req.CachePrefix = prompt.Stable // the same instructions go again within minutes: the next call of the job, or the next turn of this one
	}

	if spec.call != nil {
		res, err = spec.call(ctx, hooks, prompt, req)
		if spec.callTools != nil {
			entry.Tools = spec.callTools()
		}
		if err != nil && res.Profile != "" { // a turn answered before the failure: its tokens are spent and its profile is known
			entry.Profile, entry.ProfileID, entry.Model = res.Profile, res.ProfileID, res.Model
			entry.use(res.Response.Usage)
		}
	} else if spec.tools != nil {
		res, err = s.converse(ctx, spec, hooks, prompt, req)
		entry.Tools = spec.tools.acts
		entry.Hooks = dedupe(append(entry.Hooks, spec.tools.names...))
		if err != nil && res.Profile != "" { // a turn answered before the failure: its tokens are spent and its profile is known
			entry.Profile, entry.ProfileID, entry.Model = res.Profile, res.ProfileID, res.Model
			entry.use(res.Response.Usage)
		}
	} else {
		if spec.Answer != nil {
			req = answerOnly(req, spec.Answer)
		}
		res, err = s.router.Call(ctx, spec.Job, req)
		if err == nil && spec.LogRun && spec.promptCut(req, res.Response.Usage.InputTokens) {
			err = errPromptCut()
		}
	}
	noTools := false
	if spec.tools != nil {
		withheld, noTools = withheld+spec.tools.linesWithheld, spec.tools.noTools
	}
	// an answer to a prompt that was cut is judged like any other that cannot be used: its row has its tokens
	cutPrompt := errors.Is(err, ErrPromptCut)
	if cutPrompt {
		err = nil
	}
	if err != nil {
		s.touchSent(ctx, mem.ids, res)
		o := callOutcome(err, res)
		if ctx.Err() != nil && o.v != askRelease {
			o.v = askTransient // the caller gave up after a request was sent: a try that may have been paid
			o.fail = cmpStr(o.fail, failTimeout)
		}
		report(o, false)
		return JobResult{}, spec.sentTo(res, false, s.capNote(s.failed(ctx, spec, entry, res, err), res))
	}
	if spec.Answer != nil || spec.tools != nil && spec.Schema != nil {
		// the tool loop asks for the JSON without structured output: out of a code block before the hooks walk its strings, so a
		// \u escape cannot hide a word from an after_ai pattern
		res.Response.Text = unfence(res.Response.Text)
	}
	entry.Profile, entry.ProfileID, entry.Model = res.Profile, res.ProfileID, res.Model
	entry.use(res.Response.Usage)
	entry.Stop, entry.Retried = string(res.Response.Stop), retrySent(res)
	entry.OutputHash = HashContent(res.Response.Text)
	entry.Result = ResultOK
	if res.Fallback {
		entry.Result = ResultFallbackUsed
	}

	// The answer is here and the tokens are spent: the checks and the row that follow run even if the caller has gone. The hooks get
	// their own deadline, so slow hooks cannot use up the time of the activity row (INV-17), which has a fresh one.
	// An answer cut at the output limit (also after the router's one retry with a higher limit) is half an answer: it is not checked,
	// not shown and not stored, and it is named as what it is, not as a format error.
	cut := res.Response.Stop == provider.StopMaxTokens
	var after HookResult
	var herr error
	if !cut && !cutPrompt {
		hctx, hcancel := context.WithTimeout(store.Detach(ctx), s.hookTimeout())
		structured := (spec.Schema != nil || spec.Answer != nil) && spec.Check != nil && spec.Check(res.Response.Text) == nil // the format is checked first; a bad answer is refused below
		after, herr = afterHooks(hctx, hooks, structured, res.Response.Text)
		hcancel()
	}
	entry.Hooks = dedupe(append(entry.Hooks, after.Names()...))
	wctx, wcancel := detached(ctx)
	defer wcancel()
	text := after.Text
	var bad error
	blocked := false
	failKind := ""
	switch {
	case cutPrompt:
		failKind = failCutOff
		entry.Result, entry.Summary, bad = ResultError, "The answer was not used: the model did not read the whole prompt.", errPromptCut()
	case cut:
		failKind = failCutOff
		limit := spec.MaxTokens
		if res.Retried && res.Limit > 0 {
			limit = res.Limit
		}
		entry.Result, entry.Summary = ResultError, fmt.Sprintf("The answer was cut off at the output limit (%s tokens) and was discarded.", number(limit))
		bad = apiCutOff(fmt.Sprintf("The AI's answer was cut off at the output limit (%s tokens), so it was not used. Try again; if it keeps happening, use a model for %s that writes shorter answers.", number(limit), spec.Job.Name()))
	case herr != nil:
		failKind = failHooksLate
		entry.Result, entry.Summary, bad = ResultBlockedByHook, "The answer was not used: it could not be checked against the hooks.", apiHooksLate("The AI answered, but the answer could not be checked against the hooks in time, so it was not used. Try again.")
	case (after.Outcome == OutcomeBlocked || after.Outcome == OutcomeHeld) && spec.AnswerWhenBlocked:
		entry.Result, entry.Summary, blocked = ResultBlockedByHook, "The answer was not used: "+after.Text, true
	case after.Outcome == OutcomeBlocked || after.Outcome == OutcomeHeld:
		failKind = failHookAnswer
		entry.Result, entry.Summary, bad = ResultBlockedByHook, "The answer was not used: "+after.Text, apiBlocked("The AI answered, but a hook stopped the answer: "+after.Text+hooksHint)
	case spec.Check != nil && spec.Check(text) != nil:
		failKind = failBadFormat
		entry.Result, entry.Summary, bad = ResultError, "The answer did not match the expected format and was discarded.", apiBadFormat("The AI answered, but not in the format Vedette needs, so the answer was discarded. Try again, or use a stronger model for this job.")
	}
	var id string
	result := func(id string) JobResult {
		return JobResult{Text: text, Model: res.Model, Profile: res.Profile, ProfileID: res.ProfileID, TokensIn: entry.TokensIn, TokensOut: entry.TokensOut, Fallback: res.Fallback, ActivityID: id,
			Charged: spentTokens(res), Hits: after.Hits, Blocked: blocked, Documents: know.docs, Withheld: withheld, NoTools: noTools}
	}
	storeFailed := false
	werr := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		ctx := wctx
		if bad == nil && !blocked {
			entry.Summary = spec.Summary + spec.tools.note() + noToolsSummary(noTools) + withheldNote(withheld) + leftOutNote(mem.left) + knowledgeNote(*know)
			if res.Fallback {
				entry.Summary += " (answered by the fallback profile)"
			}
		}
		sealed, err := s.appendActivity(ctx, tx, entry)
		if err != nil {
			return err
		}
		id = sealed.ID
		if err := touchMemory(ctx, tx, mem.ids, store.FormatTS(s.cfg.Clock())); err != nil {
			return err
		}
		if bad == nil && cl != nil { // the answer and its question commit with the row: the caller's AskDone keeps it
			if err := s.settle(ctx, tx, cl, spec.Job, askOutcome{v: askAnswered, profile: res.ProfileID, activity: id}); err != nil {
				return err
			}
		}
		if bad == nil && spec.Store != nil {
			if err := spec.Store(ctx, tx, result(id)); err != nil {
				storeFailed = true
				return err
			}
		}
		return nil
	})
	if werr != nil {
		if cl != nil {
			cl.done = false // rolled back with the row
		}
		report(askOutcome{v: askTransient, fail: failNotKept, profile: res.ProfileID}, false)
		if storeFailed {
			// The result and the row commit together, so both were rolled back; the call happened, so it still gets a row that says
			// the answer was not kept.
			entry.Result, entry.Summary = ResultError, "The answer was not stored: the result could not be written."
			_ = s.record(ctx, entry)
		}
		return JobResult{}, werr
	}
	if bad != nil {
		o := askOutcome{v: askDeterministic, fail: failKind, profile: res.ProfileID, activity: id}
		if failKind == failHooksLate {
			o.v = askTransient
		}
		report(o, false)
		if cutPrompt {
			return JobResult{}, spec.sentTo(res, true, bad) // told apart by errors.Is (ErrPromptCut), which the note on the budget would lose
		}
		return JobResult{}, spec.sentTo(res, false, s.capNote(bad, res))
	}
	report(askOutcome{v: askAnswered, profile: res.ProfileID, activity: id}, true)
	return result(id), nil
}

func noToolsSummary(noTools bool) string {
	if !noTools {
		return ""
	}
	return " (the model takes no tools)"
}

// leftOutNote names the memories a hook kept out of the call (ids, never text).
func leftOutNote(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return " (memory left out because a hook stopped it: " + strings.Join(ids, ", ") + ")"
}

// touchSent records the use of the memories when a request was actually sent to a provider but no answer came back: the text has
// left the box all the same. A write that fails is logged, not returned: the caller already has an error to report.
func (s *Service) touchSent(ctx context.Context, ids []string, res CallResult) {
	sent := false
	for _, a := range res.Attempts {
		sent = sent || !a.Skipped
	}
	if !sent || len(ids) == 0 {
		return
	}
	wctx, cancel := detached(ctx)
	defer cancel()
	if err := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		return touchMemory(wctx, tx, ids, store.FormatTS(s.cfg.Clock()))
	}); err != nil {
		s.cfg.Log.WarnContext(ctx, "ai: could not record the use of memory", "error", err)
	}
}

// spentTokens is what the requests of a call used, all turns of a tool loop together, as charged.
func spentTokens(res CallResult) int {
	return chargedInput(res.Response.Usage) + res.Response.Usage.OutputTokens
}

// profileCappedLast returns the profile whose own monthly budget stopped the last turn of a call, when every profile of that turn was skipped
// before a request was sent and one of them for its cap; "" otherwise. The turns before it are the attempts up to the last answered one.
func profileCappedLast(res CallResult) string {
	name := ""
	for i := len(res.Attempts) - 1; i >= 0; i-- {
		a := res.Attempts[i]
		if !a.Skipped {
			if a.Err != nil {
				return "" // a request of the last turn was sent and failed: the provider's failure, not the cap
			}
			break
		}
		if errors.Is(a.Err, errProfileCapSkip) && name == "" {
			name = a.Profile
		}
	}
	return name
}

// profileHeldOnly reports that the last turn sent nothing and at least one of its profiles was skipped because calls in flight held the
// rest of its own budget (errProfileHeldSkip), the others because their budget is used up or held: a retry in a few seconds may go.
func profileHeldOnly(res CallResult) bool {
	held := false
	for i := len(res.Attempts) - 1; i >= 0; i-- {
		a := res.Attempts[i]
		if !a.Skipped {
			if a.Err != nil {
				return false // a request of the last turn was sent and failed: the provider's failure, not the budget
			}
			break
		}
		switch {
		case errors.Is(a.Err, errProfileHeldSkip):
			held = true
		case !errors.Is(a.Err, errProfileCapSkip):
			return false
		}
	}
	return held
}

// capNote adds to the error of a call that failed after it spent tokens that this month's budget is now used up, when that call is what used
// it up: the person reads what went wrong first, then why the AI is paused. A refusal by the cap itself says so already.
func (s *Service) capNote(err error, res CallResult) error {
	e, ok := apierr.As(err)
	if !ok || e.Code == "budget_reached" || spentTokens(res) == 0 || !s.meter.UsedUp() {
		return err
	}
	out := *e
	out.Message = fmt.Sprintf("%s This request used %s tokens, and %s", strings.TrimSpace(e.Message), number(spentTokens(res)), s.budgetStop())
	return &out
}

// capSummary is the activity summary of a call the monthly budget stopped (outcome capped).
const capSummary = "Not sent: this month's AI budget is used up."

// notSent is the outcome of a call whose every attempt was skipped before a request was sent: capped when a profile's own monthly budget
// was one of the reasons, otherwise not_sent. "" when a request was sent.
func notSent(res CallResult) string {
	out := OutcomeNotSent
	for _, a := range res.Attempts {
		if !a.Skipped {
			return ""
		}
		if errors.Is(a.Err, errProfileCapSkip) {
			out = OutcomeCapped
		}
	}
	return out
}

// failed records a call that got no answer and returns the error the person sees.
func (s *Service) failed(ctx context.Context, spec JobSpec, entry ActivityEntry, res CallResult, err error) error {
	if ctx.Err() != nil {
		// The caller gave up (a closed tab, a timeout). If the request had reached the provider the data has left the box and tokens
		// may be spent, so the call still gets its row; if it had not, nothing was sent and there is nothing to record.
		if len(res.Attempts) > 0 {
			// say which profile the request went to: the last attempt that sent a request is the one running when the caller left
			for i := len(res.Attempts) - 1; i >= 0; i-- {
				if last := res.Attempts[i]; !last.Skipped {
					entry.Profile, entry.ProfileID, entry.Model = last.Profile, last.ProfileID, last.Model
					break
				}
			}
			entry.Summary = "The request was cancelled while the AI was being asked."
			if rerr := s.record(ctx, entry); rerr != nil {
				return rerr
			}
		}
		return err
	}
	// the question's own deadline is what ran out, even when it ran out during the retry of a cut answer
	if a, ok := failedRetry(res); ok && !errors.Is(err, errAskDeadline) {
		return s.retryFailed(ctx, spec, entry, res, a)
	}
	var ue *UnavailableError
	switch {
	case errors.Is(err, ErrRunLimit):
		// a run that kept going past the run limit: the requests it sent keep their row, with their tokens, and it says why it stopped
		m := runMeterOf(ctx)
		s.nameLastProfile(&entry, res)
		if entry.TokensIn+entry.TokensOut == 0 { // one request at a time through the router: its usage, the cut answer's retry included
			entry.use(res.Response.Usage)
		}
		entry.Summary, entry.Outcome = fmt.Sprintf("Stopped: this run used %s tokens, the most one run may use.", number(m.spent)), OutcomeCapped
		if rerr := s.record(ctx, entry); rerr != nil {
			return rerr
		}
		return runLimitStop(m.limit, m.spent)
	case errors.Is(err, errAskDeadline), errors.Is(err, ErrBadOutput) && spec.tools != nil:
		// the question ran out of time, or the model kept asking for tools and never answered: the calls that were made keep their row
		s.nameLastProfile(&entry, res)
		entry.Summary = "Stopped: the question used up its time."
		if spec.LogRun {
			entry.Summary = "Stopped: the run used up its time."
		}
		out := apiTimeout("The AI did not finish in time. Try again, or use a faster profile for this job.")
		if spec.Job == JobAskMyData {
			out = apiTimeout("The AI did not finish in time. Ask a narrower question, or use a faster profile for this job.")
		}
		if !errors.Is(err, errAskDeadline) {
			entry.Summary = "Stopped: the AI kept asking for tools and gave no answer."
			out = apiBadFormat("The AI kept asking for data and gave no answer. Try again, or use a stronger model for this job.")
		}
		if rerr := s.record(ctx, entry); rerr != nil {
			return rerr
		}
		return out
	case spec.tools != nil && spec.Answer == nil && errors.As(err, &ue) && toolsRefused(res):
		entry.Summary = "No profile accepted tool calls: " + strings.Join(attemptReasons(res, ue), "; ")
		if rerr := s.record(ctx, entry); rerr != nil {
			return rerr
		}
		return apiUnavailable("The AI model did not accept tool calls, which " + spec.Job.Name() + " needs. Use a model that supports tools; Settings, AI shows what a connection test found.")
	case errors.Is(err, ErrBudgetHeld):
		// the budget is not used up: calls in flight hold the rest of it for a moment (review of #688). A call that sent nothing gets no
		// row, as with the fuse; one whose earlier turns were sent keeps its row.
		if spentTokens(res) > 0 {
			s.nameLastProfile(&entry, res)
			entry.Summary = fmt.Sprintf("Stopped partway through, after %s tokens: other AI calls were holding the rest of this month's AI budget; no answer.", number(spentTokens(res)))
			if rerr := s.record(ctx, entry); rerr != nil {
				return rerr
			}
			return s.budgetHeld(fmt.Sprintf("The AI did not finish: this request used %s tokens", number(spentTokens(res))))
		}
		return s.budgetHeld("")
	case errors.As(err, &ue) && profileHeldOnly(res):
		// every profile left was refused because calls in flight hold the rest of its own budget: busy, not used up
		if spentTokens(res) > 0 {
			s.nameLastProfile(&entry, res)
			entry.Summary = fmt.Sprintf("Stopped partway through, after %s tokens: other AI calls were holding the rest of the profile's monthly budget; no answer.", number(spentTokens(res)))
			if rerr := s.record(ctx, entry); rerr != nil {
				return rerr
			}
		}
		return s.budgetHeld("")
	case errors.Is(err, ErrCapped) && spentTokens(res) > 0:
		// earlier turns of this call were sent and pushed the meter over the cap, so the next one could not be: this call used the cap up,
		// it did not find it used up
		s.nameLastProfile(&entry, res)
		entry.Summary = fmt.Sprintf("Stopped: this month's AI budget ran out partway through, after %s tokens; no answer.", number(spentTokens(res)))
		entry.Outcome = OutcomeCapped
		if rerr := s.record(ctx, entry); rerr != nil {
			return rerr
		}
		return s.budgetReached(fmt.Sprintf("The AI did not finish: this request used %s tokens before it stopped, so there is no answer, and %s",
			number(spentTokens(res)), s.budgetStop()))
	case errors.As(err, &ue) && spentTokens(res) > 0 && profileCappedLast(res) != "":
		// the same with a profile's own cap: no other profile could take the next turn
		s.nameLastProfile(&entry, res)
		name := profileCappedLast(res)
		entry.Summary = fmt.Sprintf("Stopped: the profile's own monthly limit ran out partway through, after %s tokens; no answer.", number(spentTokens(res)))
		entry.Outcome = OutcomeCapped
		if rerr := s.record(ctx, entry); rerr != nil {
			return rerr
		}
		return s.budgetReached(fmt.Sprintf("The AI did not finish: the AI model %s reached its own monthly limit%s partway through (this request used %s tokens before it stopped), so there is no answer. %s",
			name, s.ownLimitOf(name), number(spentTokens(res)), s.ownLimitWayOut(true)))
	case errors.Is(err, ErrCapped):
		entry.Summary, entry.Outcome = capSummary, OutcomeCapped
		if rerr := s.record(ctx, entry); rerr != nil {
			return rerr
		}
		return s.budgetReached(capitalize(s.budgetStop()))
	case errors.As(err, &ue):
		reasons := attemptReasons(res, ue)
		if len(res.Attempts) == 0 { // never attempted (settings changed under us): no request, no row
			return s.unavailable(spec.Job, reasons)
		}
		// Nothing was sent because a profile's own monthly budget is used up and no other model could take the call. That
		// is the budget's stop, not "not set up": the same 429 budget_reached as the shared budget, naming the profile, so the caller
		// (the plan job) stops its run instead of counting it against a finding.
		name := profileCappedLast(res)
		profileStop := name != "" && notSent(res) == OutcomeCapped
		if profileStop && spec.Actor == "system" {
			// a scheduled job is stopped like the shared budget stops it (scheduledPause): no row every 5 minutes for the rest of the month
			s.noteScheduledStop(ctx, spec.Job, "profile "+name+" used up")
			return s.budgetReached(s.profileBudgetStop(name, spec.Job))
		}
		entry.Summary = "No profile answered: " + strings.Join(reasons, "; ")
		s.nameLastProfile(&entry, res)      // the profile that failed carries the row, so its health shows the failure
		if out := notSent(res); out != "" { // every profile was skipped: no request left the box
			entry.Summary, entry.Outcome = "Not sent: no AI model could take the call: "+strings.Join(reasons, "; "), out
		}
		if rerr := s.record(ctx, entry); rerr != nil {
			return rerr
		}
		if perr := providerFailure(spec.Job, res); perr != nil {
			return perr
		}
		if profileStop {
			return s.budgetReached(s.profileBudgetStop(name, spec.Job))
		}
		return s.unavailable(spec.Job, reasons)
	}
	return err
}

// profileBudgetStop is the 429 text of a call nothing could take because the profile's own monthly limit is used up and it has no
// fallback. It names that limit and says the box's budget is not what stopped the call: raising the box's budget does not help.
func (s *Service) profileBudgetStop(name string, job Job) string {
	return fmt.Sprintf("The AI model %s has used its own monthly limit%s and no other model could take %s, so nothing was sent. %s",
		name, s.ownLimitOf(name), job.Name(), s.ownLimitWayOut(true))
}

// ownLimitOf is " of N tokens" for the profile of that name with an own monthly limit, "" otherwise (the profile was removed meanwhile).
func (s *Service) ownLimitOf(name string) string {
	for _, p := range s.snap.Load().profiles {
		if p.Name == name && p.MonthlyBudget > 0 {
			return " of " + number(p.MonthlyBudget) + " tokens"
		}
	}
	return ""
}

// ownLimitWayOut is the sentence that follows a profile's own limit being used up: which control lifts it, and when it renews. The box's
// budget is named only to say it is not this limit, since raising it is what an administrator tries first.
func (s *Service) ownLimitWayOut(fallback bool) string {
	alt := ""
	if fallback {
		alt = ", or add a fallback profile"
	}
	return fmt.Sprintf("This is the model's own limit, not the box's monthly AI budget: an administrator can raise or remove it in Settings, AI, AI models (Edit)%s. It renews on %s.", alt, s.renewDay())
}

// retrySent reports whether a second request of a cut answer reached the provider (ai_activity.retried).
func retrySent(res CallResult) bool {
	for _, a := range res.Attempts {
		if a.Retry && !a.Skipped {
			return true
		}
	}
	return false
}

// failedRetry returns the retry of a cut answer when it is the attempt that ended the call with an error.
func failedRetry(res CallResult) (Attempt, bool) {
	if n := len(res.Attempts); n > 0 && res.Attempts[n-1].Retry && res.Attempts[n-1].Err != nil {
		return res.Attempts[n-1], true
	}
	return Attempt{}, false
}

// retryFailed records a call whose answer was cut at the output limit and whose second request, with a higher limit, could not be
// made (a cap) or failed (the provider), and says that, with the cap's or the provider's own code rather than "cut off".
func (s *Service) retryFailed(ctx context.Context, spec JobSpec, entry ActivityEntry, res CallResult, a Attempt) error {
	entry.Profile, entry.ProfileID, entry.Model = a.Profile, a.ProfileID, a.Model
	entry.use(res.Response.Usage)
	entry.Stop, entry.Retried = string(provider.StopMaxTokens), !a.Skipped
	cut := fmt.Sprintf("The AI's answer was cut off at the output limit (%s tokens)", number(spec.MaxTokens))
	var out error
	switch {
	case errors.Is(a.Err, ErrRunLimit):
		m := runMeterOf(ctx)
		entry.Summary, entry.Outcome = "The answer was cut off at the output limit; the run limit left no room to ask again.", OutcomeCapped
		out = runLimitStop(m.limit, m.spent)
	case errors.Is(a.Err, ErrBudgetHeld), errors.Is(a.Err, ErrProfileHeld):
		entry.Summary = "The answer was cut off at the output limit; other AI calls were holding the rest of the budget, so it was not asked again."
		out = s.budgetHeld(cut)
	case errors.Is(a.Err, ErrCapped):
		entry.Summary = "The answer was cut off at the output limit; this month's AI budget left no room to ask again."
		out = s.budgetReached(fmt.Sprintf("%s and was not asked again, because %s", cut, s.budgetStop()))
	case errors.Is(a.Err, ErrProfileCapped):
		entry.Summary = "The answer was cut off at the output limit; the profile's own monthly limit left no room to ask again."
		out = s.budgetReached(fmt.Sprintf("%s, and the AI model %s has used its own monthly limit%s, so it was not asked again. %s", cut, a.Profile, s.ownLimitOf(a.Profile), s.ownLimitWayOut(false)))
	default:
		entry.Summary = "The answer was cut off at the output limit, and asking again with a higher limit failed."
		out = providerFailure(spec.Job, CallResult{Attempts: []Attempt{a}})
	}
	wctx, cancel := detached(ctx) // the first request was answered: its tokens are spent and the row is written
	defer cancel()
	if rerr := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		if _, err := s.appendActivity(wctx, tx, entry); err != nil {
			return err
		}
		return nil
	}); rerr != nil {
		return rerr
	}
	return out
}

// providerFailure is the error of a call whose requests reached a provider and got an error back, instead of "no profile could
// answer": the profile, the kind, the HTTP status and the provider's own message (provider.Error scrubs it of keys and cuts it to 200
// characters). nil when no request was sent. Every sent request timing out is ai_timeout, every one unreachable is unreachable, any
// other mix is provider_error.
func providerFailure(job Job, res CallResult) error {
	var parts []string
	sent, timeouts, network := 0, 0, 0
	for _, a := range res.Attempts {
		if a.Skipped || a.Err == nil { // an earlier turn of a tool loop that was answered is not a failure
			continue
		}
		sent++
		var pe *provider.Error
		if !errors.As(a.Err, &pe) {
			parts = append(parts, a.Profile+": "+cleanLine(a.Err.Error(), 200))
			continue
		}
		switch {
		case errors.Is(pe, provider.ErrTimeout):
			timeouts++
		case errors.Is(pe, provider.ErrNetwork):
			network++
		}
		p := a.Profile + ": " + pe.Kind.Error()
		if pe.Status != 0 {
			p += fmt.Sprintf(" (HTTP %d)", pe.Status)
		}
		if pe.Category != "" {
			p += " (" + pe.Category + ")"
		}
		if m := cleanLine(provider.Scrub(pe.Message), 200); m != "" {
			p += ": " + m
		}
		parts = append(parts, p)
	}
	if sent == 0 {
		return nil
	}
	detail := strings.Join(parts, "; ")
	switch {
	case timeouts == sent:
		return apiTimeout(fmt.Sprintf("The AI provider did not answer %s in time (%s). Try again, or use a faster profile for this job.", job.Name(), detail))
	case network == sent:
		return apierr.New(http.StatusBadGateway, "unreachable", fmt.Sprintf("Could not reach the AI provider for %s (%s). Check the address of the profile, the box's network and the firewall.", job.Name(), detail))
	}
	return apierr.New(http.StatusBadGateway, "provider_error", fmt.Sprintf("The AI provider returned an error for %s (%s). Check the AI model in Settings, AI; the test there shows what the provider accepts.", job.Name(), detail))
}

// nameLastProfile fills the profile of the row from the last attempt that sent a request, when no answer did.
func (s *Service) nameLastProfile(entry *ActivityEntry, res CallResult) {
	if entry.Profile != "" {
		return
	}
	for i := len(res.Attempts) - 1; i >= 0; i-- {
		if a := res.Attempts[i]; !a.Skipped {
			entry.Profile, entry.ProfileID, entry.Model = a.Profile, a.ProfileID, a.Model
			return
		}
	}
}

// toolsRefused reports whether every request that was sent was refused by the provider as a bad request: what a profile that does not
// take tools answers (provider.ErrRequest, but never a content filter's refusal: provider.ErrContentRefused), and nothing else did.
func toolsRefused(res CallResult) bool {
	sent := 0
	for _, a := range res.Attempts {
		if a.Skipped {
			continue
		}
		sent++
		if !errors.Is(a.Err, provider.ErrRequest) || errors.Is(a.Err, provider.ErrContentRefused) { // a content filter's refusal is not about tools
			return false
		}
	}
	return sent > 0
}

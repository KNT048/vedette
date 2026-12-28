package ai

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/modules/ai/provider"
)

// The tool loop (S-AI-5, INV-14, INV-21). The model is offered read tools only (ForModel); a call by any other name is refused
// by Offered and nothing runs. Each call goes through the before_tool hooks on its arguments, runs under a deadline, and its result is
// capped, run through the before-AI hooks on its own (a result a hook stops is replaced by a short note and the call goes on, as for
// memory and knowledge pieces) and sent back as fenced data (WrapToolResult; lines of the logs are read line by line, linesResult). The
// loop is bounded in turns, calls, bytes, input tokens and time, by job (limitsOf): a job runs lookups in its rounds, the two turns after
// them only take an answer. The call that ends a run (answer_with_commands, ask_commands.go; the answer tool of a job) has limits of its
// own.
//
// Every turn sends the whole conversation again, so the input of a run grows with each turn. After the first turn, the lookups of a turn
// run only while the input spent so far plus twice that turn's own input (the next turn costs at least as much, and the answer after it
// as much again) stays within the job's input tokens; otherwise the model is told to answer from what it has.
const (
	askMaxCallsPerTurn = 4
	askMaxRecorded     = 24              // calls written to the activity row and the answer
	askDefaultTimeout  = 2 * time.Minute // the whole question: every model turn and every tool
)

// errAskDeadline: the question used up its time. The parent context is still alive.
var errAskDeadline = errors.New("ai: the question ran out of time")

// toolSession is one question's tool loop: the tools offered, what was called and what came of it.
type toolSession struct {
	svc   *Service
	job   Job
	tools []Tool              // what ForModel and Offered are asked
	impl  map[string]toolImpl // by tool name
	// outcomes, read by the caller after the loop
	calls []AskToolCall
	acts  []ActivityTool
	hits  []AskHook // labelled with the step (tool call or tool result) and the tool
	names []string
	table *AskTable
	cites []Citation
	// bookkeeping
	n         int // calls so far, refused ones too
	bytesSent int
	spent     bool // the input budget of the question allows no further tool turn (askInputBudget)
	data      Data // the devices and findings as this question sees them (askSnapshot); nil = the box has none
	hooks     *HookRunner
	last      bool         // the last model turn: commands are taken as they are, there is no turn to send them back in
	run       *askRun      // what the page shows while the question runs; nil = nobody asked for it
	typed     string       // what the person typed in this conversation: its addresses need no check note
	tries     int          // calls of answer_with_commands so far
	repaired  bool         // the risky lines were sent back once
	commands  []AskCommand // the accepted blocks; with them, answer is the text that ends the question
	answer    string
	leftOut   bool // a call did not run, or its result was not sent, to keep within the budget of the question (tokens or bytes)
	// linesWithheld counts the lines of the results a company rule kept from the model.
	linesWithheld int
	// linesRead is set once lines of the logs went to the model, in this run or, by the caller, in an earlier turn of its conversation:
	// from then no connection outside the network is called.
	linesRead bool
	// seen is what the run keeps of the log lines it was shown (addLogTools); nil for a run that reads none.
	seen *logSeen
	// reply is the answer tool of the job (JobSpec.Answer), check its JobSpec.Check; noTools is set when the model takes no tools.
	reply   *AnswerTool
	check   func(string) error
	noTools bool
}

func (s *Service) newToolSession(ctx context.Context, job Job) *toolSession {
	ts := &toolSession{svc: s, job: job, impl: map[string]toolImpl{}}
	if s.cfg.Data != nil {
		ts.data = &askSnapshot{Data: s.cfg.Data}
	}
	pw := jobPowers[job]
	tools := append(s.productTools(ts.data), ts.commandsImpl())
	if slices.Contains(pw.classes, toolConnLAN) || slices.Contains(pw.classes, toolConnOut) { // only a job whose row names connections asks them
		tools = append(tools, s.connectionTools(ctx)...)
	}
	ts.add(tools...)
	return ts
}

// add offers tools in the session, each only as the job's row of powers allows: the lookups of a new session, and the ones a run brings
// with it (the log lookups, which share what the run was shown).
func (ts *toolSession) add(tools ...toolImpl) {
	pw := jobPowers[ts.job]
	for _, t := range tools {
		if !pw.permits(t.class, t.Name) { // the table is the authority: what its row does not name is never offered
			continue
		}
		if _, dup := ts.impl[t.Name]; dup {
			continue
		}
		ts.impl[t.Name] = t
		ts.tools = append(ts.tools, t.Tool)
	}
}

// defs are the tools sent to the model: the lookups the job may call, then its answer tool. That one is the job's own way out, not a
// lookup, so the table of powers has no say in it: it reads nothing and runs nothing.
func (ts *toolSession) defs() []provider.ToolDef {
	defs := ForModel(ts.job, ts.tools)
	if a := ts.reply; a != nil {
		defs = append(defs, provider.ToolDef{Name: a.Name, Description: a.Description, InputSchema: a.Schema})
	}
	return defs
}

// ending is the name of the tool whose accepted call ends the run.
func (ts *toolSession) ending() string {
	if ts.reply != nil {
		return ts.reply.Name
	}
	return commandsTool
}

// cite adds a source once; the box writes them, the model never does.
func (ts *toolSession) cite(title string) {
	if title == "" || len(ts.cites) >= 6 {
		return
	}
	for _, c := range ts.cites {
		if c.Title == title {
			return
		}
	}
	ts.cites = append(ts.cites, Citation{Title: title})
}

func (ts *toolSession) addHits(r HookResult, step, tool string) {
	ts.hits = append(ts.hits, stepHooks(step, tool, r.Hits)...)
	ts.names = append(ts.names, r.Names()...)
}

func hookNameList(r HookResult) string {
	var parts []string
	for _, n := range r.Names() {
		parts = append(parts, clipRunes(cleanText(n), 60))
	}
	return strings.Join(parts, ", ")
}

const refusedLimit = "The tool limit for this question was reached, so this call did not run. Answer now from the results you already have."

// answerMaxArgs bounds the arguments of an answer tool: the largest answer is a few thousand characters of text and line numbers.
const answerMaxArgs = 16 << 10

// takeAnswer is the call of the job's answer tool, the mechanism of answer_with_commands for any job: the arguments, as canonical JSON,
// are the answer; one the job's Check refuses is sent back once; an accepted one ends the run. No hook reads them as the arguments of a
// tool: they go nowhere but to the hooks on answers.
func (ts *toolSession) takeAnswer(tc provider.ToolCall) provider.ToolResult {
	res := provider.ToolResult{CallID: tc.ID, Name: tc.Name}
	text, err := canonicalJSON(tc.Arguments, cmp.Or(ts.reply.MaxBytes, answerMaxArgs))
	if err != nil {
		text = string(tc.Arguments) // not the answer's format: the job's Check refuses it
	} else if ts.check != nil {
		err = ts.check(text)
	}
	if err != nil && !ts.repaired && !ts.last {
		ts.repaired = true
		res.Content, res.IsError = "The box did not accept the answer: "+clipRunes(cleanText(err.Error()), 200)+". Call "+tc.Name+" again with it corrected.", true
		return res
	}
	ts.answer = cmpStr(text, "{}")
	res.Content = "accepted"
	return res
}

// runCall runs one call of the model and returns the message it gets back. It never returns an error: whatever goes wrong becomes a
// short result, so the model can still answer, and the call is recorded.
func (ts *toolSession) runCall(ctx context.Context, hooks *HookRunner, prompt Prompt, tc provider.ToolCall, turn, inTurn int) provider.ToolResult {
	if ts.reply != nil && tc.Name == ts.reply.Name {
		return ts.takeAnswer(tc)
	}
	res := provider.ToolResult{CallID: tc.ID, Name: tc.Name}
	shownName := clipRunes(cleanText(tc.Name), 64)
	// What is stored and shown of the arguments is what the hooks let through: until they have run it is a placeholder, so raw text
	// the model wrote never reaches the answer, the history or the activity row (M1).
	shownArgs := "[not run]"
	argsShown := 0
	record := func(result string, act *ActivityTool) {
		defer ts.run.end(result)
		if len(ts.calls) >= askMaxRecorded { // a model that floods calls fills no more than this many lines of a row
			return
		}
		ts.calls = append(ts.calls, AskToolCall{Tool: shownName, Args: summarizeArgsTo(shownArgs, cmp.Or(argsShown, maxArgsSummary)), Result: result})
		if act != nil {
			ts.acts = append(ts.acts, *act)
		}
	}
	fail := func(msg string) provider.ToolResult {
		res.Content, res.IsError = msg, true
		return res
	}
	ends := tc.Name == commandsTool // the call that ends the question: outside the limits of the lookups, with its own
	if ends {
		ts.tries++
	} else {
		ts.n++
	}
	// the offer is the only authority: a name that ForModel did not offer (a write tool, a disabled or invented one) never runs
	t, offered := Offered(ts.job, ts.tools, tc.Name)
	impl, known := ts.impl[tc.Name]
	if !offered || !known || impl.Name != t.Name {
		record("not available", nil)
		return fail("That tool is not available. Use only the tools you were given.")
	}
	argsShown = impl.argsInFull
	ts.run.begin(t.Name, areaOf(tc))
	act := func(outcome string) *ActivityTool {
		return &ActivityTool{Name: t.Name, Access: AccessRead, Args: argsNote(shownArgs, outcome)}
	}
	if ends && ts.tries > commandsMaxTries {
		record("limit reached", act("skipped"))
		return fail("The box did not accept the commands. Answer in words, without commands, and say so.")
	}
	lim := limitsOf(ts.job)
	if !ends && (turn >= lim.rounds || ts.n > lim.calls || inTurn >= lim.perTurn || ts.spent) {
		ts.leftOut = ts.leftOut || ts.spent
		record("limit reached", act("skipped"))
		if ts.reply != nil {
			return fail(refusedLimit + " Give your answer by calling " + ts.reply.Name + ".")
		}
		return fail(refusedLimit)
	}

	// a connection tool sends the arguments to that connection: refused when the privacy rule is on and the connection is not inside
	// the network, even if the rule was turned on after the tools were listed
	if impl.ConnectorID != "" && ts.svc.snap.Load().assign.InternalOnly && !impl.internal {
		record("not available", act("skipped"))
		return fail("That tool is not available. Use only the tools you were given.")
	}
	// anybody who reaches the network writes log lines: after a run read some, nothing it says goes outside the network by a tool
	if impl.class == toolConnOut && ts.linesRead {
		record("not available", act("skipped"))
		return fail("That tool is not available after log lines were read. Answer from the data on this box.")
	}
	// the job's row of jobPowers again, at the call, and a connection outside the network only while it is still allowed for Ask
	if !jobPowers[ts.job].permits(impl.class, impl.Name) || impl.class == toolConnOut && !ts.svc.askAllows(ctx, impl.ConnectorID) {
		record("not available", act("skipped"))
		return fail("That tool is not available. Use only the tools you were given.")
	}
	// The arguments are the model's words, so they go through the hooks like a question: written out once as canonical JSON (a \u
	// escape cannot hide a word from a pattern), the personal-data hook first, then the before_tool hooks. A mask that leaves no
	// valid JSON object is a refusal.
	maxArgs := cmp.Or(impl.maxArgs, askMaxArgs)
	if ends {
		maxArgs = commandsMaxArgs
	}
	canon, err := canonicalJSON(tc.Arguments, maxArgs)
	if err != nil {
		shownArgs = "[invalid]"
		record("invalid arguments", act("error"))
		return fail("Invalid arguments: the arguments must be one JSON object")
	}
	hctx, cancel := context.WithTimeout(ctx, ts.svc.hookTimeout())
	pii := HookResult{Text: canon}
	if !impl.lines { // a search of the logs takes what it is given: an e-mail address is a word to search for
		pii, err = hooks.RunPersonalData(hctx, canon)
	}
	var pre HookResult
	if err == nil && pii.Outcome != OutcomeBlocked && pii.Outcome != OutcomeHeld {
		pre, err = hooks.CheckTool(hctx, AccessRead, pii.Text)
	}
	cancel()
	for _, r := range []HookResult{pii, pre} {
		ts.addHits(r, StepToolCall, t.Name)
	}
	stopped := pii
	if pii.Outcome != OutcomeBlocked && pii.Outcome != OutcomeHeld {
		stopped = pre
	}
	if err != nil || stopped.Outcome == OutcomeBlocked || stopped.Outcome == OutcomeHeld {
		who := hookNameList(stopped)
		if who == "" {
			who = "the hooks"
		}
		shownArgs = "[withheld by hook " + who + "]"
		record("withheld by hook "+who, act("withheld"))
		return fail("This call was stopped by a rule of the company and did not run.")
	}
	if ends && (pii.Outcome == OutcomeMasked || pre.Outcome == OutcomeMasked) { // a masked command is another command
		shownArgs = pre.Text
		record("invalid arguments", act("error"))
		return fail("Invalid arguments: the call holds personal data or text a rule of the company masks. Write a placeholder in its place.")
	}
	args := pre.Text
	shownArgs = args
	if args == "" {
		args = "{}"
		shownArgs = args
	}
	if impl.lines { // run as written, recorded without the personal data in it
		shownArgs = ts.recorded(ctx, hooks, args)
	}
	parse := impl.parse
	if parse == nil {
		parse = parseObject
	}
	parsed, perr := parse(json.RawMessage(args))
	if perr != nil {
		record("invalid arguments", act("error"))
		return fail("Invalid arguments: " + clipRunes(cleanText(perr.Error()), 200))
	}

	rctx, rcancel := context.WithTimeout(ctx, cmp.Or(impl.deadline, 20*time.Second))
	out, err := impl.run(rctx, parsed)
	rcancel()
	if err != nil {
		var tf errToolFailed
		var bad errBadArgs
		var cf errConnFailed
		msg := "The tool failed."
		switch {
		case errors.As(err, &bad):
			msg = "Invalid arguments: " + bad.msg
		case errors.As(err, &tf):
			msg = "The tool failed: " + tf.msg
		case errors.As(err, &cf): // the connection's own words: data, checked and fenced like a result, or left out
			if said, ok := ts.fencedFailure(ctx, hooks, prompt, t.Name, cf.text); ok {
				msg = "The tool failed. What the connection said, as data:\n" + said
			}
		}
		if ends { // the reason is the box's own words
			record("sent back: "+clipRunes(cleanText(strings.TrimPrefix(msg, "Invalid arguments: ")), 160), act("error"))
			return fail(msg)
		}
		record("error", act("error"))
		return fail(msg)
	}

	if impl.lines {
		return ts.linesResult(ctx, hooks, prompt, t.Name, out, res, record, act)
	}
	text := out.Text
	if len(text) > lim.resultBytes {
		cut := lim.resultBytes
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "\n[result truncated]"
	}
	// the result goes through the before-AI hooks alone, so a pattern cannot match across two results and one result cannot stop
	// the question (INV-12, INV-21)
	hctx, cancel = context.WithTimeout(ctx, ts.svc.hookTimeout())
	chk, err := hooks.Run(hctx, BeforeAI, text)
	cancel()
	outcome, summary := "ok", out.Summary
	switch {
	case err != nil:
		return ts.withheld(res, record, act, "could not be checked in time", "the hooks")
	case chk.Outcome == OutcomeBlocked || chk.Outcome == OutcomeHeld:
		ts.addHits(chk, StepToolResult, t.Name)
		return ts.withheld(res, record, act, "was stopped by a rule of the company", hookNameList(chk))
	case chk.Outcome == OutcomeMasked:
		ts.addHits(chk, StepToolResult, t.Name)
		outcome, summary = "masked", out.Summary+" (masked by a hook)"
		text = chk.Text
	}
	hctx, cancel = context.WithTimeout(ctx, ts.svc.hookTimeout())
	wrapped, wr, err := WrapToolResult(hctx, hooks, prompt, t.Name, text)
	cancel()
	if err != nil || wr.Outcome == OutcomeBlocked || wr.Outcome == OutcomeHeld {
		ts.addHits(wr, StepToolResult, t.Name)
		return ts.withheld(res, record, act, "could not be passed on safely", "the hooks")
	}
	ts.addHits(wr, StepToolResult, t.Name)
	if ts.bytesSent+len(wrapped) > lim.totalBytes {
		ts.leftOut = true
		record("size limit reached", act("skipped"))
		return fail("The total size of tool results for this question was reached, so this result was not sent. Answer from what you have.")
	}
	ts.bytesSent += len(wrapped)
	if wr.Outcome == OutcomeMasked {
		outcome = "masked"
	}
	// the table is the box's: from the newest list result that went to the model whole
	if outcome == "ok" && out.Table != nil {
		ts.table = out.Table
	}
	if outcome == "ok" {
		ts.cite(out.Cite)
	}
	record(summary, act(outcome))
	res.Content = wrapped
	return res
}

// recorded is the arguments of a lookup of lines as the AI log and the answer keep them: through the personal-data hook, which the call
// itself does not go through.
func (ts *toolSession) recorded(ctx context.Context, hooks *HookRunner, args string) string {
	hctx, cancel := context.WithTimeout(ctx, ts.svc.hookTimeout())
	defer cancel()
	r, err := hooks.RunPersonalData(hctx, args)
	if err != nil || r.Outcome == OutcomeBlocked || r.Outcome == OutcomeHeld {
		return "[holds personal data]"
	}
	return r.Text
}

// linesResult is the result of a lookup of log lines as the model gets it: cut after a whole line at the size of one result, checked
// line by line (checkLines) and fenced. A hook never withholds it whole.
func (ts *toolSession) linesResult(ctx context.Context, hooks *HookRunner, prompt Prompt, tool string, out toolOut, res provider.ToolResult,
	record func(string, *ActivityTool), act func(string) *ActivityTool) provider.ToolResult {
	lim := limitsOf(ts.job)
	text := out.Text
	if len(text) > lim.resultBytes {
		text = text[:max(strings.LastIndexByte(text[:lim.resultBytes+1], '\n'), 0)] + "\n[result truncated]"
		ts.leftOut = true
	}
	hctx, cancel := context.WithTimeout(ctx, ts.svc.hookTimeout())
	chk, err := hooks.checkLines(hctx, text, ts.svc.cfg.MaskLine)
	cancel()
	if err != nil {
		return ts.withheld(res, record, act, "could not be checked in time", "the hooks")
	}
	ts.addHits(HookResult{Hits: chk.Hits}, StepToolResult, tool)
	wrapped, err := wrapLines(prompt, tool, chk.Text)
	if err != nil {
		return ts.withheld(res, record, act, "could not be passed on safely", "the hooks")
	}
	if ts.bytesSent+len(wrapped) > lim.totalBytes {
		ts.leftOut = true
		record("size limit reached", act("skipped"))
		res.Content, res.IsError = "The total size of tool results for this question was reached, so this result was not sent. Answer from what you have.", true
		return res
	}
	ts.bytesSent += len(wrapped)
	ts.seen.show(chk.Text) // only now is it sent: a number is good for what the model really got
	ts.linesWithheld, ts.linesRead = ts.linesWithheld+chk.Withheld+out.Withheld, true
	outcome := "ok"
	if out.IsError {
		res.IsError, outcome = true, "error"
	} else if chk.Masked || chk.Withheld > 0 {
		outcome = "masked"
	} else if out.Table != nil {
		ts.table = out.Table // a table of lines a rule acted on is not kept
	}
	ts.cite(out.Cite)
	record(out.Summary+withheldNote(chk.Withheld+out.Withheld), act(outcome))
	res.Content = wrapped
	return res
}

// fencedFailure is the error text of a connection as the model may read it: through the before-AI hooks and the personal-data hook,
// between the data markers of the call. ok is false when a hook stopped it or could not run: the model then only learns the read failed.
func (ts *toolSession) fencedFailure(ctx context.Context, hooks *HookRunner, prompt Prompt, tool, text string) (string, bool) {
	hctx, cancel := context.WithTimeout(ctx, ts.svc.hookTimeout())
	defer cancel()
	chk, err := hooks.Run(hctx, BeforeAI, cleanUntrusted(text))
	if err != nil || chk.Outcome == OutcomeBlocked || chk.Outcome == OutcomeHeld {
		ts.addHits(chk, StepToolResult, tool)
		return "", false
	}
	ts.addHits(chk, StepToolResult, tool)
	wrapped, wr, err := WrapToolResult(hctx, hooks, prompt, tool, chk.Text)
	ts.addHits(wr, StepToolResult, tool)
	if err != nil || wr.Outcome == OutcomeBlocked || wr.Outcome == OutcomeHeld {
		return "", false
	}
	return wrapped, true
}

func (ts *toolSession) withheld(res provider.ToolResult, record func(string, *ActivityTool), act func(string) *ActivityTool, why, who string) provider.ToolResult {
	record("withheld by hook "+who, act("withheld"))
	res.Content = fmt.Sprintf("[This result %s (%s) and was not sent. Tell the person that the box held it back.]", why, who)
	res.IsError = true
	return res
}

// parseObject reads the arguments of a connection tool: one JSON object. The reader (core/conn/read) checks the names, types and sizes
// against the tool's own schema and refuses what does not fit; this is the edge of the box.
func parseObject(raw json.RawMessage) (map[string]any, error) {
	if len(raw) > askMaxArgs {
		return nil, errBadArgs{"the arguments are too long"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil || dec.More() {
		return nil, errBadArgs{"the arguments must be one JSON object"}
	}
	return m, nil
}

// argsNote is what the activity row says of a call: a short scrubbed form of the arguments, their hash and how it ended. Never the
// result.
func argsNote(shown, outcome string) string {
	return fmt.Sprintf("%s [%s #%s]", SummarizeArgs(shown), outcome, HashContent(shown)[:10])
}

// canonicalJSON writes the arguments of a call as one JSON object with sorted keys and no escaping of readable characters.
func canonicalJSON(raw json.RawMessage, limit int) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "{}", nil
	}
	if len(raw) > limit {
		return "", errBadArgs{"the arguments are too long"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil || dec.More() {
		return "", errBadArgs{"the arguments must be one JSON object"}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return "", errBadArgs{"the arguments must be one JSON object"}
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// converse is the model side of the loop: it asks, runs the tools the model calls, and asks again until the model answers with text.
// Every turn goes through the router, so the privacy rule and the caps apply to each one (INV-3, INV-4): a turn that carries tool
// results is a turn that carries internal data. The tokens of all turns are added; the other fields are those of the last answer.
func (s *Service) converse(ctx context.Context, spec JobSpec, hooks *HookRunner, prompt Prompt, req provider.Request) (CallResult, error) {
	ts := spec.tools
	ts.hooks = hooks
	ts.reply, ts.check = spec.Answer, spec.Check
	lim := limitsOf(spec.Job)
	timeout := s.cfg.AskTimeout
	if timeout <= 0 {
		timeout = runTime(spec.Job, s.mayRunInside(spec.Job))
	}
	lctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req.Tools = ts.defs()
	// Providers differ on structured output together with tools (Gemini 2.x refuses the pair), so a job with a schema asks for the
	// JSON in its task and its strict Check reads the last answer.
	req.Schema = nil
	msgs := append([]provider.Message(nil), req.Messages...)
	var (
		last     CallResult
		attempts []Attempt
		usage    provider.Usage
	)
	merged := func() CallResult {
		out := last
		out.Attempts = attempts
		out.Response.Usage = usage
		return out
	}
	turns := lim.rounds + 2
	for turn := range turns {
		req.Messages, req.CacheTurns = msgs, turn < turns-1
		res, err := s.router.Call(lctx, spec.Job, req)
		attempts = append(attempts, res.Attempts...)
		if err != nil && turn == 0 && spec.Answer != nil && lctx.Err() == nil && toolsRefused(res) {
			ts.noTools = true
			only, oerr := s.router.Call(lctx, spec.Job, answerOnly(req, spec.Answer))
			only.Attempts = append(attempts, only.Attempts...)
			if oerr == nil && spec.LogRun && spec.promptCut(answerOnly(req, spec.Answer), only.Response.Usage.InputTokens) {
				oerr = errPromptCut()
			}
			return only, oerr
		}
		if err != nil {
			// a turn cut at the limit whose retry could not be made still spent its tokens
			usage = usage.Plus(res.Response.Usage)
			if lctx.Err() != nil && ctx.Err() == nil {
				err = errAskDeadline
			}
			return merged(), err
		}
		usage = usage.Plus(res.Response.Usage)
		last = res
		if spec.LogRun && spec.promptCut(req, res.Response.Usage.InputTokens) {
			return merged(), errPromptCut()
		}
		calls := res.Response.ToolCalls
		if res.Response.Stop == provider.StopMaxTokens { // cut at the output limit even after the router's retry: the calls in it may be
			return merged(), nil // half written, so none runs; RunJob names the cut answer
		}
		ts.last = turn == turns-1
		if len(calls) == 0 {
			// a job that answers by its tool: words that are not the answer are sent back once
			text := res.Response.Text
			if ts.reply == nil || ts.repaired || ts.last || strings.TrimSpace(text) == "" || ts.check == nil || ts.check(unfence(text)) == nil {
				return merged(), nil
			}
			ts.repaired = true
			msgs = append(msgs, provider.Message{Role: provider.RoleAssistant, Text: text, Raw: res.Response.Raw},
				provider.Message{Role: provider.RoleUser, Text: "An answer in words is not read. Give your answer by calling " + ts.reply.Name + "."})
			continue
		}
		ends := slices.ContainsFunc(calls, func(c provider.ToolCall) bool { return c.Name == ts.ending() })
		if ts.last && !ends && strings.TrimSpace(res.Response.Text) != "" {
			return merged(), nil
		}
		if ts.last && !ends {
			return merged(), ErrBadOutput // the last turn still asks for tools and says nothing
		}
		ts.spent = turn > 0 && usage.InputTokens+2*res.Response.Usage.InputTokens > lim.inputTokens
		msgs = append(msgs, provider.Message{Role: provider.RoleAssistant, Text: res.Response.Text, ToolCalls: calls, Raw: res.Response.Raw})
		results := make([]provider.ToolResult, 0, len(calls))
		for i, tc := range calls {
			results = append(results, ts.runCall(lctx, hooks, prompt, tc, turn, i))
			if ts.answer != "" {
				break // the run has its answer: nothing more runs
			}
		}
		if ts.answer != "" { // accepted: its answer is the answer, no turn more
			last.Response.Text, last.Response.Stop = ts.answer, provider.StopEnd
			return merged(), nil
		}
		if ts.last { // the commands were refused and no turn is left: the words that came with them, if any
			if strings.TrimSpace(res.Response.Text) != "" {
				return merged(), nil
			}
			return merged(), ErrBadOutput
		}
		msgs = append(msgs, provider.Message{Role: provider.RoleTool, ToolResults: results})
	}
	return merged(), ErrBadOutput
}

// noToolsNote ends the message of a call that offers no tool.
const noToolsNote = "\n\nThere are no tools in this call, so you cannot look anything up: answer with the JSON document that the format asks for, and nothing else."

// answerOnly is req as one request that asks for the answer as structured output, with no tools: for a job without lookups, and for a
// model that takes none.
func answerOnly(req provider.Request, a *AnswerTool) provider.Request {
	req.Tools, req.CacheTurns = nil, false
	req.Schema = &provider.Schema{Name: a.Name, JSON: a.Schema}
	first := req.Messages[0]
	first.Text += noToolsNote
	req.Messages = []provider.Message{first}
	return req
}

// mayRunInside says a profile that may answer a run of job, the fallback too, runs inside the network.
func (s *Service) mayRunInside(job Job) bool {
	cands, _ := s.router.Candidates(job)
	return slices.ContainsFunc(cands, func(p Profile) bool { return p.Location == LocationInternal })
}

// areaOf is the area a read_box call names, for the page; "" when it names none of them.
func areaOf(tc provider.ToolCall) string {
	var a struct {
		Area string `json:"area"`
	}
	if tc.Name != readBoxTool || json.Unmarshal(tc.Arguments, &a) != nil || !slices.Contains(AskAreas(), a.Area) {
		return ""
	}
	return a.Area
}

// note says, for the activity row, how many calls were made and how many did not run (counts only).
func (ts *toolSession) note() string {
	if ts == nil || len(ts.tools) == 0 && len(ts.calls) == 0 { // a run that offers no lookup has none to count
		return ""
	}
	held, refused := 0, 0
	for _, c := range ts.calls {
		switch {
		case strings.HasPrefix(c.Result, "withheld"):
			held++
		case c.Result == "not available" || c.Result == "limit reached" || c.Result == "size limit reached" || c.Result == "invalid arguments" || c.Result == "error":
			refused++
		}
	}
	n := " with " + plural(len(ts.calls), "tool call", "tool calls")
	if held > 0 {
		n += fmt.Sprintf(", %d held back by a hook", held)
	}
	if refused > 0 {
		n += fmt.Sprintf(", %d did not run", refused)
	}
	return n
}

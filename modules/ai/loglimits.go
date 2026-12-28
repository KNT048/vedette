package ai

// What bounds one run of a job with tools, and what the two log jobs (the AI watch, job log-digest, and the AI check, job
// log-investigate) have of their own: they read far more than a question does, nobody waits for them, and they must notice a model
// that was sent more than it read.

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/ai/provider"
)

// loopLimits bound one run of the tool loop.
type loopLimits struct {
	calls, rounds, perTurn  int // lookups in all, turns in which they run, lookups of one turn
	resultBytes, totalBytes int // what one lookup returns, and all of them together
	inputTokens             int // input of all turns: no further lookup turn past it
	timeout                 time.Duration
}

func limitsOf(job Job) loopLimits {
	switch job {
	case JobLogDigest: // the AI watch, and the test of its model
		return loopLimits{calls: 10, rounds: 6, perTurn: askMaxCallsPerTurn, resultBytes: 24 << 10, totalBytes: 96 << 10, inputTokens: 120_000, timeout: 4 * time.Minute}
	case JobLogInvestigate: // the AI check, and the second run of a finding
		return loopLimits{calls: 16, rounds: 10, perTurn: askMaxCallsPerTurn, resultBytes: 24 << 10, totalBytes: 144 << 10, inputTokens: 200_000, timeout: 5 * time.Minute}
	}
	// a question: twice the results of one page of a box's list, 64 KiB in all
	return loopLimits{calls: 12, rounds: 6, perTurn: askMaxCallsPerTurn, resultBytes: 2 * askResultBytes, totalBytes: 2 * askTotalBytes, inputTokens: 80_000, timeout: askDefaultTimeout}
}

// A model inside the network runs on the customer's own machine, often without a graphics card, and reads a long prompt in minutes: the
// log jobs, which nobody waits for, give it this long for one request and for one run.
const (
	internalCallWait = 8 * time.Minute
	internalRunTime  = 20 * time.Minute
)

func isLogJob(job Job) bool { return job == JobLogDigest || job == JobLogInvestigate }

// runTime bounds one run in all: every model turn and every lookup.
func runTime(job Job, internal bool) time.Duration {
	if internal && isLogJob(job) {
		return internalRunTime
	}
	return limitsOf(job).timeout
}

// callFloor is the least time one request of job to profile p may take; 0: the router's own.
func callFloor(job Job, p Profile) time.Duration {
	if isLogJob(job) && p.Location == LocationInternal {
		return internalCallWait
	}
	return 0
}

// logMemoryChars is the most an administrator's notes add to a call of a log job.
const logMemoryChars = 2000

// capped keeps the newest notes whose lines fit n characters.
func (m memCall) capped(n int) memCall {
	if len(m.ids) == 0 {
		return m
	}
	lines := strings.Split(m.block.Text, "\n")
	if len(lines) != len(m.ids) { // never: a note is one line
		return memCall{names: m.names, left: m.left, leftNames: m.leftNames}
	}
	from, size := len(lines), 0
	for from > 0 {
		c := utf8.RuneCountInString(lines[from-1]) + 1
		if size+c > n+1 {
			break
		}
		from, size = from-1, size+c
	}
	out := m
	out.ids = slices.Clone(m.ids[from:])
	out.block.Text = strings.Join(lines[from:], "\n")
	return out
}

// ErrPromptCut is a run whose model reported far fewer input tokens than it was sent: its server cut the prompt, so whatever it
// answered was not read from all of it. It is never used.
var ErrPromptCut = errors.New("ai: the model did not read the whole prompt")

func errPromptCut() error {
	return fmt.Errorf("%w: %w", ErrPromptCut, apierr.New(http.StatusBadGateway, "ai_cut_off", "This model reads too little at once (at least 32,000 tokens are needed), so its answer was not used. Use a model with a larger context, or raise the context size of its server."))
}

// promptCutSize is the size below which a prompt is not judged: no server cuts a prompt of a thousand tokens.
const promptCutSize = 6 * 1000

// promptCut says the provider read far less than was sent: fewer tokens than one per six characters of the instructions, the messages
// and the lookup results (a token is three or four characters of log text; the definitions of the tools are not counted). The case of
// full size of a model's test is the box's own text, so its first request, the case alone, is judged by one per four. A provider that reports no input is not judged.
func (spec JobSpec) promptCut(req provider.Request, inputTokens int) bool {
	per := 6
	if spec.fullRead && len(req.Messages) == 1 {
		per = 4
	}
	n := utf8.RuneCountInString(req.System)
	for _, m := range req.Messages {
		n += utf8.RuneCountInString(m.Text)
		for _, c := range m.ToolCalls {
			n += len(c.Arguments)
		}
		for _, t := range m.ToolResults {
			n += utf8.RuneCountInString(t.Content)
		}
	}
	return inputTokens > 0 && n > promptCutSize && inputTokens < n/per
}

// sentError names the model a run of the logs that failed was asked of.
type sentError struct {
	to  modelRef
	err error
}

func (e *sentError) Error() string { return e.err.Error() }
func (e *sentError) Unwrap() error { return e.err }

// sentTo adds to the error of a log job's run the model it was asked of: for a prompt that was cut the one that answered, else the
// first a request went to. An error before anything was sent names none.
func (spec JobSpec) sentTo(res CallResult, answered bool, err error) error {
	if !spec.LogRun || err == nil {
		return err
	}
	if answered {
		return &sentError{modelRef{res.ProfileID, res.Model}, err}
	}
	for _, a := range res.Attempts {
		if !a.Skipped {
			return &sentError{modelRef{a.ProfileID, a.Model}, err}
		}
	}
	return err
}

package ai

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Text of the logs on its way to a model (SourceLogLines: the data blocks of the log jobs and the results of the lookups of lines). A log
// line is full of numbers, names and addresses that the built-in checks of personal data and of the topic would stop or mask, and anybody
// who can reach the network can write one; so those checks do not read it, and no line stops a run.

// withheldLine stands for a line a hook of the company stopped.
const withheldLine = "(a line a company rule withheld)"

// linesCheck is text of the logs as it may go to the model.
type linesCheck struct {
	Text     string
	Withheld int  // lines a company rule stopped or held, each replaced
	Masked   bool // a company rule masked part of a line
	Hits     []HookHit
}

// checkLines checks text of the logs, which the logs masked already: mask (their masking, run again; nil = none) and the masking of device
// secrets run on it whatever the switches say, and the administrator's own before_ai hooks read it line by line. A line they stop or hold
// is left out and counted. An error means the text must not go: the hooks could not finish.
func (r *HookRunner) checkLines(ctx context.Context, text string, mask func(string) string) (linesCheck, error) {
	text = cleanUntrusted(text)
	if mask != nil {
		lines := strings.Split(text, "\n")
		for i, l := range lines {
			lines[i] = mask(l)
		}
		text = strings.Join(lines, "\n")
	}
	// line by line: a line of the logs was written by anybody, and nothing it holds (an opening key header) may reach past its end
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		secrets, err := secretDef.find(ctx, &scanText{orig: l})
		if err != nil {
			return linesCheck{}, err
		}
		lines[i] = maskSpans(l, secrets)
	}
	out := linesCheck{Text: strings.Join(lines, "\n")}
	own := func(d hookDef) bool { return d.when == BeforeAI && d.kind == KindCustom }
	if !slices.ContainsFunc(r.defs, own) {
		return out, nil
	}
	for i, l := range lines {
		res, err := r.run(ctx, l, own)
		if errors.Is(err, ErrHookInputTooLarge) {
			lines[i], out.Withheld = withheldLine, out.Withheld+1
			continue
		}
		if err != nil {
			return linesCheck{}, err
		}
		for _, h := range res.Hits {
			if !slices.Contains(out.Hits, h) {
				out.Hits = append(out.Hits, h)
			}
		}
		switch res.Outcome {
		case OutcomeBlocked, OutcomeHeld:
			lines[i], out.Withheld = withheldLine, out.Withheld+1
		case OutcomeMasked:
			lines[i], out.Masked = res.Text, true
		}
	}
	out.Text = strings.Join(lines, "\n")
	return out, nil
}

// withheldNote says how many lines a company rule kept from the model, for a row or a line of an answer; "" for none.
func withheldNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" (%s withheld by a company rule)", plural(n, "line", "lines"))
}

package sensoractive

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/run"
)

// reasonCodes reads every string constant of the package's sources named Why… or reason… (the codes IdentifyDevice puts in
// Identification.Why, and the refusal reasons it passes through), so a new code without words fails TestEveryReasonHasWords.
func reasonCodes(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	named := regexp.MustCompile(`^(Why|reason)[A-Z]`)
	out := map[string]string{}
	for _, en := range entries {
		if n := en.Name(); en.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, en.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, sp := range g.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if !named.MatchString(n.Name) || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					out[n.Name] = v
				}
			}
		}
	}
	return out
}

// codeLike is a raw code in a sentence: a word with an underscore (needs_consent, out_of_scope, no_version).
var codeLike = regexp.MustCompile(`[a-z]+_[a-z_]+`)

// Every code a person's device check can end with (the probe outcomes of results.go, the refusal reasons of the policy, the box and
// the consent) has its own words, and no line the run page shows carries a raw code: a reason the package does not know reads as a
// refusal in words too.
func TestEveryReasonHasWords(t *testing.T) {
	codes := reasonCodes(t)
	for _, want := range []string{"WhyNoVersion", "WhyTimedOut", "reasonNeedsConsent", "reasonMoved", "reasonOutOfScope", "reasonBox"} {
		if _, ok := codes[want]; !ok {
			t.Fatalf("the source scan did not find %s (found %v): the test reads no code", want, codes)
		}
	}
	// The inventory's ScanPolicy reasons a check can pass on (inventory.Reason*; not imported here) are named too.
	inventory := []string{"declared_by_hand", "no_ip", "scanning_off", "scope_not_confirmed", "out_of_scope", "fragile_passive_only",
		"unclassified_passive_only", "box", "regular_scan_never"}
	all := map[string]string{}
	for n, v := range codes {
		all[v] = n
	}
	for _, v := range inventory {
		if _, ok := all[v]; !ok {
			all[v] = "inventory." + v
		}
	}
	for code, name := range all {
		_, refusal := refusalClauses[code]
		_, outcome := outcomeWords[code]
		if !refusal && !outcome {
			t.Errorf("%s (%q) has no words: add it to refusalClauses or outcomeWords", name, code)
		}
		line := whyWords(code)
		if strings.Contains(line, code) && strings.Contains(code, "_") || codeLike.MatchString(line) {
			t.Errorf("%s: %q shows a raw code", name, line)
		}
		if r := identResult(Identification{Why: code}, nil); r.Status != run.Done && (r.Error == "" || codeLike.MatchString(r.Error)) {
			t.Errorf("%s: the run ends %q, %q", name, r.Status, r.Error)
		}
	}
	if got := whyWords("some_new_reason"); got != "Not checked: "+refusalUnknown {
		t.Errorf("an unknown reason reads %q", got)
	}
}

// A person's check refused for want of consent (forgotten by a restart) or because the device moved says what to do and failed; a
// scan that ran to its end is done with its words, one cut short partly done.
func TestIdentResultSaysWhatToDo(t *testing.T) {
	for _, c := range []struct {
		why    string
		status run.Status
		has    []string
	}{
		{reasonNeedsConsent, run.Failed, []string{"Not checked", "confirm", "restart", "Pick the device again"}},
		{reasonMoved, run.Failed, []string{"Not checked", "changed address", "Pick it again"}},
		{reasonOutOfScope, run.Failed, []string{"Not checked", "automatic scope"}},
		{WhyNoVersion, run.Done, []string{"Checked", "no service gave its product or version", "still compared"}},
		{WhyOSGuess, run.Done, []string{"Checked", "only guessed", "A guess is not compared", "still compared"}},
		{WhyExtraOnly, run.Done, []string{"Checked", "extra ports"}},
		{WhyFiltered, run.Partial, []string{"Checked, but incomplete"}},
		{WhyTimedOut, run.Partial, []string{"Checked, but incomplete"}},
		{WhyUnavailable, run.Failed, []string{"The scan worker is not available"}},
		{WhyHostDown, run.Done, []string{"did not answer"}},
	} {
		r := identResult(Identification{Why: c.why}, nil)
		if r.Status != c.status {
			t.Errorf("%s: status %q, want %q", c.why, r.Status, c.status)
		}
		for _, h := range c.has {
			if !strings.Contains(r.Error, h) {
				t.Errorf("%s: %q does not say %q", c.why, r.Error, h)
			}
		}
	}
}

// A window's check the policy refused names the rule (a code the package knows), else says the general sentence; both are ErrBlocked.
func TestBlockedWordsNameTheRule(t *testing.T) {
	err := fmt.Errorf("check: %w", blockedBy(reasonNever))
	if !errors.Is(err, ErrBlocked) {
		t.Fatal("a blocked error is not ErrBlocked")
	}
	if got := blockedWords(err); got != "Not checked: "+refusalClauses[reasonNever] {
		t.Errorf("blocked by never reads %q", got)
	}
	for _, e := range []error{blockedBy("rate_too_low"), ErrBlocked} {
		if got := blockedWords(e); got != "Not checked: the device's safety rules or the scope do not allow it" || codeLike.MatchString(got) {
			t.Errorf("%v reads %q", e, got)
		}
	}
}

// A check that ran ends done whatever it could identify, one cut short partly done, and only a check that sent nothing (a refusal, no
// scan worker) fails: every code of the package has its status, so a new outcome cannot fall into "failed" unseen.
func TestEveryWhyHasItsStatus(t *testing.T) {
	want := map[string]run.Status{
		WhyHostDown: run.Done, WhyExtraOnly: run.Done, WhyNoOpenPorts: run.Done, WhyNoVersion: run.Done, WhyOSGuess: run.Done,
		WhyOSUnsure: run.Done, WhyOSNoPatch: run.Done, WhyGentleOnly: run.Done, WhyFiltered: run.Partial, WhyTimedOut: run.Partial,
		WhyUnavailable: run.Failed,
	}
	for name, code := range reasonCodes(t) {
		st, ok := want[code]
		if !ok {
			if !strings.HasPrefix(name, "reason") {
				t.Errorf("%s (%q) has no expected status here: add it", name, code)
				continue
			}
			st = run.Failed // a refusal: nothing was sent
		}
		if got := identResult(Identification{Why: code}, nil); got.Status != st || got.Error == "" {
			t.Errorf("%s: ends %q with %q, want %q with words", name, got.Status, got.Error, st)
		}
	}
}

// The words are stored with the run, so an outcome says only what this one scan saw: never what the device as a whole has or lacks
// (its software may come from a person, an agent or SNMP, and a person may add it later), and never a to-do that may already be done.
func TestOutcomeWordsSayOnlyWhatTheScanSaw(t *testing.T) {
	for code, w := range outcomeWords {
		low := strings.ToLower(w)
		for _, bad := range []string{"nothing is compared", "nothing to compare", "no software could be identified"} {
			if strings.Contains(low, bad) {
				t.Errorf("%s: %q claims %q of the whole device", code, w, bad)
			}
		}
		for _, s := range strings.Split(w, ". ") {
			if strings.HasPrefix(s, "Add ") || strings.HasPrefix(s, "Install ") {
				t.Errorf("%s: %q tells the person to do something that may be done already", code, w)
			}
		}
	}
	// every sentence ends whole: its last clause has a verb after its subject, never a trailing "is" or "or"
	for code, w := range outcomeWords {
		last := w[strings.LastIndex(w, " ")+1:]
		if slices.Contains([]string{"is", "are", "or", "and", "the", "a", "by", "with"}, last) {
			t.Errorf("%s ends mid-sentence: %q", code, w)
		}
	}
	for _, code := range []string{WhyNoVersion, WhyOSGuess, WhyOSUnsure, WhyNoOpenPorts, WhyGentleOnly, WhyExtraOnly} {
		if !strings.Contains(outcomeWords[code], otherSources) {
			t.Errorf("%s does not say that software from other sources is still compared: %q", code, outcomeWords[code])
		}
	}
}

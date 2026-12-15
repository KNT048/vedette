package sensoractive

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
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

// A person's check refused for want of consent (forgotten by a restart) or because the device moved says what to do, and keeps its
// status; the outcomes keep theirs.
func TestIdentResultSaysWhatToDo(t *testing.T) {
	for _, c := range []struct {
		why    string
		status run.Status
		has    []string
	}{
		{reasonNeedsConsent, run.Failed, []string{"Not checked", "confirm", "restart", "Pick the device again"}},
		{reasonMoved, run.Failed, []string{"Not checked", "changed address", "Pick it again"}},
		{reasonOutOfScope, run.Failed, []string{"Not checked", "automatic scope"}},
		{WhyNoVersion, run.Failed, []string{"Checked", "no service gave its product or version"}},
		{WhyUnavailable, run.Failed, []string{"The scan worker is not available"}},
		{WhyHostDown, run.Done, nil},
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

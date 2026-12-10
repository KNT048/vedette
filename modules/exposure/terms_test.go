package exposure

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The terms the mock shows are the backend's: contract.ts holds the same version and texts.
func TestTermsMatchTheContractOfTheGUI(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../web/src/features/exposure/contract.ts")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	str := func(name string) string {
		m := regexp.MustCompile(name + ` = '((?:[^'\\]|\\.)*)'`).FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("contract.ts has no %s", name)
		}
		return strings.NewReplacer(`\'`, `'`, `\n`, "\n").Replace(m[1])
	}
	if str("TERMS_VERSION") != TermsVersion || str("TERMS_TEMPLATE") != termsTemplate || str("TERMS_TEMPLATE_DOMAIN") != termsTemplateDomain {
		t.Fatal("contract.ts terms differ from the backend (modules/exposure/terms.go)")
	}
	if strings.Contains(src, "TERMS_DISRUPTIVE") {
		t.Fatal("contract.ts still has a separate sentence for the disruptive checks: they are part of the terms text")
	}
}

// Changing the terms without a new version would show words under a version nobody saw: the text of each version is pinned.
func TestTermsTextIsPinnedToItsVersion(t *testing.T) {
	t.Parallel()
	pinned := map[string]string{
		// From 2026-11-26 the disruptive checks are a paragraph of the templates, not a third text: the hash is of the two templates.
		"2026-11-26": "50b07fc3842602a5798e34da7c15cd092b34e74b3712ccdba3ba677616ddd50f",
		"2026-12-01": "3267e02db4c4c7b71a0a8ba2b038ba26fa04c74f56333c26ca7cc57a7d3aa3e5",
		"2026-12-11": "a48d86aab07d2ae2daf74fc25d2d19b8543bb596e0804b7cf12109fcce3a6f9a",
	}
	sum := sha256.Sum256([]byte(termsTemplate + "\x00" + termsTemplateDomain))
	if got := pinned[TermsVersion]; got != hex.EncodeToString(sum[:]) {
		t.Fatalf("the terms for version %s have hash %x: change TermsVersion (and contract.ts) when the text changes, then pin the new hash", TermsVersion, sum)
	}
}

// No user-facing text names a separate tick for the disruptive checks: they are part of the terms every target has.
func TestTerms_NoUserTextMentionsADisruptiveTick(t *testing.T) {
	t.Parallel()
	tick := regexp.MustCompile(`(?i)disruptive tick|disruptive checks (are )?(also )?ticked`)
	files := []string{"../../TERMS.md", "../../THIRD_PARTY_NOTICES.md"}
	locales, err := filepath.Glob("../../web/src/locales/en/*.json")
	if err != nil || len(locales) == 0 {
		t.Fatalf("locales: %v %v", locales, err)
	}
	for _, f := range append(files, locales...) {
		b, err := os.ReadFile(f) //nolint:gosec // G304: fixed repo documents and the English locales
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if m := tick.FindString(line); m != "" {
				t.Errorf("%s:%d still says %q: the disruptive checks are part of the terms", f, i+1, m)
			}
		}
	}
}

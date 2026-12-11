package ai_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

// A line the vendor's list leaves out that was first released after every fix it states: the answer says so by its ground and carries
// one dated sentence of the line's first release, which the box looks up like the quote. With the vendor's own rows the excerpts hold
// no such date, so an answer naming that ground goes to the web once for it; a dated sentence found nowhere the box can read (an
// excerpt's claim missing from the page the box holds) is not checked, and the quick answer does not stand alone. The facts (the line's
// first release day among them) change none of it: only a sentence of a page dates the line.
func TestResearch_ALaterLineRestsOnACheckedReleaseDate(t *testing.T) {
	const (
		listed   = "Quillfeather Mail 7.0 through 7.6 is affected; the issue is fixed in Quillfeather Mail 7.7."
		released = "Quillfeather Mail 9 was first released on March 18, 2014."
		fixDated = "Quillfeather Mail 7.7 was released on September 3, 2012 with the fix."
	)
	answer := func(v, rq, rurl string) string {
		b, _ := json.Marshal(ai.ResearchVerdict{Verdict: v, Confidence: "high", Basis: "inferred", FixedIn: "7.7", Line: "7", URL: "https://quillfeather.example/qsa",
			Quote: listed, Reason: "r", Trap: "later train", Ground: ai.GroundReleasedAfterFix, ReleaseQuote: rq, ReleaseURL: rurl, FixQuote: fixDated, FixURL: rurl})
		return string(b)
	}
	req := researchReq
	req.Product, req.Line, req.Versions, req.VendorRows, req.VendorPage = "Quillfeather Mail", "9", "9.2.1", true, true
	req.Facts = "Published: the CVE was published on 2012-08-01 (the day of its record, not of its fix).\n" +
		"Release line: quillfeather mail 9 was first released on 2014-03-18 (endoflife.date).\n" +
		"Fixes stated: NVD's or the vendor's own rows of quillfeather mail state the fixed releases 7.7."
	req.Pages = []ai.RefPage{{URL: "https://quillfeather.example/qsa", Status: "ok", Text: "Advisory for CVE-2099-81001.\n" + listed}}
	req.Excerpts = []ai.RefExcerpt{{Source: 1, URL: req.Pages[0].URL, Text: listed + "\n" + released}}
	for _, c := range []struct {
		name      string
		web       []string // the text the provider's web tools return
		second    string
		wantCheck string
	}{
		{"a dated sentence the web tools returned", []string{"Release history. " + released + " " + fixDated}, answer("not_affected", released, "https://example.com/sa"), ai.QuoteTool},
		{"an excerpt's date the box's page lacks", nil, answer("not_affected", released, ""), ai.QuoteNotFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := researchSetup(t, ai.ResearchBalanced, false)
			pageServer(t, a)
			var reqs []provider.Request
			a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
				reqs = append(reqs, r)
				text := answer("unsure", "", "")
				if r.Web != nil {
					text = c.second
				}
				return provider.Response{Text: text, Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd,
					Web: provider.WebUse{Fetched: []string{"https://example.com/sa"}, Texts: c.web}}, nil
			}
			ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
			if err != nil {
				t.Fatal(err)
			}
			if len(reqs) != 2 || !ans.Fallback || reqs[1].Web == nil {
				t.Fatalf("%d calls, fallback %v: an answer waiting for the line's release date did not go to the web once", len(reqs), ans.Fallback)
			}
			if ans.Ground != ai.GroundReleasedAfterFix || ans.ReleaseQuote != released || ans.ReleaseCheck != c.wantCheck || !ai.QuoteChecked(ans.QuoteCheck) {
				t.Errorf("ground %q release %q checked %q quote %q, want %s", ans.Ground, ans.ReleaseQuote, ans.ReleaseCheck, ans.QuoteCheck, c.wantCheck)
			}
			if ans.FixQuote != fixDated || ans.FixCheck != c.wantCheck {
				t.Errorf("the dated fix %q checked %q, want %s", ans.FixQuote, ans.FixCheck, c.wantCheck)
			}
			if got := ans.Steps[len(ans.Steps)-1].ReleaseCheck; got != c.wantCheck {
				t.Errorf("the step's release check %q", got)
			}
			if c.wantCheck == ai.QuoteNotFound && !strings.Contains(ans.Note, "escalating") {
				t.Errorf("an unchecked release date stood alone: note %q", ans.Note)
			}
			for _, want := range []string{"released_after_fix", "FIRST\n  RELEASED AFTER", "PARALLEL line", "release_quote", "fix_quote"} {
				if !strings.Contains(reqs[1].System, want) {
					t.Errorf("the task lacks %q", want)
				}
			}
			if s := string(reqs[0].Schema.JSON); !strings.Contains(s, `"ground"`) || !strings.Contains(s, `"release_quote"`) {
				t.Errorf("the schema lacks the ground: %s", s)
			}
		})
	}
}

// The ground is a closed list, and its dated sentence is capped like the quote: anything else is a bad answer.
func TestDefence_ResearchGroundIsAClosedList(t *testing.T) {
	for name, v := range map[string]ai.ResearchVerdict{
		"another ground":   {Ground: "released_long_ago"},
		"a release novel":  {Ground: ai.GroundReleasedAfterFix, ReleaseQuote: strings.Repeat("r", 900)},
		"an address novel": {Ground: ai.GroundReleasedAfterFix, ReleaseURL: "https://example.com/" + strings.Repeat("x", 2100)},
	} {
		t.Run(name, func(t *testing.T) {
			v.Verdict, v.Confidence, v.Basis, v.Quote, v.Reason, v.Trap = "not_affected", "high", "inferred", vendorSentence, "r", "t"
			b, _ := json.Marshal(v)
			a, _ := researchOnce(t, string(b))
			if _, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq); err == nil {
				t.Fatal("the answer was accepted")
			}
		})
	}
}

// The facts (the dates Vedette's own data holds) reach the model as a block of their own, and the box never finds a quote in them:
// neither the answer's quote nor its dated sentences, so no "not affected" rests on Vedette's own dates as if the record or a page said
// them. The same sentence in the digest is found there, and a request without facts sends no facts block.
func TestResearch_AQuoteFromTheFactsIsNeverFound(t *testing.T) {
	const (
		fact  = "Release line: quillfeather mail 9 was first released on 2014-03-18 (endoflife.date)."
		facts = "Published: the CVE was published on 2012-08-01 (the day of its record, not of its fix).\n" + fact
		label = "facts: dates the appliance holds"
	)
	b, _ := json.Marshal(ai.ResearchVerdict{Verdict: "not_affected", Confidence: "high", Basis: "inferred", FixedIn: "7.7", Line: "9", Quote: fact,
		Reason: "r", Trap: "later train", Ground: ai.GroundReleasedAfterFix, ReleaseQuote: fact, FixQuote: fact})
	for _, c := range []struct {
		name          string
		facts, digest string
		want          string
	}{
		{"copied from the facts", facts, "", ai.QuoteNotFound},
		{"the same sentence in the digest", "", "\n" + fact, ai.QuoteDigest},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := researchSetup(t, ai.ResearchEconomy, false)
			var reqs []provider.Request
			a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
				reqs = append(reqs, r)
				return provider.Response{Text: string(b), Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}, nil
			}
			req := researchReq
			req.Product, req.Line, req.Versions, req.VendorRows = "Quillfeather Mail", "9", "9.2.1", true
			req.Facts, req.Digest = c.facts, req.Digest+c.digest
			ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
			if err != nil {
				t.Fatal(err)
			}
			if ans.QuoteCheck != c.want || ans.ReleaseCheck != c.want || ans.FixCheck != c.want {
				t.Errorf("quote %s, release %s, fix %s: want %s", ans.QuoteCheck, ans.ReleaseCheck, ans.FixCheck, c.want)
			}
			msg := reqs[0].Messages[0].Text
			if sent := strings.Contains(msg, label); sent != (c.facts != "") || c.facts != "" && !strings.Contains(msg, fact) {
				t.Errorf("facts block sent %v, want %v", sent, c.facts != "")
			}
			if !strings.Contains(reqs[0].System, `Never copy a fact into "quote"`) {
				t.Error("the task does not say the facts are never a quote")
			}
			// the facts carry no fix's day, and the task says the publication day is none: the day a fix shipped is the vendor's to state
			for _, want := range []string{"NOT the day of its fix", "Within one release train compare version numbers",
				"only when its first release day (FACTS) is after the day the latest fix shipped",
				"never the CVE's publication day nor another line's first release day", "a day in the FACTS is not such a sentence"} {
				if !strings.Contains(reqs[0].System, want) {
					t.Errorf("the task lacks %q", want)
				}
			}
			for _, never := range []string{"judge which came first", "by the days the lines were first released", "the FACTS may give the day"} {
				if strings.Contains(reqs[0].System, never) {
					t.Errorf("the task still says %q", never)
				}
			}
		})
	}
}

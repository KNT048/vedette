package ai_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

// widgetTrains is the vendor's sentence that lists the fix of each of the product's trains.
const widgetTrains = "Widget 4.2.1, 4.3.5 and 4.4.2 fix the issue."

// claimsAnswer is an affected answer with the product's claims (any JSON value, as a model may write it) and a default.
func claimsAnswer(claims any, def, defQuote string) string {
	var v map[string]any
	b, _ := json.Marshal(ai.ResearchVerdict{Verdict: "affected", Confidence: "high", Basis: "stated", URL: "https://example.com/sa", Quote: vendorSentence,
		Reason: "r", Trap: "third-party CNA"})
	_ = json.Unmarshal(b, &v)
	v["product_claims"], v["default_status"], v["default_url"], v["default_quote"] = claims, def, "https://example.com/sa", defQuote
	b, _ = json.Marshal(v)
	return string(b)
}

// webAnswer answers with text, the provider's web tools having fetched https://example.com/sa (its document doc) and searched
// (snippets: text of other sites).
func webAnswer(text *string, doc *string, snippets ...string) func(context.Context, ai.Profile, provider.Request) (provider.Response, error) {
	return func(context.Context, ai.Profile, provider.Request) (provider.Response, error) {
		return provider.Response{Text: *text, Usage: provider.Usage{InputTokens: 1000, OutputTokens: 100}, Stop: provider.StopEnd,
			Web: provider.WebUse{Searches: 1, Fetched: []string{"https://example.com/sa"}, Texts: append([]string{*doc}, snippets...),
				Docs: []provider.WebDoc{{URL: "https://example.com/sa", Text: *doc}}}}, nil
	}
}

// While the box shares its research, the task asks for every train the sources state and the page's default, by schema: each claim's
// quote is looked up only in the cited page's own text the research read (a quote only a search snippet of another site has, a quote no
// page had, or a page the research never read, drops that claim alone), and a default without a quote the box finds stays unknown.
// While it does not, nothing of it is asked or kept.
func TestResearch_ProductClaimsOnlyWhileSharingEachQuoteChecked(t *testing.T) {
	t.Parallel()
	a := researchSetup(t, ai.ResearchEconomy, false)
	snippet := "Widget 3.9 and earlier releases are not affected."
	claims := []ai.ProductClaim{
		{Status: "affected", Fixed: "4.2.1", URL: "https://example.com/sa", Quote: widgetTrains},
		{Status: "affected", Fixed: "4.3.5", URL: "https://example.com/sa", Quote: widgetTrains},
		{Status: "affected", Fixed: "4.4.2", URL: "https://example.com/sa", Quote: widgetTrains},
		{Status: "unaffected", LastAffected: "3.9", URL: "https://example.com/sa", Quote: snippet}, // only in a search result of another site
		{Status: "affected", Fixed: "4.4.2", URL: "https://example.com/sa", Quote: "A sentence no page the research read has in it."},
		{Status: "affected", Fixed: "5.0.1", URL: "https://unread.example.net/notes", Quote: widgetTrains},
		{Status: "maybe", Fixed: "4.4.2", URL: "https://example.com/sa", Quote: widgetTrains},
	}
	text, doc := claimsAnswer(claims, "unaffected", ""), vendorSentence+" "+widgetTrains
	a.fake.research = webAnswer(&text, &doc, "forum.example.org: "+snippet)
	req := researchReq
	req.ProductClaims = true
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range ans.ProductClaims {
		got = append(got, c.Status+" "+c.Fixed+c.LastAffected+" "+c.QuoteCheck)
	}
	if strings.Join(got, ";") != "affected 4.2.1 tool;affected 4.3.5 tool;affected 4.4.2 tool" {
		t.Errorf("claims %v: want the three trains the page read states", got)
	}
	if ans.DefaultStatus != ai.ClaimUnknown || ans.DefaultQuote != "" {
		t.Errorf("default %q %q: a default without its sentence stays unknown", ans.DefaultStatus, ans.DefaultQuote)
	}
	sent := a.fake.reqs[len(a.fake.reqs)-1]
	if sent.Schema == nil || !strings.Contains(string(sent.Schema.JSON), `"product_claims"`) || !strings.Contains(sent.System, "EVERY release train") ||
		sent.MaxTokens <= 8000 {
		t.Errorf("the sharing box's request lacks the claims: schema %v, max tokens %d", sent.Schema != nil, sent.MaxTokens)
	}
	if !json.Valid(sent.Schema.JSON) {
		t.Error("the claims schema is not valid JSON")
	}

	// the default's sentence on the page read: kept with where the box found it
	others := "Other Widget releases are not affected."
	text, doc = claimsAnswer(claims[:1], "unaffected", others), vendorSentence+" "+widgetTrains+" "+others
	if ans, err = a.svc.Research(a.ctx(), "it@acme.example", req); err != nil {
		t.Fatal(err)
	}
	if ans.DefaultStatus != ai.ClaimUnaffected || ans.DefaultCheck != ai.QuoteTool || len(ans.ProductClaims) != 1 {
		t.Errorf("default %q (%s), %d claims", ans.DefaultStatus, ans.DefaultCheck, len(ans.ProductClaims))
	}

	// not sharing: neither asked nor kept, whatever the model answers
	req.ProductClaims = false
	if ans, err = a.svc.Research(a.ctx(), "it@acme.example", req); err != nil {
		t.Fatal(err)
	}
	sent = a.fake.reqs[len(a.fake.reqs)-1]
	if len(ans.ProductClaims) != 0 || ans.DefaultStatus != "" || strings.Contains(string(sent.Schema.JSON), "product_claims") ||
		strings.Contains(sent.System, "product_claims") {
		t.Errorf("not sharing: %d claims, default %q, the request asks for them: %v", len(ans.ProductClaims), ans.DefaultStatus,
			strings.Contains(sent.System, "product_claims"))
	}
}

// A malformed claim never costs the verdict: claims that are no list, an entry with a key of its own or a number for a bound, and a
// default that is no plain string are dropped alone, and the answer's verdict and quote stand.
func TestResearch_AMalformedClaimNeverCostsTheVerdict(t *testing.T) {
	t.Parallel()
	a := researchSetup(t, ai.ResearchEconomy, false)
	doc := vendorSentence + " " + widgetTrains
	good := map[string]any{"status": "affected", "introduced": "", "fixed": "4.2.1", "last_affected": "", "url": "https://example.com/sa", "quote": widgetTrains}
	extra := map[string]any{"status": "affected", "introduced": "", "fixed": "4.3.5", "last_affected": "", "url": "https://example.com/sa", "quote": widgetTrains,
		"note": "mine"}
	number := map[string]any{"status": "affected", "introduced": "", "fixed": 4.4, "last_affected": "", "url": "https://example.com/sa", "quote": widgetTrains}
	req := researchReq
	req.ProductClaims = true
	for name, c := range map[string]struct {
		claims any
		want   int
	}{
		"claims that are no list":    {"none", 0},
		"an entry with its own key":  {[]any{good, extra}, 1},
		"a number for a bound":       {[]any{number, good}, 1},
		"an entry that is no object": {[]any{"4.2.1", good}, 1},
		"claims that are null":       {nil, 0},
	} {
		text := claimsAnswer(c.claims, "unaffected", "")
		var v map[string]any
		_ = json.Unmarshal([]byte(text), &v)
		v["default_url"] = 7 // no plain string: the default is unknown
		b, _ := json.Marshal(v)
		text = string(b)
		a.fake.research = webAnswer(&text, &doc)
		ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if ans.Verdict != "affected" || ans.QuoteCheck != ai.QuoteTool || len(ans.ProductClaims) != c.want || ans.DefaultStatus != ai.ClaimUnknown {
			t.Errorf("%s: verdict %q (%s), %d claims, default %q", name, ans.Verdict, ans.QuoteCheck, len(ans.ProductClaims), ans.DefaultStatus)
		}
	}
}

// A profile the schema cannot force (the box's fetch tool, no schema) is told the claims' shape in words, and its answer is read the
// same way: a claim's quote on a reference page the box read is checked in that page's own text.
func TestResearch_ProductClaimsWithTheBoxsFetchTool(t *testing.T) {
	t.Parallel()
	a := newAPI(t)
	id := a.addProfile(internalBody("Local"))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"research-cves":{"primary":"`+id+`","fallback":null}}}`, 200, "")
	page := "https://acme.example/security/sa-1"
	var system string
	var schema bool
	a.fake.research = func(_ context.Context, _ ai.Profile, req provider.Request) (provider.Response, error) {
		system, schema = req.System, req.Schema != nil
		return provider.Response{Text: claimsAnswer([]ai.ProductClaim{{Status: "affected", Fixed: "4.2.1", URL: page, Quote: widgetTrains},
			{Status: "affected", Fixed: "4.3.5", URL: page, Quote: "Widget 4.3.5 fixes it, in words the page never had."}}, "unknown", ""),
			Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}, nil
	}
	req := researchReq
	req.ProductClaims = true
	req.Pages = []ai.RefPage{{URL: page, Status: "ok", Text: "Acme security advisory SA-1.\n" + vendorSentence + "\n" + widgetTrains}}
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
	if err != nil {
		t.Fatal(err)
	}
	if schema || !strings.Contains(system, `"product_claims": [{"status"`) || !strings.Contains(system, "EVERY release train") {
		t.Errorf("the task of a profile without schema lacks the claims' shape (schema sent: %v)", schema)
	}
	if len(ans.ProductClaims) != 1 || ans.ProductClaims[0].Fixed != "4.2.1" || ans.ProductClaims[0].QuoteCheck != ai.QuoteTool {
		t.Errorf("claims %+v: want the one on the page the box read", ans.ProductClaims)
	}
	if ans.DefaultStatus != ai.ClaimUnknown {
		t.Errorf("default %q", ans.DefaultStatus)
	}
}

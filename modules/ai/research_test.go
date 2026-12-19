package ai_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

func strongBody(name, key string) string {
	return `{"name":"` + name + `","kind":"anthropic","api_style":"anthropic","base_url":"https://api.anthropic.com","model":"claude-sonnet-5-5","api_key":"` + key + `","location":"cloud","monthly_budget":6000000}`
}

// researchSetup adds a quick and a strong profile and routes the research job to them (quick first); mode sets the research mode.
func researchSetup(t *testing.T, mode string, strong bool) *api {
	t.Helper()
	a := newAPI(t)
	quick := a.addProfile(`{"name":"Quick","kind":"anthropic","api_style":"anthropic","base_url":"https://api.anthropic.com","model":"claude-haiku-5-5","api_key":"` + keyA + `","location":"cloud","monthly_budget":6000000}`)["id"].(string)
	slot := `{"primary":"` + quick + `","fallback":null}`
	if strong {
		s := a.addProfile(strongBody("Strong", keyB))["id"].(string)
		slot = `{"primary":"` + quick + `","fallback":"` + s + `"}`
	}
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"research-cves":`+slot+`}}`, 200, "")
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"research_mode":"`+mode+`"}`, 200, "")
	return a
}

// layerAnswers answers each profile with its own verdict, and the provider's tools returning text (web mode).
type layerAnswers struct {
	mu    sync.Mutex
	by    map[string]string   // profile name -> the answer's JSON
	texts map[string][]string // profile name -> the text its web tools returned
	calls []string
}

func (l *layerAnswers) answer(_ context.Context, p ai.Profile, _ provider.Request) (provider.Response, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, p.Name)
	return provider.Response{Text: "Let me check.\n" + l.by[p.Name], Usage: provider.Usage{InputTokens: 1000, OutputTokens: 100}, Stop: provider.StopEnd,
		Web: provider.WebUse{Searches: 1, Fetched: []string{"https://example.com/sa"}, Texts: l.texts[p.Name]}}, nil
}

func verdict(v, conf, quote string) string {
	b, _ := json.Marshal(ai.ResearchVerdict{Verdict: v, Confidence: conf, Basis: "stated", URL: "https://example.com/sa", Quote: quote, Reason: "r", Trap: "third-party CNA"})
	return string(b)
}

const vendorSentence = "Widget releases 4.0 through 4.2.0 are affected; 4.2.1 fixes the issue."

var researchReq = ai.ResearchRequest{CVE: "CVE-2099-81001", Vendor: "acme", Product: "Widget", Line: "4", Versions: "4.1.3", Platforms: []string{"windows workstation"},
	Digest: "CVE CVE-2099-81001\nRecord assigner: vulncheck (not the vendor)\nCNA row: acme widget: affected 4.1.0 [cna, third-party]"}

// fetchReq is researchReq whose CVE record lists the addresses the fetch tests ask for: fetch_page opens only an address the job's data
// holds (TestDefence_FetchPageOpensOnlyAddressesFromTheData).
var fetchReq = func() ai.ResearchRequest {
	r := researchReq
	r.Digest += "\nReferences: https://lan.example/sa https://loop.example/sa https://127.0.0.1/sa https://10.1.2.3/sa https://example.com/to-lan " +
		"http://vendor.example/sa https://example.com/sa https://example.com/sa?product=widget"
	return r
}()

// Escalation per mode: balanced escalates an unsure or unchecked quick answer to the strong layer and keeps a checked one; economy is the
// quick layer only; thorough is the strong layer only; with no second profile balanced stays on the quick answer and says why.
func TestResearch_EscalationPerMode(t *testing.T) {
	cases := []struct {
		name, mode   string
		strongSlot   bool
		quick        string
		quickText    []string
		wantCalls    []string
		wantLayer    string
		wantNote     bool
		wantVerdict  string
		wantQuoteChk string
	}{
		{"balanced keeps a checked affected", ai.ResearchBalanced, true, verdict("affected", "high", vendorSentence), []string{"Page: " + vendorSentence},
			[]string{"Quick"}, ai.LayerQuick, false, "affected", ai.QuoteTool},
		{"balanced escalates unsure", ai.ResearchBalanced, true, verdict("unsure", "medium", ""), nil, []string{"Quick", "Strong"}, ai.LayerStrong, false, "affected", ai.QuoteTool},
		{"balanced escalates an unchecked not affected", ai.ResearchBalanced, true, verdict("not_affected", "high", "Only 3.x is affected by this flaw in the widget."), nil,
			[]string{"Quick", "Strong"}, ai.LayerStrong, false, "affected", ai.QuoteTool},
		{"economy is quick only", ai.ResearchEconomy, true, verdict("unsure", "low", ""), nil, []string{"Quick"}, ai.LayerQuick, false, "unsure", ai.QuoteNone},
		{"thorough is strong only", ai.ResearchThorough, true, verdict("unsure", "low", ""), nil, []string{"Strong"}, ai.LayerStrong, false, "affected", ai.QuoteTool},
		{"balanced without a second profile", ai.ResearchBalanced, false, verdict("unsure", "low", ""), nil, []string{"Quick"}, ai.LayerQuick, true, "unsure", ai.QuoteNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := researchSetup(t, c.mode, c.strongSlot)
			la := &layerAnswers{by: map[string]string{"Quick": c.quick, "Strong": verdict("affected", "high", vendorSentence)},
				texts: map[string][]string{"Quick": c.quickText, "Strong": {"The advisory says: " + vendorSentence}}}
			a.fake.research = la.answer
			ans, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(la.calls, c.wantCalls) {
				t.Errorf("calls %v, want %v", la.calls, c.wantCalls)
			}
			if ans.Layer != c.wantLayer || ans.Verdict != c.wantVerdict || ans.QuoteCheck != c.wantQuoteChk || (ans.Note != "") != c.wantNote {
				t.Errorf("answer layer %s verdict %s quote %s note %q", ans.Layer, ans.Verdict, ans.QuoteCheck, ans.Note)
			}
			if len(ans.Steps) != len(c.wantCalls) || ans.Tokens() != 1100*len(c.wantCalls) {
				t.Errorf("steps %+v tokens %d", ans.Steps, ans.Tokens())
			}
			for _, st := range ans.Steps {
				if st.ActivityID == "" || st.Web != "provider" || st.Searches != 1 || !slices.Equal(st.Pages, []string{"https://example.com/sa"}) {
					t.Errorf("step %+v", st)
				}
			}
			rows := a.activity()
			if len(rows) != len(c.wantCalls) || rows[0].Job != string(ai.JobResearchCVEs) {
				t.Errorf("activity %+v", rows)
			}
			req := a.fake.reqs[len(a.fake.reqs)-1]
			if req.Web == nil || req.Web.Searches == 0 || req.Web.Fetches == 0 {
				t.Errorf("web tools not capped: %+v", req.Web)
			}
			if !strings.Contains(req.Messages[0].Text, "4.1.3") || !strings.Contains(req.Messages[0].Text, "windows workstation") || !strings.Contains(req.System, "third-party CNA") {
				t.Error("the request lacks the version, the platform or the trap checklist")
			}
		})
	}
}

// pageServer serves the pages of the research tests, with hosts that resolve to private, loopback and public addresses.
func pageServer(t *testing.T, a *api) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/sa":
			_, _ = w.Write([]byte("<html><body><h1>CVE-2099-81001</h1><p>" + vendorSentence + "</p></body></html>"))
		case "/to-lan":
			http.Redirect(w, r, "https://lan.example/sa", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	a.svc.SetPageServer(srv, func(_ context.Context, host string) ([]netip.Addr, error) {
		if ip, err := netip.ParseAddr(host); err == nil {
			return []netip.Addr{ip}, nil
		}
		switch host {
		case "lan.example":
			return []netip.Addr{netip.MustParseAddr("192.168.1.10")}, nil
		case "loop.example":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
}

// The quote check: a quote in the text the provider's tools returned is checked there; one they did not return is looked up on a live
// fetch of the cited page by the box; one found nowhere is not_found, and balanced escalates it.
func TestResearch_QuoteCheckOnToolTextThenLiveFetch(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	pageServer(t, a)
	la := &layerAnswers{by: map[string]string{"Quick": verdict("affected", "high", vendorSentence)}, texts: map[string][]string{}}
	a.fake.research = la.answer
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq)
	if err != nil {
		t.Fatal(err)
	}
	if ans.QuoteCheck != ai.QuoteLive || !strings.Contains(ans.QuotedText, "4.2.1 fixes") {
		t.Errorf("live check: %s %q", ans.QuoteCheck, ans.QuotedText)
	}
	la.texts["Quick"] = []string{"Widget releases 4.0 through 4.2.0 are **affected**; 4.2.1 fixes the issue."} // folded: nbsp, Markdown
	if ans, _ = a.svc.Research(a.ctx(), "it@acme.example", researchReq); ans.QuoteCheck != ai.QuoteTool {
		t.Errorf("tool check: %s", ans.QuoteCheck)
	}
	la.texts["Quick"] = nil
	la.by["Quick"] = verdict("affected", "high", "A sentence the vendor never wrote about the widget at all.")
	if ans, _ = a.svc.Research(a.ctx(), "it@acme.example", researchReq); ans.QuoteCheck != ai.QuoteNotFound || ans.QuotedText != "" {
		t.Errorf("made-up quote: %s", ans.QuoteCheck)
	}
}

// A profile without web tools of its own gets the box's fetch_page tool: the box reads public HTTPS pages itself and refuses private,
// LAN and loopback addresses and a redirect to one, within the layer's page cap.
func TestResearch_FetchPageRefusesPrivateAddresses(t *testing.T) {
	a := newAPI(t)
	id := a.addProfile(internalBody("Local"))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"research-cves":{"primary":"`+id+`","fallback":null}}}`, 200, "")
	pageServer(t, a)
	var results []provider.ToolResult
	turn := 0
	a.fake.research = func(_ context.Context, _ ai.Profile, req provider.Request) (provider.Response, error) {
		if req.Web != nil || req.Schema != nil || len(req.Tools) != 1 || req.Tools[0].Name != "fetch_page" {
			t.Errorf("request: web %v schema %v tools %v", req.Web, req.Schema, req.Tools)
		}
		turn++
		if turn == 1 {
			var calls []provider.ToolCall
			for i, u := range []string{"https://lan.example/sa", "https://loop.example/sa", "https://127.0.0.1/sa", "https://10.1.2.3/sa", "https://example.com/to-lan", "http://vendor.example/sa", "https://example.com/sa"} {
				calls = append(calls, provider.ToolCall{ID: string(rune('a' + i)), Name: "fetch_page", Arguments: json.RawMessage(`{"url":"` + u + `"}`)})
			}
			return provider.Response{ToolCalls: calls, Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopToolUse}, nil
		}
		results = req.Messages[len(req.Messages)-1].ToolResults
		return provider.Response{Text: "```json\n" + verdict("affected", "high", vendorSentence) + "\n```", Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopEnd}, nil
	}
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", fetchReq)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 7 {
		t.Fatalf("%d results", len(results))
	}
	// economy is not set: balanced; the quick layer's box tool may read 3 pages (its 2 pages and its 1 search), so the last calls hit
	// the cap
	for i, r := range results[:3] {
		if !r.IsError || !strings.Contains(r.Content, "public internet address") {
			t.Errorf("call %d: %v %q, want a refused private address", i, r.IsError, r.Content)
		}
	}
	for i, r := range results[3:] {
		if !r.IsError || strings.Contains(r.Content, vendorSentence) {
			t.Errorf("call %d past the cap or refused: %v %q", i+3, r.IsError, r.Content)
		}
	}
	// every fetch was refused or past the cap: the page the answer cites was never read, so it is neither fetched nor kept
	if ans.QuoteCheck != ai.QuoteNotFound || ans.URL != "" || ans.Steps[0].Web != "box" {
		t.Errorf("answer %+v", ans)
	}
}

// A redirect to a LAN address and a plain-http page are refused even within the cap; a public page is read and fenced.
func TestResearch_FetchPageRedirectToLANIsRefused(t *testing.T) {
	a := newAPI(t)
	id := a.addProfile(internalBody("Local"))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"research-cves":{"primary":"`+id+`","fallback":null}}}`, 200, "")
	pageServer(t, a)
	var results []provider.ToolResult
	turn := 0
	a.fake.research = func(_ context.Context, _ ai.Profile, req provider.Request) (provider.Response, error) {
		turn++
		if turn == 1 {
			var calls []provider.ToolCall
			for i, u := range []string{"https://example.com/to-lan", "http://vendor.example/sa", "https://example.com/sa"} {
				calls = append(calls, provider.ToolCall{ID: string(rune('a' + i)), Name: "fetch_page", Arguments: json.RawMessage(`{"url":"` + u + `"}`)})
			}
			return provider.Response{ToolCalls: calls, Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopToolUse}, nil
		}
		results = req.Messages[len(req.Messages)-1].ToolResults
		return provider.Response{Text: verdict("affected", "high", vendorSentence), Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopEnd}, nil
	}
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", fetchReq)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 || !results[0].IsError || !strings.Contains(results[0].Content, "public internet address") && !strings.Contains(results[0].Content, "redirected") || !results[1].IsError ||
		results[2].IsError || !strings.Contains(results[2].Content, vendorSentence) || !strings.Contains(results[2].Content, "<<<DATA-") {
		t.Fatalf("results %+v", results)
	}
	if ans.QuoteCheck != ai.QuoteTool || !slices.Equal(ans.Steps[0].Pages, []string{"https://example.com/sa"}) {
		t.Errorf("answer %+v", ans)
	}
}

// The automatic research has the reading's switch and daily number and its own share of the month's tokens; a person's research is
// held only by the budget.
func TestResearch_AutomaticHasItsSwitchAndShare(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	la := &layerAnswers{by: map[string]string{"Quick": verdict("unsure", "low", "")}}
	a.fake.research = la.answer
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"research_share":1}`, 200, "")
	a.fake.usageIn = 0
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err != nil {
		t.Fatal(err)
	}
	// 1 % of 6,000,000 is 60,000 tokens; each call spends 1,100: push past it with person's calls
	for range 60 {
		a.clock.Add(3 * time.Second) // a person's pace: below the job's runaway fuse
		if _, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq); err != nil {
			t.Fatal(err)
		}
	}
	n := len(la.calls)
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err == nil || !strings.Contains(err.Error(), "research share") {
		t.Errorf("past the share: %v", err)
	}
	if len(la.calls) != n {
		t.Error("an automatic call past the share was sent")
	}
	m := a.want("GET", "/ai/config", "viewer", "", 200, "")
	if m["research_used_month"].(float64) < 60000 || m["research_mode"] != "economy" || m["research_share"] != 1.0 {
		t.Errorf("config %v", m)
	}
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":false}`, 200, "")
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err == nil || !strings.Contains(err.Error(), "switched off") {
		t.Errorf("switched off: %v", err)
	}
}

// A research is public text plus the product asked about: never an administrator's memory or a knowledge document, and the record and
// pages the box read go through the customer's own hooks only, while the question (the inventory's product and version) goes through
// every hook.
func TestResearch_PublicTextOnlyAndTheCustomersHooks(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	a.addMemory("Our core router CORE-RTR-01 runs Junos OS 21.4R3-S6 at 10.20.0.1")
	a.kbIndexProfile()
	a.kbAdd("routers.md", []byte("# Routers\n\nCORE-RTR-01 runs Widget 4.1 and is reachable on the management VLAN.\n"), "[]")
	la := &layerAnswers{by: map[string]string{"Quick": verdict("unsure", "low", "")}}
	a.fake.research = la.answer
	page := "Vulnerability Note VU#644655. Widget 4.1 is affected. Contact cert@cert.org.\n\n412-268-5800\n\n324\n\n324\n\nRelease songs and movies."
	req := researchReq
	req.Pages = []ai.RefPage{{URL: "https://www.kb.cert.org/vuls/id/644655", Status: "ok", Text: page}}
	req.Excerpts = []ai.RefExcerpt{{Source: 1, URL: req.Pages[0].URL, Text: page}}
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(req)); err != nil {
		t.Fatalf("a public page was refused: %v", err)
	}
	sent := a.fake.reqs[len(a.fake.reqs)-1]
	all := sent.System + sent.Messages[0].Text
	for _, never := range []string{"CORE-RTR-01", "10.20.0.1", "management VLAN", "kind=memory", "kind=document"} {
		if strings.Contains(all, never) {
			t.Errorf("%q reached the provider of a research", never)
		}
	}
	for _, want := range []string{"412-268-5800", "cert@cert.org", "songs"} {
		if !strings.Contains(sent.Messages[0].Text, want) {
			t.Errorf("%q of the public page did not reach the provider as the page states it", want)
		}
	}
	n := len(a.fake.reqs)
	idReq := req
	idReq.Product = "Widget 079201234567"
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(idReq)); err == nil || !strings.Contains(err.Error(), "ID number") {
		t.Errorf("an ID number in the product asked about: %v, want the call stopped", err)
	}
	a.addBlockHook("No VU notes", "before_ai", "VU#644655")
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(req)); err == nil || !strings.Contains(err.Error(), "hook") {
		t.Errorf("a customer's hook matching the page: %v, want the call stopped", err)
	}
	if len(a.fake.reqs) != n {
		t.Error("a call a hook stopped was sent")
	}
}

// The automatic research is paced below the job's runaway fuse, so a person's research in the same minute is never refused,
// and it has the daily number of automatic calls.
func TestResearch_AutomaticPaceAndDailyNumber(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	la := &layerAnswers{by: map[string]string{"Quick": verdict("unsure", "low", "")}}
	a.fake.research = la.answer
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":150000000,"redact_pii":true,"auto_read":true,"daily_reads":45,"repeat_limit":null}`, 200, "")
	a.clock.Add(8 * time.Hour) // 18:00 in the box's zone: the last part of the day, so every read of the day is released
	var at []time.Time
	for i := range 45 {
		if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err != nil {
			t.Fatalf("automatic call %d: %v", i+1, err)
		}
		at = append(at, a.clock.Now())
		if i%3 == 2 {
			if _, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq); err != nil {
				t.Fatalf("a person's call after %d automatic calls was refused: %v", i+1, err)
			}
		}
	}
	for i := 20; i < len(at); i++ {
		if d := at[i].Sub(at[i-20]); d < time.Minute {
			t.Fatalf("21 automatic calls within %s: want at most 20 in any minute", d)
		}
	}
	n := len(la.calls)
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err == nil || !strings.Contains(err.Error(), "used up") {
		t.Errorf("past the daily number: %v", err)
	}
	if len(la.calls) != n {
		t.Error("a call past the daily number was sent")
	}
}

// A quote counts as checked only when the whole of it is in the text: a quote whose first words are the vendor's sentence but whose end
// the model wrote itself (here a release the vendor never named) is not a checked quote, whatever the share of words that match.
func TestResearch_QuoteWithAMadeUpEndIsNotChecked(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	pageServer(t, a)
	const realSentence = "Widget releases 4.0 through 4.2.0 are affected by this issue"
	la := &layerAnswers{by: map[string]string{"Quick": verdict("affected", "high", realSentence+" and 4.1.3")},
		texts: map[string][]string{"Quick": {"Advisory for CVE-2099-81001. " + realSentence + ". Update to 4.2.1."}}}
	a.fake.research = la.answer
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq)
	if err != nil {
		t.Fatal(err)
	}
	if ai.QuoteChecked(ans.QuoteCheck) {
		t.Errorf("quote check %s: a quote whose end is not in the text was taken as checked", ans.QuoteCheck)
	}
	la.by["Quick"] = verdict("affected", "high", realSentence)
	if ans, _ = a.svc.Research(a.ctx(), "it@acme.example", researchReq); ans.QuoteCheck != ai.QuoteTool {
		t.Errorf("the whole sentence: %s", ans.QuoteCheck)
	}
}

// Folding markup out of the quote never hides words in it: a quote carrying a release inside a tag the page does not have is not
// checked, while a page's own "<" and ">" in a quote still match.
func TestResearch_QuoteCannotHideWordsInMarkup(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	pageServer(t, a)
	const realSentence = "Widget releases 4.0 through 4.2.0 are affected by this issue"
	la := &layerAnswers{by: map[string]string{"Quick": verdict("affected", "high", "Widget releases <i 4.1.3 > 4.0 through 4.2.0 are affected by this issue")},
		texts: map[string][]string{"Quick": {"Advisory for CVE-2099-81001. " + realSentence + ". Update to 4.2.1."}}}
	a.fake.research = la.answer
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq)
	if err != nil {
		t.Fatal(err)
	}
	if ai.QuoteChecked(ans.QuoteCheck) {
		t.Errorf("quote check %s: a release hidden in markup was taken as checked", ans.QuoteCheck)
	}
	la.by["Quick"] = verdict("affected", "high", "Widget releases <4.2.1 and >=4.0 are affected by this issue")
	la.texts["Quick"] = []string{"Advisory for CVE-2099-81001. Widget releases <4.2.1 and >=4.0 are affected by this issue."}
	if ans, _ = a.svc.Research(a.ctx(), "it@acme.example", researchReq); ans.QuoteCheck != ai.QuoteTool {
		t.Errorf("the page's own signs: %s", ans.QuoteCheck)
	}
}

// A turn the provider pauses is sent again with the whole assistant content so far (earlier searches and results kept), and the
// layer's caps hold across the continuations: each resend offers only the searches and fetches left, none once a cap is used up.
func TestResearch_PausedTurnKeepsResultsAndCaps(t *testing.T) {
	a := researchSetup(t, ai.ResearchThorough, true) // the strong layer: 2 searches, 3 fetches
	turn := 0
	var seen []provider.Request
	a.fake.research = func(_ context.Context, _ ai.Profile, req provider.Request) (provider.Response, error) {
		turn++
		seen = append(seen, req)
		switch turn {
		case 1:
			return provider.Response{Raw: json.RawMessage(`[{"type":"text","text":"first part"}]`), Usage: provider.Usage{InputTokens: 10, OutputTokens: 1}, Stop: provider.StopPause,
				Web: provider.WebUse{Searches: 1, Fetched: []string{"https://example.com/a", "https://example.com/b"}}}, nil
		case 2:
			return provider.Response{Raw: json.RawMessage(`[{"type":"text","text":"second part"}]`), Usage: provider.Usage{InputTokens: 10, OutputTokens: 1}, Stop: provider.StopPause,
				Web: provider.WebUse{Searches: 1, Fetched: []string{"https://example.com/c"}}}, nil
		}
		return provider.Response{Text: verdict("unsure", "low", ""), Usage: provider.Usage{InputTokens: 10, OutputTokens: 1}, Stop: provider.StopEnd}, nil
	}
	if _, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 {
		t.Fatalf("%d requests", len(seen))
	}
	if w := seen[0].Web; w == nil || w.Searches != 2 || w.Fetches != 3 {
		t.Errorf("first request caps %+v", w)
	}
	if w := seen[1].Web; w == nil || w.Searches != 1 || w.Fetches != 1 {
		t.Errorf("second request caps %+v, want what is left (1 search, 1 fetch)", w)
	}
	if w := seen[2].Web; w != nil && (w.Searches > 0 || w.Fetches > 0) {
		t.Errorf("third request still offers web tools %+v after the caps were used up", w)
	}
	last := seen[2].Messages
	if len(last) != 2 || last[1].Role != provider.RoleAssistant || !strings.Contains(string(last[1].Raw), "first part") || !strings.Contains(string(last[1].Raw), "second part") {
		t.Errorf("the last resend lost earlier content: %+v", last)
	}
}

// What a page the AI names costs the box: one GET with the fixed user agent, no cookie, no sign-in or key header, nothing about the
// box or the customer beyond the address the AI wrote.
func TestResearch_FetchPageSendsAPlainGET(t *testing.T) {
	a := newAPI(t)
	id := a.addProfile(internalBody("Local"))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"research-cves":{"primary":"`+id+`","fallback":null}}}`, 200, "")
	var mu sync.Mutex
	var got []*http.Request
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Clone(r.Context()))
		mu.Unlock()
		_, _ = w.Write([]byte("<p>CVE-2099-81001: " + vendorSentence + "</p>"))
	}))
	t.Cleanup(srv.Close)
	a.svc.SetPageServer(srv, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	turn := 0
	a.fake.research = func(_ context.Context, _ ai.Profile, _ provider.Request) (provider.Response, error) {
		if turn++; turn == 1 {
			return provider.Response{ToolCalls: []provider.ToolCall{{ID: "a", Name: "fetch_page", Arguments: json.RawMessage(`{"url":"https://example.com/sa?product=widget"}`)}},
				Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopToolUse}, nil
		}
		return provider.Response{Text: verdict("unsure", "low", ""), Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopEnd}, nil
	}
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", fetchReq)
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.Read) != 1 || ans.Read[0].URL != "https://example.com/sa?product=widget" || !strings.Contains(ans.Read[0].Text, vendorSentence) {
		t.Errorf("pages read %+v, want the page the box fetched with its text", ans.Read)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("%d requests", len(got))
	}
	r := got[0]
	if r.Method != http.MethodGet || r.UserAgent() != "Vedette" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" ||
		r.Header.Get("x-api-key") != "" || r.URL.RequestURI() != "/sa?product=widget" {
		t.Errorf("request %s %s ua %q headers %v", r.Method, r.URL.RequestURI(), r.UserAgent(), r.Header)
	}
}

// What a layer offers an Anthropic profile: the provider's web search and fetch with the layer's caps, high effort, a task that asks
// the model to verify with vendor sources when the digest does not state the installed line, the later-train trap; and the activity
// row records what was offered and used.
func TestResearch_TheWebToolsAndTheTaskAsTheModelSeesThem(t *testing.T) {
	for _, tc := range []struct {
		mode                         string
		searches, fetches, pageToken int
		strong                       bool
		wantLayers                   int
	}{
		{ai.ResearchEconomy, 1, 1, 3000, false, 1},
		{ai.ResearchBalanced, 1, 2, 4000, false, 1},
		{ai.ResearchThorough, 2, 3, 6000, true, 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			a := researchSetup(t, tc.mode, tc.strong)
			la := &layerAnswers{by: map[string]string{"Quick": verdict("affected", "high", vendorSentence), "Strong": verdict("affected", "high", vendorSentence)},
				texts: map[string][]string{"Quick": {vendorSentence}, "Strong": {vendorSentence}}}
			a.fake.research = la.answer
			if _, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq); err != nil {
				t.Fatal(err)
			}
			req := a.fake.reqs[len(a.fake.reqs)-1]
			if req.Web == nil || req.Web.Searches != tc.searches || req.Web.Fetches != tc.fetches || req.Web.PageTokens != tc.pageToken || req.Effort != "high" {
				t.Errorf("web %+v effort %q, want %d searches, %d fetches of %d tokens, high", req.Web, req.Effort, tc.searches, tc.fetches, tc.pageToken)
			}
			for _, want := range []string{"VERIFY with primary sources", "later train than every stated fix", "failure to research", "never copy a label"} {
				if !strings.Contains(req.System, want) {
					t.Errorf("the task lacks %q", want)
				}
			}
			rows := a.activity()
			last := rows[len(rows)-1]
			var names []string
			for _, tl := range last.Tools {
				names = append(names, tl.Name+" "+tl.Args)
			}
			if j := strings.Join(names, "; "); !strings.Contains(j, "web_search") || !strings.Contains(j, "web_fetch") || !strings.Contains(j, fmt.Sprint(tc.searches)) {
				t.Errorf("activity tools %q", j)
			}
		})
	}
}

// A research turn with the provider's web tools can take minutes: each request gets the research call timeout, far beyond the router's
// timeout of interactive calls, a paused turn's resend too.
func TestResearch_ACallMayTakeMinutes(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	var left []time.Duration
	var timeouts []time.Duration
	turn := 0
	a.fake.research = func(ctx context.Context, _ ai.Profile, req provider.Request) (provider.Response, error) {
		turn++
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatal("a research request has no deadline")
		}
		left, timeouts = append(left, time.Until(dl)), append(timeouts, req.Timeout)
		if turn == 1 {
			return provider.Response{Raw: json.RawMessage(`[{"type":"text","text":"part"}]`), Usage: provider.Usage{InputTokens: 10, OutputTokens: 1}, Stop: provider.StopPause}, nil
		}
		return provider.Response{Text: verdict("unsure", "low", ""), Usage: provider.Usage{InputTokens: 10, OutputTokens: 1}, Stop: provider.StopEnd}, nil
	}
	if _, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq); err != nil {
		t.Fatal(err)
	}
	if len(left) != 2 {
		t.Fatalf("%d requests", len(left))
	}
	for i := range left {
		if timeouts[i] < 4*time.Minute || left[i] < 4*time.Minute {
			t.Errorf("request %d: timeout %v, %v left; want minutes, not the router's 90 s", i+1, timeouts[i], left[i])
		}
		if left[i] > 8*time.Minute {
			t.Errorf("request %d: %v left, beyond one research call's cap", i+1, left[i])
		}
	}
}

// A change of the AI settings (the budget or research share, the automatic reading, a profile, the job routing) runs the hook the
// binary sets, which resumes the research worker at once.
func TestResearch_ASettingsChangeRunsTheHook(t *testing.T) {
	a := researchSetup(t, ai.ResearchBalanced, false)
	var calls atomic.Int32
	a.svc.OnSettingsChanged(func() { calls.Add(1) })
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":9000000,"redact_pii":true,"research_mode":"balanced","research_share":80}`, 200, "")
	if n := calls.Load(); n != 1 {
		t.Fatalf("a raised budget ran the hook %d times, want 1", n)
	}
	a.addProfile(strongBody("Strong", keyB))
	if n := calls.Load(); n != 2 {
		t.Errorf("a new profile ran the hook %d times in all, want 2", n)
	}
}

// The excerpts first: one call with the digest and the excerpts and no tools, for every kind of profile; the quote is checked against
// the box's full copy of the page (a row far past any cap on the page's start); the web is a fallback, once, only when that answer is
// unsure and no vendor page was read.
func TestResearch_ExcerptsFirstThenTheWebOnlyWhenNeeded(t *testing.T) {
	row := "CVE-2099-81001 | Widget | Widget 3.9, Widget 4.2.0"
	full := strings.Repeat("Another product's row of the quarterly advisory.\n", 1200) + row + "\n"
	base := researchReq
	base.Pages = []ai.RefPage{{URL: "https://acme.example/security/cpu-2099", Status: "ok", Text: full}}
	base.Excerpts = []ai.RefExcerpt{{Source: 1, URL: base.Pages[0].URL, Text: "[table header] CVE# | Product | Affected\n[row] " + row}}
	for _, c := range []struct {
		name       string
		answer     string
		vendorPage bool
		wantCalls  int
		fallback   bool
	}{
		{"an answer from the excerpts stands", verdict("affected", "high", "[row] "+row), true, 1, false},
		{"unsure with a vendor page read stays", verdict("unsure", "low", ""), true, 1, false},
		{"unsure with no vendor page goes to the web once", verdict("unsure", "low", ""), false, 2, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := researchSetup(t, ai.ResearchEconomy, false)
			var reqs []provider.Request
			a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
				reqs = append(reqs, r)
				return provider.Response{Text: c.answer, Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}, nil
			}
			req := base
			req.VendorPage = c.vendorPage
			ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
			if err != nil {
				t.Fatal(err)
			}
			if len(reqs) != c.wantCalls || ans.Fallback != c.fallback {
				t.Fatalf("%d calls fallback %v, want %d and %v", len(reqs), ans.Fallback, c.wantCalls, c.fallback)
			}
			first := reqs[0]
			if first.Web != nil || len(first.Tools) != 0 || first.Schema == nil {
				t.Errorf("the first call offered tools (web %+v, tools %d) or no schema", first.Web, len(first.Tools))
			}
			sent := first.System + first.Messages[0].Text
			if !strings.Contains(sent, row) || strings.Contains(sent, "Another product's row") || !strings.Contains(sent, "never copy a label") {
				t.Error("the first call does not carry the excerpt alone, or the task lacks the labels rule")
			}
			if ans.Steps[0].Web != "none" || ans.Steps[0].ExcerptChars == 0 {
				t.Errorf("first step %+v", ans.Steps[0])
			}
			if c.fallback && (reqs[1].Web == nil || ans.Steps[1].Web != "provider") {
				t.Errorf("the fallback call offered no web tools: %+v", reqs[1].Web)
			}
			if c.wantCalls == 1 && ans.Verdict == "affected" && (ans.QuoteCheck != ai.QuoteDigest || !strings.Contains(ans.QuotedText, row)) {
				t.Errorf("quote %s in %d chars: want found in the full copy, the label dropped", ans.QuoteCheck, len(ans.QuotedText))
			}
		})
	}
}

// The record's own rows by the vendor are the vendor's word: an unsure answer from them does not go to the web. The question names the
// software as the devices show it, and the task asks to map the installed version to the vendor's labels with it.
func TestResearch_VendorRowsKeepTheResearchOffTheWeb(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	var reqs []provider.Request
	a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
		reqs = append(reqs, r)
		return provider.Response{Text: verdict("unsure", "low", ""), Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}, nil
	}
	req := researchReq
	req.Product, req.Versions, req.Shown = "Java SE", "8.0.4910.10", []string{"Java 8 Update 491 (64-bit)"}
	req.VendorRows = true
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 1 || ans.Fallback || reqs[0].Web != nil {
		t.Fatalf("%d calls fallback %v: an unsure answer from the vendor's own rows went to the web", len(reqs), ans.Fallback)
	}
	if !strings.Contains(reqs[0].Messages[0].Text, "Shown on the devices as: Java 8 Update 491 (64-bit)") {
		t.Errorf("the question lacks the shown name:\n%s", reqs[0].Messages[0].Text)
	}
	for _, want := range []string{"Java 8 Update 491", "a release of the product that the vendor's own list leaves out"} {
		if !strings.Contains(reqs[0].System, want) {
			t.Errorf("the task lacks %q", want)
		}
	}
}

// A checked quote stays inside one block or one table row of the box's copy: cells of one row may be quoted together, but a quote that
// matches only by joining the end of one row to the start of the next (a status from one row, the product of the next) is not found.
func TestResearch_AQuoteNeverSpansTwoRows(t *testing.T) {
	page := "NimbusPad security notice NP-2099-04\nProduct | Status\nNimbusPad Editor 3.1 | Not affected\nNimbusPad Server 2.0 | Affected through 2.0.4\n"
	for _, c := range []struct {
		name, quote, want string
	}{
		{"cells of one row", "NimbusPad Server 2.0 | Affected through 2.0.4", ai.QuoteDigest},
		{"the end of one row and the start of the next", "Not affected NimbusPad Server 2.0", ai.QuoteNotFound},
		{"one row's status with the next row's product", "Not affected | NimbusPad Server", ai.QuoteNotFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := researchSetup(t, ai.ResearchEconomy, false)
			a.fake.research = func(context.Context, ai.Profile, provider.Request) (provider.Response, error) {
				return provider.Response{Text: verdict("not_affected", "high", c.quote), Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}, nil
			}
			req := researchReq
			req.Pages = []ai.RefPage{{URL: "https://nimbuspad.example/security/np-2099-04", Status: "ok", Text: page}}
			req.Excerpts = []ai.RefExcerpt{{Source: 1, URL: req.Pages[0].URL, Text: page}}
			req.VendorPage = true
			ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
			if err != nil {
				t.Fatal(err)
			}
			if ans.QuoteCheck != c.want {
				t.Errorf("quote %q: %s, want %s", c.quote, ans.QuoteCheck, c.want)
			}
		})
	}
}

// The pages a research's web tools read come back with its answer (Read), so the research of another release line of the same CVE
// reads them from the box instead of fetching them again; a research whose request says so (Researched) stays off the web, unsure or
// not, unless its answer rests on the line's own first release date, which only that line's release history states.
func TestResearch_ASharedResearchStaysOffTheWeb(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	answer := verdict("affected", "high", vendorSentence)
	var reqs []provider.Request
	a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
		reqs = append(reqs, r)
		res := provider.Response{Text: answer, Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}
		if r.Web != nil {
			res.Web = provider.WebUse{Searches: 1, Fetched: []string{"https://example.com/sa"}, Texts: []string{vendorSentence},
				Docs: []provider.WebDoc{{URL: "https://example.com/sa", Title: "Acme SA", Text: "Acme advisory SA-1. " + vendorSentence}}}
		}
		return res, nil
	}
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq) // no excerpts, no vendor rows: the web at once
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 1 || reqs[0].Web == nil || !ans.Fallback {
		t.Fatalf("%d calls, web %+v: want one call with web tools", len(reqs), reqs[0].Web)
	}
	if len(ans.Read) != 1 || ans.Read[0].URL != "https://example.com/sa" || ans.Read[0].Title != "Acme SA" || ans.Read[0].Status != "ok" ||
		!strings.Contains(ans.Read[0].Text, vendorSentence) {
		t.Fatalf("pages read %+v, want the page the provider fetched with its text", ans.Read)
	}
	// the next line of the CVE: the page comes as the box's own, its excerpt cut from it
	next := researchReq
	next.Line, next.Versions = "3", "3.9.2"
	next.Pages = ans.Read
	next.Excerpts = []ai.RefExcerpt{{Source: 1, URL: ans.Read[0].URL, Text: vendorSentence}}
	next.Researched = true
	for _, v := range []string{verdict("affected", "high", vendorSentence), verdict("unsure", "low", "")} {
		reqs, answer = nil, v
		got, err := a.svc.Research(a.ctx(), "it@acme.example", next)
		if err != nil {
			t.Fatal(err)
		}
		if len(reqs) != 1 || reqs[0].Web != nil || got.Fallback {
			t.Errorf("answer %s: %d calls, fallback %v: a line whose CVE was researched on the web went there again", v, len(reqs), got.Fallback)
		}
		if strings.Contains(v, `"affected"`) && (!ai.QuoteChecked(got.QuoteCheck) || !strings.Contains(got.QuotedText, "Acme advisory SA-1")) {
			t.Errorf("quote check %s in %q, want found on the shared page", got.QuoteCheck, got.QuotedText)
		}
	}
}

// After a restart the automatic research works through its queue at once; it keeps to its share of the hourly limit so the rest of
// the hour stays for questions and the other jobs: past the share an automatic research is refused before anything is sent
// (rate_limited, with the seconds until the last hour's research tokens fall below the share), a person's research still runs, the
// pause of background jobs does not start, and once the hour moves on the automatic research runs again.
func TestResearch_AutomaticKeepsToItsShareOfTheHour(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	calls := 0
	a.fake.research = func(_ context.Context, _ ai.Profile, _ provider.Request) (provider.Response, error) {
		calls++
		return provider.Response{Text: verdict("unsure", "low", ""), Usage: provider.Usage{InputTokens: 9000, OutputTokens: 1000}, Stop: provider.StopEnd}, nil
	}
	// a limit of 100,000 tokens an hour: the automatic research may use 40 % of it, four researches of 10,000 tokens
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":150000000,"redact_pii":true,"repeat_limit":null,"hourly_limit":100000}`, 200, "")
	start := a.clock.Now()
	for i := range 4 {
		if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err != nil {
			t.Fatalf("automatic research %d: %v", i+1, err)
		}
	}
	n := calls
	_, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq))
	e, ok := apierr.As(err)
	if !ok || e.Code != "rate_limited" || !strings.Contains(e.Message, "hourly") {
		t.Fatalf("past the hour's share: %v", err)
	}
	// the first research leaves the hour at start+1h: then the last hour's research is below the share
	want := int(start.Add(time.Hour).Sub(a.clock.Now()).Seconds())
	if ra, _ := e.Extra["retry_after"].(int); ra < want-5 || ra > want+5 {
		t.Errorf("retry_after %v, want about %d", e.Extra["retry_after"], want)
	}
	if calls != n {
		t.Error("an automatic research past the hour's share was sent")
	}
	if _, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq); err != nil {
		t.Errorf("a person's research was refused: %v", err)
	}
	if m := a.want("GET", "/ai/config", "viewer", "", 200, ""); m["paused"] != nil {
		t.Errorf("background jobs paused: %v", m["paused"])
	}
	a.clock.Add(time.Hour)
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err != nil {
		t.Errorf("an hour later the automatic research is still refused: %v", err)
	}
}

// A CVE published more than 24 months ago is researched from the box's own digest and excerpts only while the setting holds (on by
// default): no web tools in any request and no call with them, even when the excerpts name nothing, the answer is unsure or it rests
// on a later line's release date; the answer stays as the data supports it and the note says why. A recent CVE goes to the web as
// before, and with the setting off (audited, shown to every role) an old CVE does too.
func TestResearch_AnOldCVEStaysOnTheBoxsOwnData(t *testing.T) {
	a := researchSetup(t, ai.ResearchBalanced, true)
	var reqs []provider.Request
	answer := verdict("unsure", "low", "")
	a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
		reqs = append(reqs, r)
		return provider.Response{Text: answer, Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}, nil
	}
	if m := a.want("GET", "/ai/config", "viewer", "", 200, ""); m["research_old_box_only"] != true {
		t.Fatalf("research_old_box_only %v, want on by default", m["research_old_box_only"])
	}
	old, recent := researchReq, researchReq // no excerpts and no vendor rows: today the web at once
	old.Published = a.clock.Now().AddDate(-3, 0, 0)
	recent.Published = a.clock.Now().AddDate(0, -6, 0)
	later := verdict("unsure", "low", "")
	later = strings.Replace(later, `"ground":""`, `"ground":"released_after_fix"`, 1)
	for _, v := range []string{verdict("unsure", "low", ""), later} {
		reqs, answer = nil, v
		ans, err := a.svc.Research(a.ctx(), "it@acme.example", old)
		if err != nil {
			t.Fatal(err)
		}
		if len(reqs) == 0 || ans.Fallback || ans.Verdict != "unsure" || !strings.Contains(ans.Note, "24 months") {
			t.Fatalf("old CVE: %d calls fallback %v verdict %q note %q", len(reqs), ans.Fallback, ans.Verdict, ans.Note)
		}
		for i, r := range reqs {
			if r.Web != nil || len(r.Tools) != 0 {
				t.Errorf("old CVE, request %d offered web tools %+v or tools %v", i, r.Web, r.Tools)
			}
		}
		for _, st := range ans.Steps {
			if st.Web != "none" {
				t.Errorf("old CVE step %+v went to the web", st)
			}
		}
	}
	reqs, answer = nil, verdict("unsure", "low", "")
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", recent)
	if err != nil {
		t.Fatal(err)
	}
	if !ans.Fallback || !slices.ContainsFunc(reqs, func(r provider.Request) bool { return r.Web != nil }) || strings.Contains(ans.Note, "24 months") {
		t.Errorf("recent CVE: fallback %v, %d calls: want the web as before", ans.Fallback, len(reqs))
	}
	a.want("PUT", "/ai/config", "viewer", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"research_old_box_only":false}`, 403, "")
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"research_old_box_only":false}`, 200, "")
	if m := a.want("GET", "/ai/config", "viewer", "", 200, ""); m["research_old_box_only"] != false {
		t.Errorf("research_old_box_only %v after turning it off", m["research_old_box_only"])
	}
	rows := a.auditRows()
	if last := rows[len(rows)-1]; !strings.Contains(last, "research_old_box_only=false") {
		t.Errorf("the change is not audited: %q", last)
	}
	reqs = nil
	if ans, err = a.svc.Research(a.ctx(), "it@acme.example", old); err != nil {
		t.Fatal(err)
	}
	if !ans.Fallback || !slices.ContainsFunc(reqs, func(r provider.Request) bool { return r.Web != nil }) {
		t.Errorf("setting off, old CVE: fallback %v: want the web as before", ans.Fallback)
	}
	// a request that does not name the setting leaves it as saved
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true}`, 200, "")
	if m := a.want("GET", "/ai/config", "viewer", "", 200, ""); m["research_old_box_only"] != false {
		t.Errorf("a save without the field changed it: %v", m["research_old_box_only"])
	}
}

// A CVE whose publication day the box does not know is placed by the year in its id: an id whose year ended more than 24 months ago
// is old (researched from the box's own data only), a recent year is not.
func TestResearch_AnUnknownPublicationDayFallsBackToTheIDsYear(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	var reqs []provider.Request
	a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
		reqs = append(reqs, r)
		return provider.Response{Text: verdict("unsure", "low", ""), Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}, nil
	}
	year := a.clock.Now().Year()
	for _, c := range []struct {
		cve string
		web bool
	}{
		{fmt.Sprintf("CVE-%d-81001", year-3), false},
		{fmt.Sprintf("CVE-%d-81001", year), true},
	} {
		reqs = nil
		req := researchReq
		req.CVE = c.cve // no Published
		ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(reqs, func(r provider.Request) bool { return r.Web != nil }); got != c.web || ans.Fallback != c.web {
			t.Errorf("%s with no publication day: web %v, want %v", c.cve, got, c.web)
		}
	}
}

// The 24 months are counted to the day: a CVE published 24 months and a day ago is old (the box's own data only), one published a day
// short of 24 months is not.
func TestResearch_TheOldCVEBoundaryIsTwentyFourMonthsToTheDay(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	var reqs []provider.Request
	a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
		reqs = append(reqs, r)
		return provider.Response{Text: verdict("unsure", "low", ""), Usage: provider.Usage{InputTokens: 900, OutputTokens: 90}, Stop: provider.StopEnd}, nil
	}
	cutoff := a.clock.Now().AddDate(0, -24, 0)
	for _, c := range []struct {
		name      string
		published time.Time
		web       bool
	}{
		{"24 months and a day ago", cutoff.AddDate(0, 0, -1), false},
		{"a day short of 24 months", cutoff.AddDate(0, 0, 1), true},
	} {
		reqs = nil
		req := researchReq
		req.Published = c.published
		ans, err := a.svc.Research(a.ctx(), "it@acme.example", req)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(reqs, func(r provider.Request) bool { return r.Web != nil }); got != c.web || ans.Fallback != c.web {
			t.Errorf("published %s: web %v, want %v", c.name, got, c.web)
		}
	}
}

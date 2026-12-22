package provider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// cacheServer answers with body and keeps every request it got; refuse says which requests get a 400.
func cacheServer(t *testing.T, body string, refuse func(string) bool) (*httptest.Server, *[]string) {
	t.Helper()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
		w.Header().Set("Content-Type", "application/json")
		if refuse != nil && refuse(string(b)) {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"type":"error","error":{"type":"invalid_request_error","message":"unknown field"}}`)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

var stablePart = strings.Repeat("The same instructions in every call. ", 100)

func cached(turns bool) Request {
	return Request{System: stablePart + "fence 1234", CachePrefix: len(stablePart), CacheTurns: turns, Effort: "high", MaxTokens: 100,
		Messages: []Message{{Role: RoleUser, Text: "hi"}}}
}

const (
	anAnswer  = `{"type":"message","model":"m","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":900,"cache_creation_input_tokens":90}}`
	oaiAnswer = `{"model":"m","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":900}}}`
)

func client(t *testing.T, style APIStyle, base string) Provider {
	t.Helper()
	p, err := New(Config{Style: style, BaseURL: base, Model: "m", APIKey: NewSecret("k"), CompatMode: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCache_AnthropicMarksThePrefixAndTheConversation(t *testing.T) {
	srv, got := cacheServer(t, anAnswer, nil)
	res, err := client(t, StyleAnthropic, srv.URL).Complete(t.Context(), cached(true))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Usage{InputTokens: 1000, OutputTokens: 5, CachedTokens: 900, CacheWriteTokens: 90}); res.Usage != want {
		t.Errorf("usage %+v, want %+v: the prompt is every token of it, cached or not", res.Usage, want)
	}
	var b struct {
		System []struct {
			Text  string         `json:"text"`
			Cache map[string]any `json:"cache_control"`
		} `json:"system"`
		Messages []struct {
			Content []struct {
				Cache map[string]any `json:"cache_control"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte((*got)[0]), &b); err != nil {
		t.Fatal(err)
	}
	if len(b.System) != 2 || b.System[0].Text != stablePart || b.System[0].Cache == nil || b.System[1].Text != "fence 1234" || b.System[1].Cache != nil {
		t.Errorf("system blocks: %+v", b.System)
	}
	if b.Messages[0].Content[0].Cache == nil {
		t.Error("the conversation is not marked")
	}
	one := cached(false)
	one.CachePrefix = 0
	if _, err := client(t, StyleAnthropic, srv.URL).Complete(t.Context(), one); err != nil || strings.Contains((*got)[1], "cache_control") {
		t.Errorf("a call nobody repeats pays for a marker (%v)", err)
	}
}

func TestCache_AServerThatKnowsNoSuchFieldStillAnswers(t *testing.T) {
	for _, c := range []struct {
		name, field string
		requests    int
		keepsCache  bool
	}{
		{"an older Claude model takes no effort", "effort", 2, true},
		{"a gateway takes no marker", "cache_control", 3, false},
	} {
		srv, got := cacheServer(t, anAnswer, func(b string) bool { return strings.Contains(b, c.field) })
		p := client(t, StyleAnthropic, srv.URL)
		for range 2 {
			if _, err := p.Complete(t.Context(), cached(false)); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		if len(*got) != c.requests+1 { // the second call goes right at once
			t.Errorf("%s: %d requests, want %d", c.name, len(*got), c.requests+1)
		}
		if last := (*got)[len(*got)-1]; strings.Contains(last, "cache_control") != c.keepsCache {
			t.Errorf("%s: marker kept %v, want %v", c.name, !c.keepsCache, c.keepsCache)
		}
	}
	srv, got := cacheServer(t, anAnswer, func(string) bool { return true })
	if _, err := client(t, StyleAnthropic, srv.URL).Complete(t.Context(), cached(false)); err == nil || len(*got) != 3 {
		t.Errorf("a request refused for something else: %v after %d requests", err, len(*got))
	}
}

func TestCache_OpenAIStyleSendsNoFieldAServerMayRefuse(t *testing.T) {
	srv, got := cacheServer(t, oaiAnswer, nil)
	res, err := client(t, StyleOpenAI, srv.URL).Complete(t.Context(), cached(true))
	if err != nil {
		t.Fatal(err)
	}
	if res.Usage.InputTokens != 1000 || res.Usage.CachedTokens != 900 {
		t.Errorf("usage %+v", res.Usage)
	}
	if strings.Contains((*got)[0], "cache") || strings.Contains((*got)[0], "effort") {
		t.Errorf("a local server got a cache field: %s", (*got)[0])
	}
	for _, c := range []struct{ base, model, want string }{
		{"https://api.openai.com/v1", "gpt-5.5", `"prompt_cache_key":"p-`},
		{"https://openrouter.ai/api/v1", "anthropic/claude-sonnet-5.5", `"cache_control":{"type":"ephemeral"}`},
		{"https://openrouter.ai/api/v1", "openai/gpt-5.5", ""},
		{"https://api.deepseek.com", "deepseek-chat", ""},
	} {
		p, err := New(Config{Style: StyleOpenAI, BaseURL: c.base, Model: c.model})
		if err != nil {
			t.Fatal(err)
		}
		body, err := p.(*openAI).encode(cached(false))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(body)
		if c.want == "" && strings.Contains(string(b), "cache") || !strings.Contains(string(b), c.want) {
			t.Errorf("%s %s: want %q in %s", c.base, c.model, c.want, b[:200])
		}
	}
}

func TestCache_ReadsWhatEveryProviderReports(t *testing.T) {
	stream := `{"model":"m","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":5,"prompt_cache_hit_tokens":700}}`
	if r, err := decodeOpenAI([]byte(stream)); err != nil || r.Usage.CachedTokens != 700 {
		t.Errorf("DeepSeek: %+v %v", r.Usage, err)
	}
	gem := `{"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":5000,"candidatesTokenCount":5,"cachedContentTokenCount":4096}}`
	if r, err := decodeGemini([]byte(gem)); err != nil || r.Usage.CachedTokens != 4096 || r.Usage.InputTokens != 5000 {
		t.Errorf("Gemini: %+v %v", r.Usage, err)
	}
	f := &oaiFold{limit: 1 << 20}
	for _, e := range []string{`{"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}`, `{"choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":800}}}`} {
		if err := f.add([]byte(e)); err != nil {
			t.Fatal(err)
		}
	}
	b, err := f.body(true)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := decodeOpenAI(b); err != nil || r.Usage.CachedTokens != 800 {
		t.Errorf("a streamed answer: %+v %v", r.Usage, err)
	}
	if r, err := decodeOpenAI([]byte(strings.Replace(oaiAnswer, "900", "9000", 1))); err != nil || r.Usage.CachedTokens != 0 {
		t.Errorf("a count larger than the prompt is believed: %+v %v", r.Usage, err)
	}
}

func TestAnthropic_AnAnswerTheProviderSaysMissedTheSchemaIsNoAnswer(t *testing.T) {
	_, err := decodeAnthropic([]byte(strings.Replace(anAnswer, "end_turn", "schema_enforcement_failed", 1)))
	if err == nil || !Started(err) {
		t.Fatalf("%v: want a failed answer whose tokens count", err)
	}
}

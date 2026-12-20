package provider

import (
	"context"
	"errors"
	"testing"
)

// A provider's refusal of the request's content (a moderation flag on the input, a content filter) is a refusal of the request, never
// of the key or the account, whatever its status: OpenRouter answers a flagged input with 403. A 401/403 about the key stays ErrAuth,
// and a 400 about a parameter stays a plain request refusal.
func TestStatusErr_AContentRefusalIsTheRequestsNotTheKeys(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"openrouter moderation metadata", 403, `{"error":{"code":403,"message":"anthropic/claude requires moderation on Anthropic. Your input was flagged for \"violence\". No credits were charged.","metadata":{"reasons":["violence"],"flagged_input":"...","provider_name":"Anthropic","model_slug":"anthropic/claude"}}}`, ErrContentRefused},
		{"openrouter metadata, message naming an API key", 403, `{"error":{"code":403,"message":"flagged input mentions an API key","metadata":{"reasons":["x"]}}}`, ErrContentRefused},
		{"azure content filter code", 400, `{"error":{"message":"The response was filtered due to the prompt triggering Azure OpenAI's content management policy.","type":null,"param":"prompt","code":"content_filter","status":400,"innererror":{"code":"ResponsibleAIPolicyViolation"}}}`, ErrContentRefused},
		{"azure inner code only", 400, `{"error":{"message":"refused","innererror":{"code":"ResponsibleAIPolicyViolation"}}}`, ErrContentRefused},
		{"openai content policy code", 400, `{"error":{"message":"Your request was rejected","type":"invalid_request_error","code":"content_policy_violation"}}`, ErrContentRefused},
		{"flagged prompt in words", 400, `{"error":{"message":"Invalid prompt: your prompt was flagged as potentially violating our usage policy.","type":"invalid_request_error","code":"invalid_prompt"}}`, ErrContentRefused},
		{"a 403 moderation message in words", 403, `{"error":"Input rejected by moderation"}`, ErrContentRefused},
		{"a web filter's plain text", 403, `request blocked by the gateway's safety filter`, ErrAuth},
		{"a key flagged for abuse", 403, `{"error":{"message":"This key was flagged for abuse"}}`, ErrAuth},
		{"a plain text 400", 400, `content filter`, ErrRequest},
		{"a flagged keyword is no key", 403, `{"error":{"message":"Your prompt contains a flagged keyword"}}`, ErrContentRefused},
		{"a context length in tokens", 400, `{"error":{"message":"This model's maximum context length is 128000 tokens.","code":"context_length_exceeded"}}`, ErrRequest},
		{"403 about the key", 403, `{"error":{"type":"permission_error","message":"Your API key does not have permission to use the specified resource."}}`, ErrAuth},
		{"403 account flagged", 403, `{"error":{"message":"Your account was flagged for abuse"}}`, ErrAuth},
		{"401", 401, `{"error":{"message":"invalid x-api-key"}}`, ErrAuth},
		{"401 never a content refusal", 401, `{"error":{"message":"moderation"}}`, ErrAuth},
		{"400 about a parameter", 400, `{"error":{"message":"max_tokens: 64000 > 32000"}}`, ErrRequest},
		{"a gateway's web page", 403, `<html><body>Request flagged by our safety system</body></html>`, ErrAuth},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			err := error(statusErr(c.status, []byte(c.body), Secret{}))
			if !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
			if content := errors.Is(err, ErrContentRefused); content != (errors.Is(c.want, ErrContentRefused)) {
				t.Fatalf("%v: content refusal %v, want %v", err, content, !content)
			}
			if errors.Is(c.want, ErrContentRefused) && !errors.Is(err, ErrRequest) {
				t.Fatalf("%v: a content refusal is a refusal of the request", err)
			}
		})
	}
}

// Through the client: a 403 a gateway's moderation sends for a flagged input reaches the caller as a content refusal, status kept.
func TestComplete_AModerationFlagIsAContentRefusal(t *testing.T) {
	t.Parallel()
	body := `{"error":{"code":403,"message":"Your input was flagged for \"harassment\".","metadata":{"reasons":["harassment"],"flagged_input":"x"}}}`
	for _, style := range []APIStyle{StyleAnthropic, StyleOpenAI, StyleGemini} {
		srv := serve(t, 403, body, nil)
		_, err := must(t, cfg(style, srv.URL)).Complete(context.Background(), simpleReq)
		var pe *Error
		if !errors.Is(err, ErrContentRefused) || errors.Is(err, ErrAuth) || !errors.As(err, &pe) || pe.Status != 403 {
			t.Errorf("%s: %v, want a content refusal with HTTP 403", style, err)
		}
	}
}

// A 403 that names the account, the key, the project, a permission, the access or a place is the account's (whole words, any case);
// one that names none of them may be a refusal of the content. Only a JSON error is the provider's word.
func TestNamesAccount(t *testing.T) {
	t.Parallel()
	for msg, want := range map[string]bool{
		"Your API key does not have permission to use the specified resource.":               true,
		"Project `proj_abc` does not have access to model `gpt-4o`":                          true,
		"Generative Language API has not been used in project 123 before or it is disabled.": true,
		"User location is not supported for the API use: country not allowed":                true,
		"Your organization must be verified":                                                 true,
		"request denied":                                                                     false,
		"Your prompt contains a flagged keyword":                                             false,
		"Forbidden":                                                                          false,
	} {
		if got := NamesAccount(msg); got != want {
			t.Errorf("%q: %v, want %v", msg, got, want)
		}
	}
	if e := statusErr(403, []byte(`<html>Forbidden</html>`), Secret{}); !e.NotJSON {
		t.Errorf("a page: %+v, want NotJSON", e)
	}
	if e := statusErr(403, []byte(`{"error":{"message":"Forbidden"}}`), Secret{}); e.NotJSON {
		t.Errorf("a JSON error: %+v, want the provider's word", e)
	}
}

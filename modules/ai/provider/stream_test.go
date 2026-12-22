package provider

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sse serves body as an event stream (or with ctype) and records whether the request asked for streaming.
func sse(t *testing.T, body string, ctype string, streamed *atomic.Bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if streamed != nil {
			streamed.Store(strings.Contains(string(b), `"stream":true`) && strings.Contains(string(b), `"include_usage":true`))
		}
		w.Header().Set("Content-Type", ctype)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// scfg is cfg with a model name of the test's own: the servers that cannot stream are remembered per address and model for the whole
// process, and an httptest address can come back in a later test.
func scfg(t *testing.T, base string) Config {
	t.Helper()
	c := cfg(StyleOpenAI, base)
	c.Model = "m-" + strings.NewReplacer(" ", "-", "#", "-", "(", "", ")", "").Replace(t.Name())
	return c
}

func events(lines ...string) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString("data: " + l + "\n\n")
	}
	return b.String()
}

func TestOpenAIStreamFoldsIntoTheSameAnswer(t *testing.T) {
	t.Parallel()
	body := ": keep-alive\n\n" + events(
		`{"model":"m-1","choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}`,
		`{"model":"m-1","choices":[{"index":0,"delta":{"content":"lo"}}]}`,
		`{"model":"m-1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`{"model":"m-1","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3}}`,
		`[DONE]`)
	var streamed atomic.Bool
	srv := sse(t, strings.ReplaceAll(body, "\n", "\r\n"), "text/event-stream; charset=utf-8", &streamed)
	resp, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq)
	if err != nil {
		t.Fatal(err)
	}
	if !streamed.Load() {
		t.Fatal("the request must ask for a stream with usage")
	}
	if resp.Text != "Hello" || resp.Stop != StopEnd || resp.Usage != (Usage{InputTokens: 12, OutputTokens: 3}) || resp.Model != "m-1" {
		t.Fatalf("%+v", resp)
	}
}

func TestOpenAIStreamJoinsToolCallsByIndex(t *testing.T) {
	t.Parallel()
	body := events(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"lookup_cve","arguments":"{\"cve\":"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"c2","type":"function","function":{"name":"search_assets","arguments":"{}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"CVE-2024-1\"}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":5,"completion_tokens":7}}`,
		`[DONE]`)
	srv := sse(t, body, "text/event-stream", nil)
	resp, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Stop != StopToolUse || len(resp.ToolCalls) != 2 || resp.ToolCalls[0].ID != "c1" || string(resp.ToolCalls[0].Arguments) != `{"cve":"CVE-2024-1"}` ||
		resp.ToolCalls[1].Name != "search_assets" {
		t.Fatalf("%+v", resp)
	}
}

func TestOpenAIStreamFailsClosed(t *testing.T) {
	t.Parallel()
	usage := `{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}`
	cases := []struct {
		name, body string
		want       error
	}{
		{"no usage", events(`{"choices":[{"index":0,"delta":{"content":"x"},"finish_reason":"stop"}]}`, `[DONE]`), ErrBadResponse},
		{"cut before its end", events(`{"choices":[{"index":0,"delta":{"content":"x"}}]}`), ErrBadResponse},
		{"not JSON", events(`{"choices":`, `[DONE]`), ErrBadResponse},
		{"error event", events(`{"error":{"message":"overloaded for ` + testKey + `"}}`), ErrServer},
		{"refusal", events(`{"choices":[{"index":0,"delta":{"refusal":"no"},"finish_reason":"stop"}]}`, usage, `[DONE]`), ErrRefused},
		{"content filter", events(`{"choices":[{"index":0,"delta":{"content":"x"},"finish_reason":"content_filter"}]}`, usage, `[DONE]`), ErrRefused},
		{"malformed tool call", events(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"x","arguments":"[1]"}}]},"finish_reason":"tool_calls"}]}`, usage, `[DONE]`), ErrBadResponse},
		{"line too long", "data: " + strings.Repeat("a", streamLineMax+10) + "\n\n", ErrTooLarge},
		{"rate limit event", events(`{"error":{"code":"rate_limit_exceeded","message":"slow down"}}`), ErrRateLimited},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := sse(t, c.body, "text/event-stream", nil)
			_, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if err != nil && strings.Contains(err.Error(), testKey) {
				t.Fatalf("error leaks the key: %v", err)
			}
		})
	}
}

func TestOpenAIStreamCaps(t *testing.T) {
	t.Parallel()
	chunk := `{"choices":[{"index":0,"delta":{"content":"` + strings.Repeat("x", 1000) + `"}}]}`
	srv := sse(t, strings.Repeat("data: "+chunk+"\n\n", 20), "text/event-stream", nil)
	c := scfg(t, srv.URL)
	c.MaxResponseBytes = 5000
	if _, err := must(t, c).Complete(context.Background(), simpleReq); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("answer over the cap: %v", err)
	}
	pad := strings.Repeat(": keep-alive\n", 4000) // raw stream over 8 x the cap, answer itself small
	srv2 := sse(t, pad+events(`{"choices":[{"index":0,"delta":{"content":"x"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`, `[DONE]`), "text/event-stream", nil)
	c2 := scfg(t, srv2.URL)
	c2.MaxResponseBytes = 5000
	if _, err := must(t, c2).Complete(context.Background(), simpleReq); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("raw stream over its cap: %v", err)
	}
}

func TestOpenAIServerThatIgnoresOrRefusesStreaming(t *testing.T) {
	t.Parallel()
	plain := `{"model":"m","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`
	srv := sse(t, plain, "application/json", nil)
	if resp, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq); err != nil || resp.Text != "ok" {
		t.Fatalf("plain body: %+v %v", resp, err)
	}
	var calls, plainCalls atomic.Int32
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"stream"`) {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":{"message":"unknown field stream_options"}}`)
			return
		}
		plainCalls.Add(1)
		_, _ = io.WriteString(w, plain)
	}))
	t.Cleanup(old.Close)
	resp, err := must(t, scfg(t, old.URL)).Complete(context.Background(), simpleReq)
	if err != nil || resp.Text != "ok" || calls.Load() != 2 || plainCalls.Load() != 1 {
		t.Fatalf("a server that refuses the streaming fields is asked once more without them: %+v %v calls=%d", resp, err, calls.Load())
	}
}

func TestGatewayCodesSayWhatHappened(t *testing.T) {
	t.Parallel()
	page := `<html><title>example.com | 524: A timeout occurred</title>` + testKey + `</html>`
	for _, c := range []struct {
		status int
		want   error
	}{{524, ErrServer}, {522, ErrServer}, {520, ErrServer}, {521, ErrServer}, {526, ErrServer}} {
		srv := serve(t, c.status, page, nil)
		_, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq)
		if !errors.Is(err, c.want) || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", c.status)) || strings.Contains(err.Error(), "<html") ||
			strings.Contains(err.Error(), testKey) {
			t.Fatalf("%d: %v", c.status, err)
		}
	}
}

func TestOpenAIPlainBodyWhateverItsContentType(t *testing.T) {
	t.Parallel()
	plain := `{"model":"m","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`
	for _, ct := range []string{"text/event-stream", "text/plain", ""} {
		srv := sse(t, "\n "+plain, ct, nil)
		if resp, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq); err != nil || resp.Text != "ok" {
			t.Fatalf("%q: %+v %v", ct, resp, err)
		}
	}
}

func TestOpenAIStreamWithoutUsageIsAskedPlainAndRemembered(t *testing.T) {
	t.Parallel()
	var streamedCalls, plainCalls atomic.Int32
	plain := `{"model":"m","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"stream":true`) {
			streamedCalls.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, events(`{"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}`, `[DONE]`))
			return
		}
		plainCalls.Add(1)
		_, _ = io.WriteString(w, plain)
	}))
	t.Cleanup(srv.Close)
	p := must(t, scfg(t, srv.URL))
	first, err := p.Complete(context.Background(), simpleReq)
	if err != nil || first.Usage.InputTokens <= 3 || first.Usage.OutputTokens <= 1 { // the plain answer's tokens plus the streamed one's, estimated
		t.Fatalf("%+v %v", first, err)
	}
	if again, err := p.Complete(context.Background(), simpleReq); err != nil || again.Usage != (Usage{InputTokens: 3, OutputTokens: 1}) {
		t.Fatalf("%+v %v", again, err)
	}
	if streamedCalls.Load() != 1 || plainCalls.Load() != 2 {
		t.Fatalf("streamed %d plain %d: the second call must go plain at once", streamedCalls.Load(), plainCalls.Load())
	}
}

func TestOpenAIStreamCutMidwaySaysSoAndCountsWhatCame(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Length", "100000") // promise more than is sent, then close: an unexpected end
		_, _ = io.WriteString(w, events(`{"choices":[{"index":0,"delta":{"content":"`+strings.Repeat("x", 400)+`"}}]}`))
		w.(http.Flusher).Flush()
		conn, buf, _ := w.(http.Hijacker).Hijack()
		_ = buf.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	_, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq)
	var pe *Error
	if !errors.Is(err, ErrServer) || !strings.Contains(err.Error(), "closed before the answer ended") || !errors.As(err, &pe) || pe.Usage.OutputTokens != 100 {
		t.Fatalf("%v %+v", err, pe)
	}
	// the answer had begun: whatever its kind, this is no refusal before any answer, and the tokens may be billed
	if !Started(err) {
		t.Errorf("an answer cut mid-stream is not marked as started: %+v", pe)
	}
}

// A refusal before any answer (an error status) is not marked as started: nothing was produced.
func TestAnErrorStatusIsNotStarted(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"message":"overloaded"}}`)
	}))
	t.Cleanup(srv.Close)
	_, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq)
	if !errors.Is(err, ErrServer) || Started(err) {
		t.Fatalf("an error status: %v, started %v", err, Started(err))
	}
}

func TestOpenAIStreamThatGoesQuietTimesOut(t *testing.T) { //nolint:paralleltest // sets streamIdle
	old := streamIdle
	streamIdle = 200 * time.Millisecond
	t.Cleanup(func() { streamIdle = old })
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		bw := bufio.NewWriter(w)
		_, _ = bw.WriteString(events(`{"choices":[{"index":0,"delta":{"content":"x"}}]}`))
		_ = bw.Flush()
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	_, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq)
	if !errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), "stopped arriving") {
		t.Fatalf("%v", err)
	}
}

func TestOpenAIABadRequestForAnotherReasonKeepsStreamingOn(t *testing.T) {
	t.Parallel()
	var streamed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"stream":true`) {
			streamed.Add(1)
		}
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"error":{"message":"this model does not support tools"}}`)
	}))
	t.Cleanup(srv.Close)
	p := must(t, scfg(t, srv.URL))
	for range 2 {
		if _, err := p.Complete(context.Background(), simpleReq); !errors.Is(err, ErrRequest) {
			t.Fatalf("%v", err)
		}
	}
	if streamed.Load() != 2 {
		t.Fatalf("a 400 the plain call gets too must not turn streaming off: %d streamed", streamed.Load())
	}
}

func TestOpenAIHeadersLateIsNotIdle(t *testing.T) { //nolint:paralleltest // sets streamIdle
	old := streamIdle
	streamIdle = 100 * time.Millisecond
	t.Cleanup(func() { streamIdle = old })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // a model that loads first: the headers come after longer than the idle limit
		case <-time.After(400 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, events(`{"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`, `[DONE]`))
	}))
	t.Cleanup(srv.Close)
	if resp, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq); err != nil || resp.Text != "ok" {
		t.Fatalf("%+v %v", resp, err)
	}
}

// A rate-limit or key error a gateway sends as the stream's first event (no answer began) is a refusal before any answer, not a started
// (paid) answer; the same error after part of the answer is.
func TestAnErrorEventBeforeAnyAnswerIsNotStarted(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		events(`{"error":{"code":"rate_limit_exceeded","message":"slow down"}}`),
		events(`{"error":{"code":401,"message":"invalid api key"}}`),
	} {
		srv := sse(t, body, "text/event-stream", nil)
		_, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq)
		if err == nil || Started(err) {
			t.Errorf("an error event before any answer: %v, started %v", err, Started(err))
		}
	}
	srv := sse(t, events(`{"choices":[{"index":0,"delta":{"content":"Part of the answer"}}]}`)+events(`{"error":{"code":"server_error","message":"overloaded"}}`),
		"text/event-stream", nil)
	if _, err := must(t, scfg(t, srv.URL)).Complete(context.Background(), simpleReq); err == nil || !Started(err) {
		t.Errorf("an error event after part of the answer: %v, started %v", err, Started(err))
	}
}

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"sync"
	"time"
)

// openAI speaks Chat Completions: POST {base}/chat/completions with a bearer key (omitted when there is
// none, as for a local Ollama). The base URL includes the version path, e.g. https://api.openai.com/v1.
type openAI struct {
	h      *httpClient
	model  string
	compat bool
}

// plainServers are the servers (address and model) that refused streaming or stream without token counts, for the life of the process:
// a client is built per call, so the knowledge lives here, and such a server is sent plain at once instead of answering twice.
var plainServers sync.Map

func (o *openAI) plainKey() string { return o.h.base.String() + "\x00" + o.model }

func (o *openAI) String() string { return "provider(openai)" }

func (o *openAI) Complete(ctx context.Context, r Request) (Response, error) {
	if err := checkRequest(r); err != nil {
		return Response{}, err
	}
	if r.Web != nil {
		return Response{}, ErrNoWebTools
	}
	headers := map[string]string{}
	if o.h.key.IsSet() {
		headers["Authorization"] = "Bearer " + o.h.key.Reveal()
	}
	r.Effort = "" // not a field this adapter sends
	return withOptional(o.plainKey(), r, func(r Request) (Response, error) {
		body, err := o.encode(r)
		if err != nil {
			return Response{}, err
		}
		return o.stream(ctx, r.Timeout, headers, body)
	})
}

// stream sends the request streamed (stream.go) and decodes the folded answer like a non-streamed one. A server that ignores "stream"
// answers a plain body, decoded as it is. One that refuses the request as streamed (400, 404, 415 or 422 before any event), or streams to
// its end without token counts (which every call must carry), is asked once more without the streaming fields; only when that plain call
// answers is the server sent plain from then on (a 400 for something else, tools a model does not take, fails the same way plain and
// keeps streaming on). The tokens of a stream that failed midway, or of one that came without its counts, are counted from what was
// received.
func (o *openAI) stream(ctx context.Context, timeout time.Duration, headers map[string]string, body map[string]any) (Response, error) {
	if _, ok := plainServers.Load(o.plainKey()); ok {
		return o.once(ctx, timeout, headers, body)
	}
	streamed := maps.Clone(body)
	streamed["stream"] = true
	streamed["stream_options"] = map[string]any{"include_usage": true}
	f := &oaiFold{key: o.h.key, limit: o.h.maxBody}
	plain, done, err := o.h.postEvents(ctx, timeout, "/chat/completions", headers, streamed, f.add)
	reqBytes := func() int {
		n, _ := json.Marshal(body)
		return len(n)
	}
	switch {
	case errors.Is(err, errStreamPlain):
		return decodeOpenAI(plain)
	case refusesStreaming(err):
		res, perr := o.once(ctx, timeout, headers, body)
		if perr == nil {
			plainServers.Store(o.plainKey(), true)
		}
		return res, perr
	case err != nil:
		var pe *Error
		if errors.As(err, &pe) && pe.Usage == (Usage{}) {
			pe.Usage = f.spent(reqBytes())
		}
		return Response{}, err
	}
	data, err := f.body(done)
	if err != nil {
		return Response{}, err
	}
	if f.usageIn == nil && done { // streamed to its end without token counts: this server streams without them
		spent := f.spent(reqBytes())
		res, perr := o.once(ctx, timeout, headers, body)
		if perr != nil {
			return res, perr
		}
		plainServers.Store(o.plainKey(), true)
		res.Usage = Usage{InputTokens: min(res.Usage.InputTokens+spent.InputTokens, MaxUsageTokens), OutputTokens: min(res.Usage.OutputTokens+spent.OutputTokens, MaxUsageTokens),
			CachedTokens: res.Usage.CachedTokens, CacheWriteTokens: res.Usage.CacheWriteTokens}
		return res, nil
	}
	return decodeOpenAI(data)
}

// once sends the request not streamed.
func (o *openAI) once(ctx context.Context, timeout time.Duration, headers map[string]string, body map[string]any) (Response, error) {
	data, err := o.h.post(ctx, timeout, "/chat/completions", headers, body)
	if err != nil {
		return Response{}, err
	}
	return decodeOpenAI(data)
}

// refusesStreaming says whether err is a server's refusal of the request as sent, which a server that does not know the streaming
// fields gives.
func refusesStreaming(err error) bool {
	var pe *Error
	return errors.As(err, &pe) && errors.Is(pe.Kind, ErrRequest) && (pe.Status == 400 || pe.Status == 404 || pe.Status == 415 || pe.Status == 422)
}

// oaiUsage is the token count of an answer; what came from the cache is part of prompt_tokens (prompt_tokens_details at OpenAI and most
// servers, prompt_cache_hit_tokens at DeepSeek).
type oaiUsage struct {
	In      *int `json:"prompt_tokens"`
	Out     *int `json:"completion_tokens"`
	Hit     int  `json:"prompt_cache_hit_tokens,omitempty"`
	Details *struct {
		Cached int `json:"cached_tokens"`
		Write  int `json:"cache_write_tokens"`
	} `json:"prompt_tokens_details,omitempty"`
}

type oaiToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type oaiMessage struct {
	Role       string        `json:"role"`
	Content    any           `json:"content"` // *string, or content blocks (cache.go)
	ToolCalls  []oaiToolCall `json:"tool_calls,omitempty"`
	ToolCallID string        `json:"tool_call_id,omitempty"`
}

func (o *openAI) encode(r Request) (map[string]any, error) {
	var msgs []oaiMessage
	str := func(s string) *string { return &s }
	if r.System != "" {
		var system any = str(r.System)
		if stable, rest, ok := r.split(); ok && markedByRouter(o.h.base.Hostname(), o.model) {
			system = textBlocks(stable, rest)
		}
		msgs = append(msgs, oaiMessage{Role: "system", Content: system})
	}
	for _, m := range r.Messages {
		switch m.Role {
		case RoleUser:
			msgs = append(msgs, oaiMessage{Role: "user", Content: str(m.Text)})
		case RoleAssistant:
			am := oaiMessage{Role: "assistant", Content: (*string)(nil)}
			if m.Text != "" || len(m.ToolCalls) == 0 {
				am.Content = str(m.Text)
			}
			for _, c := range m.ToolCalls {
				in, ok := object(c.Arguments)
				if !ok {
					return nil, badResponse("tool call arguments are not a JSON object")
				}
				tc := oaiToolCall{ID: c.ID, Type: "function"}
				tc.Function.Name, tc.Function.Arguments = c.Name, string(in)
				am.ToolCalls = append(am.ToolCalls, tc)
			}
			msgs = append(msgs, am)
		case RoleTool:
			for _, t := range m.ToolResults {
				msgs = append(msgs, oaiMessage{Role: "tool", ToolCallID: t.CallID, Content: str(t.Content)})
			}
		default:
			return nil, badResponse("unknown message role")
		}
	}
	body := map[string]any{"model": o.model, "messages": msgs}
	if o.compat {
		body["max_tokens"] = r.MaxTokens
	} else {
		body["max_completion_tokens"] = r.MaxTokens
	}
	if stable, _, ok := r.split(); ok && o.h.base.Hostname() == "api.openai.com" {
		body["prompt_cache_key"] = cacheKey(o.model, stable)
	}
	if len(r.Tools) > 0 {
		ts := make([]map[string]any, 0, len(r.Tools))
		for _, t := range r.Tools {
			ts = append(ts, map[string]any{"type": "function", "function": map[string]any{
				"name": t.Name, "description": t.Description, "parameters": schemaOrEmpty(t.InputSchema)}})
		}
		body["tools"] = ts
	}
	if r.Schema != nil {
		schema, err := outputSchema(r.Schema.JSON)
		if err != nil {
			return nil, err
		}
		body["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{
			"name": r.Schema.Name, "schema": schema, "strict": true}}
	}
	return body, nil
}

// decodeOpenAI turns a Chat Completions body into a Response; anything unexpected is ErrBadResponse.
// message.refusal and finish_reason content_filter are refusals: ErrRefused, content dropped.
func decodeOpenAI(data []byte) (Response, error) {
	var w struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content   *string       `json:"content"`
				Refusal   *string       `json:"refusal"`
				ToolCalls []oaiToolCall `json:"tool_calls"`
			} `json:"message"`
			Finish string `json:"finish_reason"`
		} `json:"choices"`
		Usage oaiUsage        `json:"usage"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(data, &w); err != nil {
		return Response{}, badResponse("body is not JSON")
	}
	if len(w.Error) > 0 && string(w.Error) != "null" {
		return Response{}, badResponse("the provider sent an error inside a successful answer")
	}
	if len(w.Choices) == 0 {
		return Response{}, badResponse("no choices")
	}
	u, ok := usage(w.Usage.In, w.Usage.Out)
	if !ok {
		return Response{}, badResponse("missing or out-of-range token usage")
	}
	u = u.cached(w.Usage.Hit, 0)
	if d := w.Usage.Details; d != nil && d.Cached > 0 {
		u = u.cached(d.Cached, d.Write)
	} else if d != nil {
		u = u.cached(u.CachedTokens, d.Write)
	}
	c := w.Choices[0]
	if c.Message.Refusal != nil && *c.Message.Refusal != "" {
		return Response{}, refusal("refusal", u)
	}
	if c.Finish == "content_filter" {
		return Response{}, refusal("content_filter", u)
	}
	res := Response{Model: w.Model, Usage: u}
	if c.Message.Content != nil {
		res.Text = *c.Message.Content
	}
	for _, tc := range c.Message.ToolCalls {
		args, ok := object(json.RawMessage(tc.Function.Arguments))
		if tc.Function.Name == "" || !ok {
			return Response{}, badResponse("malformed tool call")
		}
		res.ToolCalls = append(res.ToolCalls, ToolCall{ID: tc.ID, Name: tc.Function.Name, Arguments: args})
	}
	switch {
	case len(res.ToolCalls) > 0 || c.Finish == "tool_calls":
		res.Stop = StopToolUse
	case c.Finish == "stop":
		res.Stop = StopEnd
	case c.Finish == "length":
		res.Stop = StopMaxTokens
	default:
		res.Stop = StopOther
	}
	return res, nil
}

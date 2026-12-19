package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// Streaming. A provider that generates a long answer sends nothing until it is done when the request is not streamed, and a gateway in
// front of it (Cloudflare, a reverse proxy) gives up waiting for the first byte after its own limit (Cloudflare: 100 s, HTTP 524), so a
// research turn on a slow model failed while a short test passed. A streamed request gets its headers at once and its answer as
// Server-Sent Events; the events are folded back into the body a non-streamed request returns, so the same decoder and every check it
// makes apply to both.

const (
	// streamLineMax caps one event line: no provider sends a chunk near it.
	streamLineMax = 1 << 20
	// streamRawFactor caps the whole event stream at this many times the answer cap: the events repeat their framing per token.
	streamRawFactor = 8
)

// errStreamPlain is returned by postEvents when the server answered a plain JSON body instead of events (it ignores "stream").
var errStreamPlain = errors.New("not an event stream")

// streamIdle is how long a stream may send nothing (no event, no keep-alive) before the call is given up: a provider that streams sends
// a token or a keep-alive well within it. A variable for the tests.
var streamIdle = 2 * time.Minute

// postEvents sends body to base+path asking for Server-Sent Events, within the client's timeout or the request's own when longer, and
// hands the data of each event to onData until the stream ends; done reports whether the stream ended with the "[DONE]" event. A 2xx
// answer whose first character opens a JSON object comes back as plain (the server ignored "stream", whatever its Content-Type says),
// to be decoded as a non-streamed body. A stream that sends nothing for streamIdle, or that is closed before its end, is an error of
// its own. Every error is classified like post's and never contains the key or the URL.
func (h *httpClient) postEvents(ctx context.Context, timeout time.Duration, path string, headers map[string]string, body any,
	onData func([]byte) error) (plain []byte, done bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, max(h.timeout, timeout))
	defer cancel()
	rctx, rcancel := context.WithCancel(ctx)
	defer rcancel()
	// The time before the headers is bounded by the call's own deadline only (a model that loads, or reads a long prompt, sends nothing
	// until then); from the headers on, a stream that goes quiet for streamIdle is given up.
	resp, err := h.send(rctx, path, "text/event-stream", headers, body)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	var idled atomic.Bool
	idle := time.AfterFunc(streamIdle, func() { idled.Store(true); rcancel() })
	defer idle.Stop()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, err := h.readAll(ctx, resp)
		return nil, false, err
	}
	// from here the provider had answered 2xx: an error is one the provider may bill (Error.Started), except an error event it sent
	// before any part of the answer (a gateway's rate limit or key refusal as the stream's first event): a refusal before any answer
	var began, refused bool
	defer func() {
		if !refused {
			markStarted(err)
		}
	}()
	raw := &countingReader{r: resp.Body, left: h.maxBody * streamRawFactor, read: func() { idle.Reset(streamIdle) }}
	rd := bufio.NewReaderSize(raw, 64<<10)
	if first, perr := firstByte(rd); perr == nil && first == '{' { // a plain body: the server ignored "stream"
		data, err := io.ReadAll(io.LimitReader(rd, h.maxBody+1))
		if err != nil {
			if idled.Load() {
				return nil, false, newErr(ErrTimeout, 0, fmt.Sprintf("the answer stopped arriving: nothing for %v", streamIdle), h.key)
			}
			return nil, false, h.transportErr(ctx, err)
		}
		if int64(len(data)) > h.maxBody {
			return nil, false, newErr(ErrTooLarge, resp.StatusCode, fmt.Sprintf("more than %d bytes", h.maxBody), h.key)
		}
		return data, false, errStreamPlain
	}
	var data bytes.Buffer
	flush := func() (bool, error) {
		if data.Len() == 0 {
			return false, nil
		}
		d := bytes.Clone(data.Bytes())
		data.Reset()
		if string(d) == "[DONE]" {
			return true, nil
		}
		err := onData(d)
		switch {
		case err == nil:
			began = true
		case !began:
			refused = true
		}
		return false, err
	}
	for {
		line, err := readLine(rd)
		if err != nil {
			switch {
			case raw.over:
				return nil, false, newErr(ErrTooLarge, resp.StatusCode, fmt.Sprintf("the answer stream passed %d bytes", h.maxBody*streamRawFactor), h.key)
			case errors.Is(err, errLineTooLong):
				return nil, false, newErr(ErrTooLarge, resp.StatusCode, fmt.Sprintf("an event of the answer stream passed %d bytes", streamLineMax), h.key)
			case errors.Is(err, io.EOF):
				d, ferr := flush()
				return nil, d, ferr
			case idled.Load():
				return nil, false, newErr(ErrTimeout, 0, fmt.Sprintf("the answer stopped arriving: nothing for %v", streamIdle), h.key)
			case errors.Is(err, io.ErrUnexpectedEOF) && ctx.Err() == nil:
				return nil, false, newErr(ErrServer, resp.StatusCode, "the connection closed before the answer ended", h.key)
			}
			return nil, false, h.transportErr(ctx, err)
		}
		switch {
		case line == "": // the end of an event
			d, ferr := flush()
			if ferr != nil || d {
				return nil, d, ferr
			}
		case strings.HasPrefix(line, ":"): // a comment: a keep-alive
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		default: // event:, id:, retry: and unknown fields carry nothing the answer needs
		}
	}
}

// firstByte is the first character of the body that is not white space, left unread.
func firstByte(rd *bufio.Reader) (byte, error) {
	for {
		b, err := rd.Peek(1)
		if err != nil {
			return 0, err
		}
		switch b[0] {
		case ' ', '\t', '\r', '\n':
			_, _ = rd.ReadByte()
		default:
			return b[0], nil
		}
	}
}

var errLineTooLong = errors.New("event line too long")

// readLine reads one line without its end (LF, CRLF or a lone CR before LF), at most streamLineMax bytes.
func readLine(rd *bufio.Reader) (string, error) {
	var b []byte
	for {
		chunk, isPrefix, err := rd.ReadLine()
		if err != nil {
			if len(b) > 0 && errors.Is(err, io.EOF) {
				return string(b), nil
			}
			return "", err
		}
		b = append(b, chunk...)
		if len(b) > streamLineMax {
			return "", errLineTooLong
		}
		if !isPrefix {
			return string(b), nil
		}
	}
}

// countingReader stops a stream after left bytes and calls read after every read that got bytes.
type countingReader struct {
	r    io.Reader
	left int64
	over bool
	read func()
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		c.over = true
		return 0, io.ErrUnexpectedEOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if n > 0 && c.read != nil {
		c.read()
	}
	return n, err
}

// oaiChunk is one Chat Completions stream event.
type oaiChunk struct {
	Model   string `json:"model"`
	Choices []struct {
		Index int `json:"index"`
		Delta struct {
			Content   *string `json:"content"`
			Refusal   *string `json:"refusal"`
			ToolCalls []struct {
				Index    *int   `json:"index"`
				ID       string `json:"id"`
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		Finish *string `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		In  *int `json:"prompt_tokens"`
		Out *int `json:"completion_tokens"`
	} `json:"usage"`
	Error json.RawMessage `json:"error"`
}

// oaiFold folds the chunks of a streamed Chat Completions answer into the body a non-streamed one returns.
type oaiFold struct {
	key     Secret
	limit   int64
	size    int64
	model   string
	content *strings.Builder
	refusal strings.Builder
	calls   []oaiToolCall
	args    []*strings.Builder // the argument pieces of each call, joined in body
	finish  string
	usageIn *int
	usageOu *int
}

func (f *oaiFold) add(data []byte) error {
	var c oaiChunk
	if err := json.Unmarshal(data, &c); err != nil {
		return badResponse("an event of the answer stream is not JSON")
	}
	if len(c.Error) > 0 && string(c.Error) != "null" {
		return newErr(streamErrKind(c.Error), http.StatusOK, errorText(data), f.key)
	}
	if c.Model != "" {
		f.model = c.Model
	}
	if c.Usage != nil && c.Usage.In != nil && c.Usage.Out != nil {
		f.usageIn, f.usageOu = c.Usage.In, c.Usage.Out
	}
	for _, ch := range c.Choices {
		if ch.Index != 0 {
			continue // one answer was asked for
		}
		d := ch.Delta
		if d.Content != nil {
			if f.content == nil {
				f.content = &strings.Builder{}
			}
			f.content.WriteString(*d.Content)
			f.size += int64(len(*d.Content))
		}
		if d.Refusal != nil {
			f.refusal.WriteString(*d.Refusal)
			f.size += int64(len(*d.Refusal))
		}
		for _, tc := range d.ToolCalls {
			i := len(f.calls) - 1 // a server that leaves out the index continues the last call, or starts one with an id
			if tc.Index != nil {
				i = *tc.Index
			} else if tc.ID != "" || i < 0 {
				i = len(f.calls)
			}
			if i < 0 || i > 63 {
				return badResponse("malformed tool call")
			}
			for len(f.calls) <= i {
				f.calls = append(f.calls, oaiToolCall{Type: "function"})
				f.args = append(f.args, &strings.Builder{})
			}
			if tc.ID != "" && f.calls[i].ID != "" && f.calls[i].ID != tc.ID { // a new call under a reused index
				if i = len(f.calls); i > 63 {
					return badResponse("malformed tool call")
				}
				f.calls = append(f.calls, oaiToolCall{Type: "function"})
				f.args = append(f.args, &strings.Builder{})
			}
			call := &f.calls[i]
			if tc.ID != "" {
				call.ID = tc.ID
			}
			if call.Function.Name == "" { // some servers repeat the name in every delta
				call.Function.Name = tc.Function.Name
			}
			_, _ = f.args[i].WriteString(tc.Function.Arguments)
			f.size += int64(len(tc.Function.Arguments))
		}
		if ch.Finish != nil && *ch.Finish != "" {
			f.finish = *ch.Finish
		}
	}
	if f.size > f.limit {
		return newErr(ErrTooLarge, http.StatusOK, fmt.Sprintf("more than %d bytes", f.limit), f.key)
	}
	return nil
}

// spent estimates the tokens of a stream that failed before its usage: what was received, at 4 bytes per token, and the request's
// own size; zero when nothing was received (the provider had not started).
func (f *oaiFold) spent(requestBytes int) Usage {
	if u, ok := usage(f.usageIn, f.usageOu); ok {
		return u
	}
	if f.size == 0 {
		return Usage{}
	}
	return Usage{InputTokens: min(requestBytes/4, MaxUsageTokens), OutputTokens: min(int(f.size+3)/4, MaxUsageTokens)}
}

// streamErrKind classes an error event by its code or type: a rate limit, a refused key, or else a server error.
func streamErrKind(raw json.RawMessage) error {
	var e struct {
		Code   any    `json:"code"`
		Type   string `json:"type"`
		Status any    `json:"status"`
	}
	_ = json.Unmarshal(raw, &e)
	words := strings.ToLower(fmt.Sprint(e.Code, " ", e.Type, " ", e.Status))
	switch {
	case strings.Contains(words, "429") || strings.Contains(words, "rate"):
		return ErrRateLimited
	case strings.Contains(words, "401") || strings.Contains(words, "403") || strings.Contains(words, "auth") || strings.Contains(words, "api_key") || strings.Contains(words, "permission"):
		return ErrAuth
	}
	return ErrServer
}

// body is the folded answer as a non-streamed body; done says whether the stream ended with "[DONE]". A stream that ended early with no
// finish reason is a bad response: the answer stopped before its end.
func (f *oaiFold) body(done bool) ([]byte, error) {
	if !done && f.finish == "" {
		return nil, badResponse("the answer stream stopped before its end")
	}
	type msg struct {
		Content   *string       `json:"content"`
		Refusal   *string       `json:"refusal,omitempty"`
		ToolCalls []oaiToolCall `json:"tool_calls,omitempty"`
	}
	for i := range f.calls {
		f.calls[i].Function.Arguments = f.args[i].String()
	}
	m := msg{ToolCalls: f.calls}
	if f.content != nil {
		s := f.content.String()
		m.Content = &s
	}
	if f.refusal.Len() > 0 {
		s := f.refusal.String()
		m.Refusal = &s
	}
	w := map[string]any{"model": f.model, "choices": []any{map[string]any{"message": m, "finish_reason": f.finish}}}
	if f.usageIn != nil && f.usageOu != nil {
		w["usage"] = map[string]any{"prompt_tokens": *f.usageIn, "completion_tokens": *f.usageOu}
	}
	return json.Marshal(w)
}

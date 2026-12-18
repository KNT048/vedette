package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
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

// postEvents sends body to base+path asking for Server-Sent Events, within the client's timeout or the request's own when longer, and
// hands the data of each event to onData until the stream ends; done reports whether the stream ended with the "[DONE]" event. A 2xx
// answer that is not an event stream comes back as plain (the server ignored "stream"), to be decoded as a non-streamed body. Every
// error is classified like post's and never contains the key or the URL.
func (h *httpClient) postEvents(ctx context.Context, timeout time.Duration, path string, headers map[string]string, body any,
	onData func([]byte) error) (plain []byte, done bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, max(h.timeout, timeout))
	defer cancel()
	resp, err := h.send(ctx, path, "text/event-stream", headers, body)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); resp.StatusCode < 200 || resp.StatusCode >= 300 || mt != "text/event-stream" {
		data, err := h.readAll(ctx, resp)
		if err != nil {
			return nil, false, err
		}
		return data, false, errStreamPlain
	}
	raw := &countingReader{r: resp.Body, left: h.maxBody * streamRawFactor}
	rd := bufio.NewReaderSize(raw, 64<<10)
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
		return false, onData(d)
	}
	for {
		line, err := readLine(rd)
		if err != nil {
			if raw.over {
				return nil, false, newErr(ErrTooLarge, resp.StatusCode, fmt.Sprintf("the answer stream passed %d bytes", h.maxBody*streamRawFactor), h.key)
			}
			if errors.Is(err, io.EOF) {
				d, ferr := flush()
				return nil, d, ferr
			}
			if errors.Is(err, errLineTooLong) {
				return nil, false, badResponse("an event of the answer stream is too long")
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

// countingReader stops a stream after left bytes.
type countingReader struct {
	r    io.Reader
	left int64
	over bool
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
		return newErr(ErrServer, http.StatusOK, errorText(data), f.key)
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
			}
			call := &f.calls[i]
			if tc.ID != "" {
				call.ID = tc.ID
			}
			if tc.Function.Name != "" {
				call.Function.Name = tc.Function.Name
			}
			call.Function.Arguments += tc.Function.Arguments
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

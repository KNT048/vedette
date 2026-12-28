package ai

// A service of its own for the tests of the engine, with a model that plays what a test scripts.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/ai/provider"
	"github.com/knt048/vedette/modules/core"
)

// reply is one scripted answer of the model. in 0: the model reports what a real one would for the request; below 0: it reports nothing.
type reply struct {
	text            string
	calls           []provider.ToolCall
	err             error
	in, out, cached int
}

type engine struct {
	*Service
	t       *testing.T
	now     time.Time
	mu      sync.Mutex
	replies []reply // the last one repeats
	reqs    []provider.Request
	names   []string // the profile of each request
	spent   int      // numbers the rows a test makes
}

func newEngine(t *testing.T, change ...func(*Config)) *engine {
	t.Helper()
	e := &engine{t: t, now: time.Date(2026, 11, 10, 3, 0, 0, 0, time.UTC), replies: []reply{{text: "ok"}}}
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "ai", FS: Migrations})
	sec, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{DB: db, Secrets: sec, Audit: audit.New(e.clock), Clock: e.clock, Zone: func(context.Context) string { return "UTC" },
		Factory: func(p Profile) (provider.Provider, error) { return engineModel{e, p.Name}, nil }}
	for _, f := range change {
		f(&cfg)
	}
	if e.Service, err = New(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *engine) clock() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now }

func (e *engine) add(name string, location Location) {
	e.t.Helper()
	in := ProfileInput{Name: name, Kind: "anthropic", BaseURL: "https://api.anthropic.com", Model: "claude-x-1", APIKey: "test-key-AAAA1111", Location: location}
	if location == LocationInternal {
		in = ProfileInput{Name: name, Kind: "openai-compatible", BaseURL: "http://192.168.10.5:11434/v1", Model: "qwen3:8b", Location: location}
	}
	if _, err := e.AddProfile(context.Background(), "admin@acme.example", in); err != nil {
		e.t.Fatal(err)
	}
}

// hook adds a hook of the company's own on what goes to the model.
func (e *engine) hook(name, keyword string, when HookWhen, action HookAction) {
	e.t.Helper()
	if _, err := e.AddHook(context.Background(), "admin@acme.example", HookJSON{Name: name, When: when, Match: HookMatchJSON{Type: MatchKeywords, Pattern: keyword}, Action: action, Message: "Not for the AI.", Enabled: true}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *engine) play(r ...reply) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.replies, e.reqs, e.names = r, nil, nil
}

func (e *engine) requests() []provider.Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]provider.Request(nil), e.reqs...)
}

type engineModel struct {
	e    *engine
	name string
}

func (m engineModel) Complete(_ context.Context, req provider.Request) (provider.Response, error) {
	e := m.e
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.replies[min(len(e.reqs), len(e.replies)-1)]
	e.reqs = append(e.reqs, req)
	e.names = append(e.names, m.name)
	if r.err != nil {
		return provider.Response{}, r.err
	}
	in, out := r.in, r.out
	switch {
	case in == 0:
		in = requestSize(req) / 4
	case in < 0:
		in = 0
	}
	if out == 0 {
		out = 3
	}
	res := provider.Response{Text: r.text, Usage: provider.Usage{InputTokens: in, OutputTokens: out, CachedTokens: r.cached}, Stop: provider.StopEnd}
	for i, c := range r.calls {
		c.ID = fmt.Sprintf("call_%d_%d", len(e.reqs), i)
		res.ToolCalls = append(res.ToolCalls, c)
		res.Stop = provider.StopToolUse
	}
	return res, nil
}

func requestSize(r provider.Request) int {
	n := utf8.RuneCountInString(r.System)
	for _, m := range r.Messages {
		n += utf8.RuneCountInString(m.Text)
		for _, t := range m.ToolResults {
			n += utf8.RuneCountInString(t.Content)
		}
	}
	return n
}

func toolCall(name, args string) provider.ToolCall {
	return provider.ToolCall{Name: name, Arguments: json.RawMessage(args)}
}

// sent is everything of a request a model reads: the instructions, the messages and the results of the lookups.
func sent(r provider.Request) string {
	var b strings.Builder
	b.WriteString(r.System)
	for _, m := range r.Messages {
		b.WriteString("\n" + m.Text)
		for _, t := range m.ToolResults {
			b.WriteString("\n" + t.Content)
		}
	}
	return b.String()
}

// actRowOf is what the tests read of an activity row.
type actRowOf struct {
	Summary          string
	Hooks            []string
	Result           string
	TokensIn, Cached int
}

func (e *engine) lastRow() actRowOf {
	e.t.Helper()
	var r actRowOf
	var hooks string
	if err := e.cfg.DB.Reader().QueryRowContext(context.Background(), `SELECT summary, hooks, result, tokens_in, tokens_cached FROM ai_activity ORDER BY seq DESC LIMIT 1`).Scan(&r.Summary, &hooks, &r.Result, &r.TokensIn, &r.Cached); err != nil {
		e.t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(hooks), &r.Hooks); err != nil {
		e.t.Fatal(err)
	}
	return r
}

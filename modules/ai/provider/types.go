// Package provider talks to LLM providers (Anthropic Messages, OpenAI Chat Completions, Google Gemini
// generateContent) behind one small interface. It knows nothing about jobs, routing or privacy rules:
// the ai package decides which profile may receive which data (INV-3); this package only moves bytes.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"
)

// APIStyle is the wire format a server speaks: Messages (anthropic), Chat Completions (openai), generateContent (gemini).
type APIStyle string

// The three wire formats.
const (
	StyleAnthropic APIStyle = "anthropic"
	StyleOpenAI    APIStyle = "openai"
	StyleGemini    APIStyle = "gemini"
)

// Provider sends one normalised request and returns one normalised response.
type Provider interface {
	Complete(ctx context.Context, req Request) (Response, error)
}

// Role of a message in the normalised conversation: user, assistant, or tool (results for the previous assistant turn).
type Role string

// Message roles.
const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool" // carries ToolResults for the tool calls of the previous assistant message
)

// Message is one turn. An assistant turn may carry ToolCalls; a tool turn carries ToolResults.
type Message struct {
	Role        Role
	Text        string
	ToolCalls   []ToolCall
	ToolResults []ToolResult
	// Raw is the provider's own content of an assistant turn (Anthropic: the array of content blocks, which
	// includes thinking blocks). When set, the Anthropic adapter replays it unchanged instead of rebuilding
	// the turn from Text and ToolCalls; other adapters ignore it. It must be a JSON array.
	Raw json.RawMessage
}

// ToolDef describes a read-only tool offered to the model. Which tools may be offered is decided by the
// ai package (INV-14); a provider sends whatever it is given.
type ToolDef struct {
	Name        string
	Description string
	InputSchema json.RawMessage // JSON Schema object
}

// ToolCall is a tool use requested by the model. Arguments is a JSON object.
type ToolCall struct {
	ID        string
	Name      string
	Arguments json.RawMessage
}

// ToolResult answers a ToolCall. Name is needed by Gemini, which matches results by name.
type ToolResult struct {
	CallID  string
	Name    string
	Content string
	IsError bool
}

// Schema asks for structured output: the reply text must be a JSON document matching JSON.
type Schema struct {
	Name string // letters, digits, underscore, dash; at most 64
	JSON json.RawMessage
}

// WebTools asks for the provider's own web search and page fetch (Anthropic's server tools): the provider runs them on its side, the
// box never sees the requests, only what the tools returned. Searches and Fetches cap the uses in one request, PageTokens the text of
// one fetched page. Only the Anthropic adapter sends them; every other adapter refuses such a request (ErrNoWebTools), so the caller
// offers its own fetch tool instead.
type WebTools struct {
	Searches, Fetches, PageTokens int
}

// Request is the normalised request. MaxTokens must be positive; the model comes from the profile.
type Request struct {
	System    string
	Messages  []Message
	Tools     []ToolDef
	Schema    *Schema
	MaxTokens int
	Web       *WebTools // nil: no provider-side web tools
	// Effort asks a model that weighs how much to think and use tools for that much: "high" (Messages API output_config.effort; the
	// other adapters ignore it); "" leaves the provider's default.
	Effort string
	// CachePrefix is the length of the start of System that every call of the job shares, when the caller expects another such call
	// within minutes: what is worth keeping in the provider's prompt cache (cache.go). 0 = none.
	CachePrefix int
	// CacheTurns marks a conversation that goes on (a tool loop): the next request starts with all of this one.
	CacheTurns bool
	// Timeout bounds this request when it is longer than the client's own timeout (Config.Timeout): a research turn whose provider-side
	// tools search and read for minutes. Zero = the client's. The caller's context can only make it shorter.
	Timeout time.Duration
}

// WebUse is what the provider's own web tools did in one response: the searches it counted, the queries and the addresses it fetched,
// the text the tools returned (fetched documents, the source text of citations) and the error codes of failed tool calls.
type WebUse struct {
	Searches int
	Queries  []string
	Fetched  []string
	Texts    []string
	Errors   []string
	// Docs are the text documents web_fetch returned, each with the address it was read from: what another research of the same CVE
	// can read from the box instead of fetching it again. A document that is not text (a PDF's base64 source) is not kept.
	Docs []WebDoc
}

// WebDoc is one page the provider's web_fetch read: its address, its title and its text as the tool returned it (within the request's
// PageTokens).
type WebDoc struct {
	URL, Title, Text string
}

// StopReason is why generation ended: end, max_tokens, tool_use or other.
type StopReason string

// Stop reasons.
const (
	StopEnd       StopReason = "end"
	StopMaxTokens StopReason = "max_tokens"
	StopToolUse   StopReason = "tool_use"
	// StopPause: the provider paused a long turn of its own server tools; send the conversation back with this turn to let it go on.
	StopPause StopReason = "pause"
	StopOther StopReason = "other"
	// StopRefusal never appears in a successful Response: a refusal is returned as an error (ErrRefused).
	StopRefusal StopReason = "refusal"
)

// Usage counts tokens as reported by the provider. InputTokens is every token of the prompt; CachedTokens are those of them the provider
// read from its prompt cache, CacheWriteTokens those it stored there (0 when it reports none).
type Usage struct{ InputTokens, OutputTokens, CachedTokens, CacheWriteTokens int }

// Plus is the usage of two requests together.
func (u Usage) Plus(v Usage) Usage {
	return Usage{u.InputTokens + v.InputTokens, u.OutputTokens + v.OutputTokens, u.CachedTokens + v.CachedTokens, u.CacheWriteTokens + v.CacheWriteTokens}
}

// cached sets how much of the prompt came from and went to the cache; a count outside the prompt is not believed.
func (u Usage) cached(read, write int) Usage {
	if read >= 0 && write >= 0 && read <= u.InputTokens && write <= u.InputTokens-read {
		u.CachedTokens, u.CacheWriteTokens = read, write
	}
	return u
}

// Response is the normalised reply.
type Response struct {
	Text      string
	ToolCalls []ToolCall
	Usage     Usage
	Stop      StopReason
	Model     string
	// Raw is the assistant content as the provider sent it (Anthropic only); pass it back in Message.Raw.
	Raw json.RawMessage
	// Web is what the provider's own web tools did (Request.Web); zero otherwise.
	Web WebUse
}

// Secret holds an API key. It never prints, logs or marshals its value; only Reveal returns it.
type Secret struct{ v *string } // a pointer: fmt prints an address, not the text, even for an unexported field

// NewSecret wraps a key.
func NewSecret(v string) Secret { return Secret{v: &v} }

// Reveal returns the key for use in a request header. Call it at the last moment, never log the result.
func (s Secret) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}

// IsSet reports whether a key exists.
func (s Secret) IsSet() bool { return s.Reveal() != "" }

// Last4 returns the last four characters, for the UI (SYS-4).
func (s Secret) Last4() string {
	k := s.Reveal()
	if len(k) < 4 {
		return ""
	}
	return k[len(k)-4:]
}

// String, GoString, LogValue, MarshalText and MarshalJSON all return "[redacted]" so a Secret cannot leak by formatting.
func (s Secret) String() string { return "[redacted]" }

// GoString implements fmt.GoStringer.
func (s Secret) GoString() string { return "provider.Secret([redacted])" }

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalText implements encoding.TextMarshaler.
func (s Secret) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// MarshalJSON implements json.Marshaler.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// Sentinel errors, matched with errors.Is. All of them are safe to show: they never contain the key or the URL.
var (
	ErrAuth        = errors.New("provider rejected the credentials")
	ErrRateLimited = errors.New("provider rate limit")
	ErrServer      = errors.New("provider server error")
	ErrTimeout     = errors.New("provider did not answer in time")
	ErrRequest     = errors.New("provider refused the request")
	ErrTooLarge    = errors.New("provider response is too large")
	ErrBadResponse = errors.New("provider response is not valid")
	ErrNetwork     = errors.New("provider is unreachable")
	// ErrOwnAddress is ErrNetwork for a server that is Vedette itself (Own): the dial was refused before any packet.
	ErrOwnAddress = fmt.Errorf("%w: the server is Vedette itself", ErrNetwork)
	// ErrNoWorkspace: an Anthropic key that is not scoped to a workspace (HTTP 400 on every request, issue #118).
	ErrNoWorkspace = errors.New("the API key is not tied to a workspace")
	// ErrRefused: the model declined (safety refusal). The content is discarded; Error.Category says why.
	ErrRefused = errors.New("the model declined the request")
	// ErrContentRefused is ErrRequest for a request a provider's content filter or moderation refused before any answer (HTTP 400 or
	// 403, contentRefusal): the refusal of this request's content, never of the key or the account, whatever the status says.
	ErrContentRefused = fmt.Errorf("%w: its content filter flagged the input", ErrRequest)
	// ErrNoWebTools: the request asks for provider-side web tools (Request.Web) and this provider has none. Nothing was sent.
	ErrNoWebTools = errors.New("provider: this provider has no web tools of its own")
)

// Error wraps a sentinel with the HTTP status and a short, scrubbed message from the provider.
type Error struct {
	Kind    error
	Status  int
	Message string
	// Category is set for ErrRefused: a short lowercase label such as cyber or safety (never provider free text).
	Category string
	// Usage is what the provider reported for a call that produced no answer (a refusal); zero otherwise.
	Usage Usage
	// NotJSON: the error answer was no JSON error ({"error": ...}) but a page or a text, most often of something in front of the
	// provider (a gateway, a web filter): its words are not the provider's word on the request.
	NotJSON bool
	// Started: the provider had begun its answer (a 2xx status) when the call failed (a stream closed or a connection broken
	// mid-answer): the tokens may be billed whatever Kind says, unlike a refusal before any answer.
	Started bool
}

// markStarted marks a provider error as one raised after the answer began (Error.Started); other errors are left as they are.
func markStarted(err error) {
	var pe *Error
	if errors.As(err, &pe) {
		pe.Started = true
	}
}

// Started says err is a provider error raised after the provider began its answer (Error.Started).
func Started(err error) bool {
	var pe *Error
	return errors.As(err, &pe) && pe.Started
}

func (e *Error) Error() string {
	s := "provider: " + e.Kind.Error()
	if e.Status != 0 {
		s += fmt.Sprintf(" (HTTP %d)", e.Status)
	}
	if e.Category != "" {
		s += " (" + e.Category + ")"
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	return s
}
func (e *Error) Unwrap() error { return e.Kind }

func newErr(kind error, status int, msg string, key Secret) *Error {
	return &Error{Kind: kind, Status: status, Message: scrub(msg, key)}
}

var categoryRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// refusal builds the error for a model refusal. The category comes from the provider, so it is accepted only
// if it looks like a label; anything else becomes "refusal".
func refusal(category string, u Usage) error {
	c := strings.ToLower(category)
	if !categoryRE.MatchString(c) {
		c = "refusal"
	}
	return &Error{Kind: ErrRefused, Category: c, Usage: u}
}

// MaxUsageTokens is the largest token count accepted from a provider for one call; more is a bad response.
const MaxUsageTokens = 10_000_000

// usage checks the counts of a response. A missing or out-of-range count is not usable.
func usage(in, out *int) (Usage, bool) {
	if in == nil || out == nil || *in < 0 || *out < 0 || *in > MaxUsageTokens || *out > MaxUsageTokens {
		return Usage{}, false
	}
	return Usage{InputTokens: *in, OutputTokens: *out}, true
}

// keyShaped matches the beginning of common API keys, which providers sometimes echo back in error text.
var keyShaped = regexp.MustCompile(`\b(?:sk|AIza|gsk|xai)[-_A-Za-z0-9*.]{6,}`)

const keyWindow = 12

func isTokenByte(b byte) bool {
	return b == '_' || b == '-' || b == '+' || b == '/' || b == '=' || b == '.' || b == '*' || b == '~' ||
		(b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// redactKeyRuns replaces every run of key-like characters that contains a 12-character window of the key, so a
// provider that echoes the key with a change, or only a slice of it, still reveals nothing usable.
func redactKeyRuns(msg, key string) string {
	if len(key) < keyWindow {
		return msg
	}
	windows := make(map[string]struct{}, len(key))
	for i := 0; i+keyWindow <= len(key); i++ {
		windows[key[i:i+keyWindow]] = struct{}{}
	}
	var b strings.Builder
	for i := 0; i < len(msg); {
		if !isTokenByte(msg[i]) {
			b.WriteByte(msg[i])
			i++
			continue
		}
		j := i
		for j < len(msg) && isTokenByte(msg[j]) {
			j++
		}
		hit := false
		for k := i; k+keyWindow <= j && !hit; k++ {
			_, hit = windows[msg[k:k+keyWindow]]
		}
		if hit {
			b.WriteString("[redacted]")
		} else {
			b.WriteString(msg[i:j])
		}
		i = j
	}
	return b.String()
}

// Scrub cleans a provider message for a person to read when the key is not at hand: anything key-shaped is removed, control
// characters become spaces, and the text is cut to 200 characters. Error.Message is already scrubbed with the key; this is the second
// pass of a caller that shows it.
func Scrub(msg string) string { return scrub(msg, Secret{}) }

// scrub removes the key, any fragment of it and anything key-shaped from a provider message, then shortens it.
// The whole text is scrubbed before it is cut, so a key that starts late in a long body cannot survive the cut.
func scrub(msg string, key Secret) string {
	if k := key.Reveal(); k != "" {
		msg = strings.ReplaceAll(msg, k, "[redacted]")
		msg = redactKeyRuns(msg, k)
	}
	msg = keyShaped.ReplaceAllString(msg, "[redacted]")
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, msg)
	if r := []rune(msg); len(r) > 200 {
		msg = string(r[:200]) + "..."
	}
	return strings.TrimSpace(msg)
}

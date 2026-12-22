package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
)

// Prompt caching. Every provider's cache, a local server's too (Ollama, llama.cpp, vLLM, LM Studio), works on the same rule: a request
// whose first bytes are those of an earlier one is read from the cache up to the first byte that differs. So the caller keeps what is
// the same in every call of a job first and what changes last (Request.CachePrefix says where the change starts), and most providers
// need nothing more: OpenAI, Gemini, DeepSeek, xAI, Moonshot, Z.AI and the local servers find the common prefix by themselves. Two
// need to be asked, and one takes a hint:
//
//   - the Messages API (Anthropic) caches only up to a marker (cache_control): one after the prefix, one on the newest message of a
//     conversation that goes on (Request.CacheTurns);
//   - OpenRouter passes the same marker on to the models that need one (Claude, Qwen);
//   - OpenAI routes the calls of one prompt_cache_key to the same machine, where the prefix is cached.
//
// A marker costs a quarter more for the tokens it stores, once, so the caller asks for one only when the prefix is sent again soon.

// cacheMinBytes is the shortest prefix worth a marker: the providers cache nothing below 512 to 4,096 tokens, and a shorter prefix with
// a marker is only not cached (no error, no charge).
const cacheMinBytes = 2000

func ephemeral() map[string]any { return map[string]any{"type": "ephemeral"} }

// split is the system text before and after CachePrefix; ok false when there is no prefix worth caching.
func (r Request) split() (stable, rest string, ok bool) {
	n := r.CachePrefix
	if n < cacheMinBytes || n > len(r.System) {
		return "", r.System, false
	}
	return r.System[:n], r.System[n:], true
}

// textBlocks is the system text as content blocks with a cache marker after the stable part.
func textBlocks(stable, rest string) []map[string]any {
	out := []map[string]any{{"type": "text", "text": stable, "cache_control": ephemeral()}}
	if strings.TrimSpace(rest) != "" {
		out = append(out, map[string]any{"type": "text", "text": rest})
	}
	return out
}

// cacheKey names a stable prefix for OpenAI's routing: a hash of the instructions, so it says nothing of the box or its data.
func cacheKey(model, stable string) string {
	h := sha256.Sum256([]byte(model + "\x00" + stable))
	return "p-" + hex.EncodeToString(h[:12])
}

// markedByRouter says OpenRouter's model needs the cache marker (its other models cache by themselves).
func markedByRouter(host, model string) bool {
	if host != "openrouter.ai" && !strings.HasSuffix(host, ".openrouter.ai") {
		return false
	}
	m := strings.TrimPrefix(strings.ToLower(model), "~")
	return strings.HasPrefix(m, "anthropic/") || strings.HasPrefix(m, "qwen/")
}

// plainModels are the servers (address and model) that refused a request for the optional fields the box adds to it (the effort, a cache
// marker) and answered it without them, with how much was left out (leaveEffort, leaveAll), for the life of the process, like
// plainServers: an older model or a gateway that does not know a field must cost the box that field, never the answer.
var plainModels sync.Map

const (
	leaveNothing = iota
	leaveEffort  // an older Claude model takes no effort, but caches
	leaveAll
)

// without is r with that much of its optional fields left out.
func (r Request) without(level int) Request {
	if level >= leaveEffort {
		r.Effort = ""
	}
	if level >= leaveAll {
		r.CachePrefix, r.CacheTurns = 0, false
	}
	return r
}

// refusesFields says err may be a server's refusal of a field it does not know: a 400 or 422 before any answer, not of the content.
func refusesFields(err error) bool {
	var pe *Error
	return errors.As(err, &pe) && errors.Is(pe.Kind, ErrRequest) && !errors.Is(pe.Kind, ErrContentRefused) && !pe.Started && (pe.Status == 400 || pe.Status == 422)
}

// withOptional sends r, and again with fewer of the optional fields while the server refuses them (see plainModels). A request refused
// without any of them is refused for something else: the first refusal is the one to tell.
func withOptional(key string, r Request, send func(Request) (Response, error)) (Response, error) {
	level := leaveNothing
	if v, ok := plainModels.Load(key); ok {
		level = v.(int)
	}
	r = r.without(level)
	res, first := send(r)
	if first == nil || !refusesFields(first) {
		return res, first
	}
	for l := level + 1; l <= leaveAll; l++ {
		if l == leaveEffort && r.Effort == "" || l == leaveAll && r.CachePrefix == 0 && !r.CacheTurns {
			continue // nothing more to leave out
		}
		res, err := send(r.without(l))
		if err == nil {
			plainModels.Store(key, l)
			return res, nil
		}
		if !refusesFields(err) {
			return res, err
		}
	}
	return Response{}, first
}

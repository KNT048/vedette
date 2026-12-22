package logs

import (
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/server/servertest"
	"github.com/knt048/vedette/modules/logs/listen"
)

type logsOnly struct {
	server.Fallback
	*LogsHandlers
}

type httpEnv struct {
	*env
	h    http.Handler
	gate *servertest.Gate
}

func newHTTPEnv(t *testing.T) *httpEnv {
	t.Helper()
	e := newEnv(t)
	gate := servertest.NewGate()
	h, err := server.New(server.Config{
		API:     logsOnly{Fallback: server.Fallback{Log: slog.New(slog.DiscardHandler)}, LogsHandlers: NewLogsHandlers(e.svc)},
		Auth:    &servertest.Auth{Users: servertest.StandardUsers()},
		Modules: gate,
		Log:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &httpEnv{env: e, h: h, gate: gate}
}

func (e *httpEnv) call(method, path, user, body string) (int, map[string]any) {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequestWithContext(e.t.Context(), method, server.Prefix+path, rd)
	r.Header.Set("Content-Type", "application/json")
	if user != "" {
		r.AddCookie(&http.Cookie{Name: servertest.CookieName, Value: user, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	r.Header.Set(servertest.CSRFHeader, servertest.CSRFValue)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var out map[string]any
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			e.t.Fatalf("%s %s: not JSON: %v: %s", method, path, err, w.Body)
		}
	}
	return w.Code, out
}

func errCode(b map[string]any) string {
	m, _ := b["error"].(map[string]any)
	c, _ := m["code"].(string)
	return c
}

const goodSource = `{"kind":"fortigate","name":"FW-HQ","sender_ip":"192.168.10.1","proto":"udp","port":514}`

// Roles come from the route table, the module gate answers 404 when the module is off, and every mutation is an admin's.
func TestContract_PRE1_RolesAndTheModuleGate(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	e.gate.Set("logs", true)
	for _, tc := range []struct {
		method, path, user, body string
		want                     int
	}{
		{"GET", "/logs/sources", "viewer", "", 200},
		{"GET", "/logs/sources", "", "", 401},
		{"GET", "/logs/events?window=24h", "viewer", "", 200},
		{"GET", "/logs/digest", "viewer", "", 200},
		{"GET", "/logs/unknown-senders", "viewer", "", 403}, // addresses of dropped senders: operator and up, like the hint
		{"GET", "/logs/unknown-senders", "operator", "", 200},
		{"POST", "/logs/sources", "viewer", goodSource, 403},
		{"POST", "/logs/sources", "operator", goodSource, 403},
		{"PUT", "/logs/sources/span/storage", "operator", `{"save_lines":true,"keep_hours":168,"max_bytes":null}`, 403},
		{"DELETE", "/logs/sources/ls-1", "operator", "", 403},
		{"POST", "/logs/sources", "admin", goodSource, 201},
	} {
		if code, b := e.call(tc.method, tc.path, tc.user, tc.body); code != tc.want {
			t.Errorf("%s %s as %q = %d %v, want %d", tc.method, tc.path, tc.user, code, b, tc.want)
		}
	}
	e.gate.Set("logs", false)
	if code, _ := e.call("GET", "/logs/sources", "admin", ""); code != 404 {
		t.Errorf("module off: %d, want 404", code)
	}
	if count(t, e.cfg, `SELECT count(*) FROM logs_sources`) != 1 {
		t.Error("the data is kept while the module is off")
	}
}

// S-LOG-1: syslog from an address that no source declares is dropped, and the API names the sender (from the socket) so the page can say
// "lines arrive from 127.0.0.1, which is not a source"; declaring it clears the hint.
func TestAnUndeclaredSenderIsListedOverHTTP(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	e.gate.Set("logs", true)
	e.svc.cfg.Syslog = SyslogConfig{Host: "127.0.0.1", Ports: []int{0}, Limits: listen.Limits{BatchWait: 10 * time.Millisecond}}
	if _, err := e.svc.AddSource(t.Context(), "admin@acme.example", Input{Kind: "fortigate", Name: "FW-HQ", SenderIP: "192.168.1.1", Proto: "udp", Port: 514}); err != nil {
		t.Fatal(err)
	}
	stop := e.runSyslogJob()
	defer func() { _ = stop() }()
	var udp net.Addr
	waitUntil(t, "the UDP socket", func() bool { udp, _ = e.addrs(); return udp != nil })
	c, err := dialCtx("udp4", udp.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	for range 2 {
		_, _ = io.WriteString(c, "<189>devname=fg srcip=10.6.6.6 says it is 192.168.1.1")
	}
	waitUntil(t, "both datagrams to be counted", func() bool { return e.svc.ListenStatus().Stats.Unknown == 2 })
	code, b := e.call("GET", "/logs/unknown-senders", "operator", "")
	list, _ := b["items"].([]any)
	if code != 200 || len(list) != 1 {
		t.Fatalf("%d %v", code, b)
	}
	if got := list[0].(map[string]any); got["ip"] != "127.0.0.1" || got["proto"] != "udp" || got["count"] != float64(2) || got["last_seen"] == nil {
		t.Errorf("sender %v (the address is the socket's, not one written in the line)", got)
	}
	if _, err := e.svc.AddSource(t.Context(), "admin@acme.example", Input{Kind: "fortigate", Name: "FW-LOCAL", SenderIP: "127.0.0.1", Proto: "udp", Port: 514}); err != nil {
		t.Fatal(err)
	}
	if _, b := e.call("GET", "/logs/unknown-senders", "operator", ""); len(b["items"].([]any)) != 0 {
		t.Errorf("a sender declared now is still listed: %v", b)
	}
}

func TestSourcesOverHTTPCarryTheMocksShapeAndCodes(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	e.gate.Set("logs", true)
	code, b := e.call("POST", "/logs/sources", "admin", goodSource)
	if code != 201 || b["state"] != "never" || b["last_received"] != nil || b["asset_id"] != "a-fw" || b["kind"] != "fortigate" {
		t.Fatalf("%d %v", code, b)
	}
	id, _ := b["id"].(string)
	if code, b := e.call("POST", "/logs/sources", "admin", goodSource); code != 409 || errCode(b) != "duplicate" {
		t.Fatalf("duplicate: %d %v", code, b)
	}
	// limits that contract.ts states are refused by the generated validator first
	if code, b := e.call("POST", "/logs/sources", "admin", `{"kind":"fortigate","name":"bad name","sender_ip":"192.168.10.2","proto":"udp","port":514}`); code != 400 || errCode(b) != "invalid" {
		t.Fatalf("name pattern: %d %v", code, b)
	}
	if code, b := e.call("POST", "/logs/sources", "admin", `{"kind":"nope","name":"x","sender_ip":"192.168.10.2","proto":"udp","port":514}`); code != 400 || errCode(b) != "invalid" {
		t.Fatalf("kind enum: %d %v", code, b)
	}
	// what the schema cannot say keeps the mock's code
	if code, b := e.call("POST", "/logs/sources", "admin", `{"kind":"sophos","name":"SF","sender_ip":"192.168.10.3","proto":"tcp","port":514}`); code != 400 || errCode(b) != "bad_proto" {
		t.Fatalf("protocol a kind cannot send: %d %v", code, b)
	}
	if code, b := e.call("PUT", "/logs/sources/"+id, "admin", `{"kind":"fortigate","name":"FW-HQ","sender_ip":"192.168.10.1","proto":"tcp","port":6514}`); code != 200 || b["proto"] != "tcp" {
		t.Fatalf("edit: %d %v", code, b)
	}
	if code, b := e.call("PUT", "/logs/sources/ls-nope", "admin", goodSource); code != 404 || errCode(b) != "not_found" {
		t.Fatalf("edit missing: %d %v", code, b)
	}
	code, b = e.call("GET", "/logs/sources", "viewer", "")
	box, _ := b["box"].(map[string]any)
	if code != 200 || b["mirror"] != nil || b["max_bytes"] != nil || box["hostname"] == nil || len(b["sources"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, b)
	}
	if code, _ := e.call("DELETE", "/logs/sources/"+id, "admin", ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, b := e.call("DELETE", "/logs/sources/"+id, "admin", ""); code != 404 || errCode(b) != "not_found" {
		t.Fatalf("delete again: %d %v", code, b)
	}
}

func TestEventsRetentionAndDigestOverHTTP(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	e.gate.Set("logs", true)
	s := e.add("FW", "192.168.10.1")
	if _, err := e.svc.Ingest(t.Context(), lines(s.ID, e.clock.Add(-time.Minute), "hello srcip=10.0.0.1")); err != nil {
		t.Fatal(err)
	}
	code, b := e.call("GET", "/logs/events?window=24h&q=SRCIP", "viewer", "")
	evs, _ := b["events"].([]any)
	if code != 200 || b["total"] != float64(1) || len(evs) != 1 || evs[0].(map[string]any)["source_name"] != "FW" {
		t.Fatalf("%d %v", code, b)
	}
	if code, b := e.call("GET", "/logs/events?window=2h", "viewer", ""); code != 400 || errCode(b) != "invalid" {
		t.Fatalf("window enum: %d %v", code, b)
	}
	if code, b := e.call("GET", "/logs/events?window=24h&q="+strings.Repeat("a", 201), "viewer", ""); code != 400 || errCode(b) != "invalid" {
		t.Fatalf("q of 201 characters: %d %v", code, b)
	}
	storage := "/logs/sources/" + s.ID + "/storage"
	if code, b := e.call("PUT", storage, "admin", `{"save_lines":true,"keep_hours":2160,"max_bytes":500000000}`); code != 200 || b["keep_hours"] != float64(2160) || b["max_bytes"] != float64(5e8) {
		t.Fatalf("storage: %d %v", code, b)
	}
	if code, b := e.call("PUT", storage, "admin", `{"save_lines":true,"keep_hours":5,"max_bytes":null}`); code != 400 || errCode(b) != "invalid" {
		t.Fatalf("keep_hours enum: %d %v", code, b)
	}
	if code, b := e.call("PUT", storage, "admin", `{"save_lines":true,"keep_hours":24,"max_bytes":1000}`); code != 400 || errCode(b) != "bad_storage_limit" {
		t.Fatalf("a limit under 0.1 GB: %d %v", code, b)
	}
	if code, b := e.call("PUT", "/logs/sources/ls-nope/storage", "admin", `{"save_lines":true,"keep_hours":24,"max_bytes":null}`); code != 404 || errCode(b) != "not_found" {
		t.Fatalf("no such source: %d %v", code, b)
	}
	code, b = e.call("GET", "/logs/digest", "viewer", "")
	if code != 200 || b["lines_24h"] != float64(1) || b["baseline_days"] != float64(7) || len(b["new"].([]any)) != 0 {
		t.Fatalf("digest: %d %v", code, b)
	}
}

// The digest with a new item and a spike goes through the generated response type of the API (a drift from contract.ts fails here).
func TestDigestWithItemsOverHTTP(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	e.gate.Set("logs", true)
	src := e.add("FW-HQ", "192.168.10.1")
	e.history(src, 3)
	e.feed(src, fw(22, "10.0.0.1"), 50)  // a spike
	e.feed(src, fw(3389, "10.0.0.1"), 3) // new
	code, b := e.call("GET", "/logs/digest", "viewer", "")
	spikes, _ := b["spikes"].([]any)
	news, _ := b["new"].([]any)
	if code != 200 || len(spikes) != 1 || len(news) != 1 || b["history_days"] != float64(3) {
		t.Fatalf("%d %v", code, b)
	}
	n := news[0].(map[string]any)
	s := spikes[0].(map[string]any)
	if n["source_name"] != "FW-HQ" || n["count"] != float64(3) || n["first_seen"] == "" || s["baseline_per_day"] != float64(10) || s["count"] == nil || s["sample"] == "" {
		t.Fatalf("%v %v", n, s)
	}
}

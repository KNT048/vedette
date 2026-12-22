package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/auth/authtest"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/server/servertest"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/logs"
)

// stack is the binary's real wiring on a temp SQLite database and the real bus: every module the binary carries,
// built by buildServices, behind the generated server. Only sessions are the test stand-in. No network: the
// CISA list is stored with SQL (what a pull would have written), and the pull job never runs.
type stack struct {
	t     *testing.T
	d     *deps
	h     http.Handler
	gotMu sync.Mutex
	got   map[string]int // events seen on the bus, by name
	subs  int
}

// idle waits until every reader of the event log handled what was written (a request's events are handled after it answered).
func (s *stack) idle() {
	s.t.Helper()
	s.idleWithin(s.t.Context())
}

// idleWithin is idle for code that has a context of its own (a handler, a request): the wait is bounded by it and by a minute.
func (s *stack) idleWithin(ctx context.Context) {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(store.Detach(ctx), time.Minute)
	defer cancel()
	if err := s.d.Bus.Idle(ctx); err != nil {
		s.t.Fatal(err)
	}
}

// publish writes evs to the event log in a write of their own, as the change of the module that announces them does (Relay: the events
// of durable readers too), and waits until they are handled.
func (s *stack) publish(ctx context.Context, evs ...events.Event) error {
	if err := s.d.Bus.Relay(ctx, evs...); err != nil {
		return err
	}
	s.idleWithin(ctx)
	return nil
}

// on subscribes fn to names as a test's own reader (a hint).
func (s *stack) on(fn events.Handler, names ...string) {
	s.subs++
	s.d.Bus.Subscribe(events.Subscriber{Name: fmt.Sprintf("test.%d", s.subs), Events: names, ReconciledBy: events.AtStart, Handle: fn})
}

// decodeAs reads an event's data as a T (the log hands it as JSON).
func decodeAs[T any](e events.Event) T {
	var v T
	_ = events.Decode(e.Data, &v)
	return v
}

// onFirst is on for one event name.
func (s *stack) onFirst(name string, fn events.Handler) { s.on(fn, name) }

// withPack has the box take the CVE pack, as main has it. Nothing is downloaded: no job runs in a stack.
func (s *stack) withPack() *feeds.Service {
	s.t.Helper()
	fs, err := feedsService(*s.d)
	if err != nil {
		s.t.Fatal(err)
	}
	fs.VerifyRelease = releaseVerifier(s.d.PackTrust)
	return fs
}

// events is how many events of name the stack's own reader saw.
func (s *stack) events(name string) int {
	s.idle()
	s.gotMu.Lock()
	defer s.gotMu.Unlock()
	return s.got[name]
}

// newTestBus is the event log of a test's deps over db, started, stopped before the database closes. A write waits for the readers of
// its events (SettleAfterCommit), as the tests read the effects of a change right after it.
func newTestBus(t *testing.T, db *store.DB, log *slog.Logger) *events.Bus {
	bus := newUnstartedBus(t, db, log)
	bus.Start()
	return bus
}

// newUnstartedBus is newTestBus before Start, as main has it while it builds the services (stackOn starts it after).
func newUnstartedBus(t *testing.T, db *store.DB, log *slog.Logger) *events.Bus {
	bus := events.NewBus(t.Context(), log, db, events.SettleAfterCommit(30*time.Second))
	t.Cleanup(bus.Stop)
	return bus
}

func newStack(t *testing.T) *stack { return newStackWith(t, nil) }

// newStackWith is newStack with a hook that changes deps (the clock, BaseURL) before the services are built.
func newStackWith(t *testing.T, tune func(*deps)) *stack {
	t.Helper()
	ctx := t.Context()
	log := slog.New(slog.DiscardHandler)
	db, err := openMigrated(ctx, filepath.Join(t.TempDir(), "v.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	return stackOn(t, db, log, tune)
}

// stackOn is the binary's wiring on db, as a start of the box builds it: a second stackOn on the same file is the box after a restart.
func stackOn(t *testing.T, db *store.DB, log *slog.Logger, tune func(*deps)) *stack {
	t.Helper()
	ctx := t.Context()
	t.Cleanup(func() { _ = db.Close() })
	logsDB := storetest.Migrated(t, storetest.Migration{Module: logs.ModuleID, FS: logs.VolumeMigrations}) // the volume of the logs module
	aud := audit.New(nil)
	reg, err := modreg.New(ctx, modreg.Config{DB: db, Audit: aud, Manifests: modules.Manifests, Version: "test", Log: log})
	if err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.New(make([]byte, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	d := &deps{Log: log, DB: db, LogsDB: logsDB, Reg: reg, Secrets: sec, Audit: aud, Clock: time.Now, Bus: newUnstartedBus(t, db, log), Argon2: authtest.Cheap}
	if tune != nil {
		tune(d)
	}
	if err := buildServices(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	// a box whose vulnerability data has loaded once: findings matches the devices (a test of the first load clears the row)
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT OR IGNORE INTO feeds_data_loaded (id, at, gave_up) VALUES ('data', '2026-01-01T00:00:00.000Z', '')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// a box that takes no CVE pack: a new device does not wait for the older CVEs of its software (withPack turns it on)
	if fs, err := feedsService(*d); err != nil {
		t.Fatal(err)
	} else {
		fs.VerifyRelease = nil
	}
	if d.Findings != nil {
		d.Findings.SetMatchWait(time.Minute) // a person's write answers the result however slow the machine is
	}
	d.Bus.Start() // as main: the readers run once the services are built
	api, err := server.New(server.Config{API: newHandler(t.Context(), *d), Auth: &servertest.Auth{Users: servertest.StandardUsers()}, Modules: reg, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	s := &stack{t: t, d: d, h: api, got: map[string]int{}}
	s.on(func(_ context.Context, e events.Event) error {
		s.gotMu.Lock()
		defer s.gotMu.Unlock()
		s.got[e.Name]++
		return nil
	}, inventory.EventAssetUpdated, inventory.EventMatchChanged, inventory.EventSoftwareChanged, "findings.finding.created")
	return s // buildServices seeded the built-in feeds, as a start does
}

func (s *stack) do(method, path, user, body string) (int, map[string]any) {
	s.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequestWithContext(s.t.Context(), method, server.Prefix+path, rd)
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: servertest.CookieName, Value: user, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	r.Header.Set(servertest.CSRFHeader, servertest.CSRFValue)
	w := httptest.NewRecorder()
	s.idle() // what the test wrote before is handled before the request reads it
	s.h.ServeHTTP(w, r)
	s.idle() // what the request wrote is handled by the readers of its events before the test reads on
	var out map[string]any
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			s.t.Fatalf("%s %s: not JSON: %v: %s", method, path, err, w.Body)
		}
	}
	return w.Code, out
}

// kev stores a CISA-list row added today (the weekly and hot lists show it).
// It has a scan template: a product match on a device a person added stays a finding, the scan's target.
func (s *stack) kev(cve, vendor, product string) {
	s.t.Helper()
	err := s.d.DB.Write(s.t.Context(), func(tx *sql.Tx) error {
		return seedKEVRow(s.t.Context(), tx, cve, vendor, product, vendor+" "+product+" flaw", time.Now().UTC(), false, true)
	})
	if err != nil {
		s.t.Fatal(err)
	}
}

func (s *stack) count(query string, args ...any) int {
	s.t.Helper()
	s.idle() // the readers of the event log handled what was written
	var n int
	if err := s.d.DB.Reader().QueryRowContext(s.t.Context(), query, args...).Scan(&n); err != nil {
		s.t.Fatalf("%s: %v", query, err)
	}
	return n
}

// nf counts the findings of a device and CVE (either may be empty for any), read through findings' own API.
func (s *stack) nf(assetID, cve string) int {
	s.t.Helper()
	s.idle() // the readers of the event log handled what was written
	n := 0
	for _, r := range s.boxFindings(s.t.Context(), assetID) {
		if cve == "" || r.CVE == cve {
			n++
		}
	}
	return n
}

// boxFinding is a finding row as a test asserts on it.
type boxFinding struct{ ID, AssetID, CVE string }

// boxFindings reads the findings of a device, or of every device when assetID is empty, straight from the table: the findings
// service has no read of the whole box, and a test that counts everything asks the database.
func (s *stack) boxFindings(ctx context.Context, assetID string) []boxFinding {
	s.t.Helper()
	rows, err := s.d.DB.Reader().QueryContext(ctx, `SELECT id, asset_id, cve FROM fnd_finding WHERE ?1 = '' OR asset_id = ?1 ORDER BY first_seen DESC, rowid`, assetID)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []boxFinding
	for rows.Next() {
		var f boxFinding
		if err := rows.Scan(&f.ID, &f.AssetID, &f.CVE); err != nil {
			s.t.Fatal(err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		s.t.Fatal(err)
	}
	return out
}

func (s *stack) setModule(id string, on bool) {
	s.t.Helper()
	var ch modreg.Change
	err := s.d.DB.Write(s.t.Context(), func(tx *sql.Tx) (err error) {
		if on {
			ch, err = s.d.Reg.Enable(s.t.Context(), tx, "admin@acme.example", id, false)
		} else {
			ch, err = s.d.Reg.Disable(s.t.Context(), tx, "admin@acme.example", id)
		}
		return err
	})
	if err != nil {
		s.t.Fatal(err)
	}
	s.d.Reg.Publish(ch)
}

func at(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

func (s *stack) addFortiGate() string {
	s.t.Helper()
	r, err := s.d.Inventory.AddDevice(s.t.Context(), "it@acme.example", inventory.AddInput{CatalogID: "fortigate", Version: "7.2.5", IP: "192.168.30.1"})
	if err != nil {
		s.t.Fatal(err)
	}
	s.idle() // its findings are matched
	return r.ID
}

// A device whose product is on the CISA list gets a finding through the events; deleting the device removes it
// (INV-7); the finding page carries the KEV entry and the generic guide of mitigation.
func TestWiringDeviceMatchesKEVAndDeleteRemovesTheFinding(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.kev("CVE-2026-1001", "Fortinet", "FortiOS")
	s.kev("CVE-2026-1002", "Fortinet", "FortiOS")
	s.kev("CVE-2026-1003", "Synology", "DiskStation Manager")
	id := s.addFortiGate()

	if c, b := s.do("GET", "/findings?asset="+id, "viewer", ""); c != 200 || len(at(b, "items").([]any)) != 2 {
		t.Fatalf("GET /findings: %d %v", c, b)
	}
	if n := s.nf(id, ""); n != 2 || s.events("findings.finding.created") != 2 || s.events(inventory.EventSoftwareChanged) != 1 {
		t.Fatalf("findings %d, events %v", n, s.got)
	}
	_, list := s.do("GET", "/findings?asset="+id, "viewer", "")
	fid := at(list, "items", 0, "id").(string)
	if at(list, "items", 0, "asset", "id") != id || at(list, "items", 0, "basis") != "version" || at(list, "items", 0, "kev", "name") == nil {
		t.Errorf("row: %v", at(list, "items", 0))
	}
	if c, b := s.do("GET", "/findings/"+fid, "viewer", ""); c != 200 || at(b, "id") != fid {
		t.Errorf("detail: %d %v", c, b)
	}
	// a repeated event creates nothing new (findings are one per device and CVE)
	if _, err := s.d.Findings.OnMatchChanged(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if n := s.nf("", ""); n != 2 {
		t.Errorf("%d findings after a repeat", n)
	}

	if c, b := s.do("DELETE", "/inventory/devices/"+id, "operator", ""); c != 204 {
		t.Fatalf("delete: %d %v", c, b)
	}
	if n := s.nf("", ""); n != 0 {
		t.Errorf("%d finding rows left after the device was deleted (INV-7)", n)
	}
}

// New CVEs of the CISA list reach the devices that run the product: one by one after a normal pull, once after a
// baseline pull.
func TestWiringFeedEventsRematchTheInventory(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	id := s.addFortiGate() // the list has nothing yet: no finding
	if n := s.nf("", ""); n != 0 {
		t.Fatalf("%d findings before any CVE", n)
	}
	s.kev("CVE-2026-2001", "Fortinet", "FortiOS")
	s.kev("CVE-2026-2002", "Fortinet", "FortiOS")
	s.kev("CVE-2026-2003", "Mikrotik", "RouterOS")
	if err := s.publish(t.Context(), events.Event{Name: feeds.EventSyncBaseline, Data: feeds.SyncBaselineEvent{Source: "cisa-kev", Count: 3}}); err != nil {
		t.Fatal(err)
	}
	if n := s.nf(id, ""); n != 2 {
		t.Fatalf("after the baseline: %d findings, want 2", n)
	}
	s.kev("CVE-2026-2004", "Fortinet", "FortiOS")
	if err := s.publish(t.Context(), events.Event{Name: feeds.EventNewKEV, Data: feeds.NewKEVEvent{CVE: "CVE-2026-2004", Vendor: "Fortinet", Product: "FortiOS"}}); err != nil {
		t.Fatal(err)
	}
	if n := s.nf(id, "CVE-2026-2004"); n != 1 {
		t.Errorf("new_kev: %d findings for the new CVE", n)
	}
	// a CVE of a product no device runs creates nothing
	s.kev("CVE-2026-2005", "Synology", "DiskStation Manager")
	_ = s.publish(t.Context(), events.Event{Name: feeds.EventNewKEV, Data: feeds.NewKEVEvent{CVE: "CVE-2026-2005", Vendor: "Synology", Product: "DiskStation Manager"}})
	if n := s.nf("", ""); n != 3 {
		t.Errorf("%d findings, want 3", n)
	}
}

// A module that is off does not react (SYS-5): no finding while findings is off, no re-match while inventory is off. A device delete
// is not a reaction: every module's rows go with the device in the delete's own write.
func TestWiringModuleOffNoReaction(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.kev("CVE-2026-3001", "Fortinet", "FortiOS")
	s.setModule("mitigation", false)
	s.setModule("findings", false)
	id := s.addFortiGate() // inventory announces the device's software; findings is off and ignores it
	if s.events(inventory.EventSoftwareChanged) != 1 || s.nf("", "") != 0 || s.events("findings.finding.created") != 0 {
		t.Fatalf("findings off: software events %d, findings %d", s.events(inventory.EventSoftwareChanged), s.nf("", ""))
	}
	if c, _ := s.do("GET", "/findings?asset="+id, "viewer", ""); c != 404 {
		t.Errorf("GET /findings with findings off: %d", c)
	}
	// findings back on: the next match is handled (the matcher reads everything, so the missed one comes too)
	s.setModule("findings", true)
	s.kev("CVE-2026-3002", "Fortinet", "FortiOS")
	_ = s.publish(t.Context(), events.Event{Name: inventory.EventMatchChanged, Data: inventory.MatchEvent{AssetID: id, CVE: "CVE-2026-3002", Basis: "product"}})
	if n := s.nf("", ""); n != 2 {
		t.Errorf("findings back on: %d findings, want 2", n)
	}
	// deleting a device while findings is off still deletes its findings in the same write: the rows exist whether the module is on
	// or off, and none is left pointing at a device that is gone
	s.setModule("mitigation", false)
	s.setModule("findings", false)
	if err := s.d.Inventory.DeleteDevice(t.Context(), "it@acme.example", id, ""); err != nil {
		t.Fatal(err)
	}
	if n := s.count(`SELECT count(*) FROM fnd_finding`); n != 0 {
		t.Errorf("findings off: %d findings after the delete, want none", n)
	}

	// inventory off: a new CVE on the bus makes no re-match
	s.setModule("inventory", false)
	before := s.events(inventory.EventMatchChanged)
	s.kev("CVE-2026-3003", "Fortinet", "FortiOS")
	_ = s.publish(t.Context(), events.Event{Name: feeds.EventNewKEV, Data: feeds.NewKEVEvent{CVE: "CVE-2026-3003", Vendor: "Fortinet", Product: "FortiOS"}})
	_ = s.publish(t.Context(), events.Event{Name: feeds.EventSyncBaseline, Data: feeds.SyncBaselineEvent{Source: "cisa-kev", Count: 1}})
	if s.events(inventory.EventMatchChanged) != before {
		t.Errorf("inventory off: %d match events published", s.events(inventory.EventMatchChanged)-before)
	}
}

// feeds answers "Do you have it?" from the real inventory (INV-11), and "I have it" adds the device in the same
// transaction as the answer: when the answer cannot be stored, no device, audit row or event is left.
func TestWiringFeedsYouHaveAndIHaveItAreAtomic(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.kev("CVE-2026-4001", "Fortinet", "FortiOS")
	s.kev("CVE-2026-4002", "Fortinet", "Multiple Products")
	s.kev("CVE-2026-4003", "Mikrotik", "RouterOS")
	s.kev("CVE-2026-4004", "Synology", "DiskStation Manager")
	id := s.addFortiGate()

	c, hot := s.do("GET", "/feeds/hot?window=7d", "viewer", "")
	if c != 200 {
		t.Fatalf("hot: %d %v", c, hot)
	}
	have := map[string]any{}
	for i := 0; at(hot, "rows", i) != nil; i++ {
		have[at(hot, "rows", i, "key").(string)] = at(hot, "rows", i, "you_have")
		if at(hot, "rows", i, "key") == "fortinet|fortios" && at(hot, "rows", i, "matched_assets", 0) != id {
			t.Errorf("matched_assets: %v", at(hot, "rows", i, "matched_assets"))
		}
	}
	if have["fortinet|fortios"] != "yes" || have["fortinet|multiple products"] != "maybe" || have["mikrotik|routeros"] != "no" || have["synology|diskstation manager"] != "no" { //nolint:misspell // RouterOS is the product name
		t.Fatalf("you_have: %v", have)
	}
	if c, b := s.do("GET", "/feeds/status", "viewer", ""); c != 200 || at(b, "inventory_on") != true {
		t.Errorf("status: %d %v", c, b)
	}

	devices := func() int {
		l, err := s.d.Inventory.Devices(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(l.Items)
	}
	before := devices()
	updated := s.events(inventory.EventAssetUpdated)
	manualAudit := func() int { return s.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.add_manual'`) }
	audited := manualAudit()
	// the answer cannot be stored: the whole transaction goes, including the device the inventory added in it
	if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `CREATE TRIGGER fail_answer BEFORE INSERT ON feeds_weekly_answer BEGIN SELECT RAISE(ABORT, 'no answers today'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	key := "synology%7Cdiskstation%20manager"
	if c, _ := s.do("POST", "/feeds/weekly/"+key, "operator", `{"answer":"have"}`); c != 500 {
		t.Fatalf("a failed answer: %d, want 500", c)
	}
	if devices() != before || manualAudit() != audited || s.events(inventory.EventAssetUpdated) != updated {
		t.Errorf("rollback left traces: %d devices (was %d), events %v", devices(), before, s.got)
	}
	if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DROP TRIGGER fail_answer`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// committed: the answer, the device, the audit row and the event are all there
	if c, b := s.do("POST", "/feeds/weekly/"+key, "operator", `{"answer":"have"}`); c != 200 {
		t.Fatalf("answer: %d %v", c, b)
	}
	if devices() != before+1 || s.count(`SELECT count(*) FROM feeds_weekly_answer WHERE key = 'synology|diskstation manager' AND device_added = 1`) != 1 ||
		manualAudit() != audited+1 || s.events(inventory.EventAssetUpdated) != updated+1 {
		t.Errorf("commit: %d devices (was %d), events %v", devices(), before, s.got)
	}
	// and the hot board now says yes for it; a second click adds no second device
	if c, _ := s.do("POST", "/feeds/weekly/"+key, "operator", `{"answer":"have"}`); c != 200 || devices() != before+1 {
		t.Errorf("second click: %d, %d devices", c, devices())
	}
	_, hot = s.do("GET", "/feeds/hot?window=7d", "viewer", "")
	for i := 0; at(hot, "rows", i) != nil; i++ {
		if at(hot, "rows", i, "key") == "synology|diskstation manager" && at(hot, "rows", i, "you_have") != "yes" {
			t.Errorf("after I have it: %v", at(hot, "rows", i))
		}
	}

	// inventory off: feeds answers with null and no devices
	s.setModule("mitigation", false)
	s.setModule("findings", false)
	s.setModule("inventory", false)
	_, hot = s.do("GET", "/feeds/hot?window=7d", "viewer", "")
	if at(hot, "rows", 0, "you_have") != nil {
		t.Errorf("inventory off: you_have %v", at(hot, "rows", 0, "you_have"))
	}
}

// The catalog and the CVE source of the inventory are the feeds data: an empty feeds table uses the product
// list shipped with the box, a pulled list replaces it.
func TestWiringInventoryUsesTheFeedsKEV(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	kev := feedsKEV{s.d}
	v0, list0, err := kev.Products(ctx)
	if err != nil || v0 != "embedded" || len(list0) < 100 {
		t.Fatalf("empty feeds table: %q, %d products, %v", v0, len(list0), err)
	}
	s.kev("CVE-2026-5001", "Acme", "Gateway")
	v1, list1, err := kev.Products(ctx)
	if err != nil || v1 == v0 || len(list1) != 1 || list1[0] != (inventory.KEVProduct{Vendor: "Acme", Product: "Gateway", Count: 1}) {
		t.Fatalf("after a pull: %q %v %v", v1, list1, err)
	}
	if idx, err := kev.CVEIndex(ctx); err != nil || !slices.Equal(idx([]string{"acme|gateway", "acme|other"}), []string{"CVE-2026-5001"}) {
		t.Errorf("CVEIndex: %v", err)
	}
	// the catalog now offers the pulled product
	res, err := s.d.Inventory.SearchCatalog(ctx, "gateway")
	if err != nil || res.Total == 0 {
		t.Errorf("catalog: %+v %v", res, err)
	}
	// feeds off: the shipped list and no CVEs
	s.setModule("mitigation", false)
	s.setModule("findings", false)
	s.setModule("inventory", false)
	s.setModule("feeds", false)
	if v, _, _ := kev.Products(ctx); v != "embedded" {
		t.Errorf("feeds off: version %q", v)
	}
	if idx, err := kev.CVEIndex(ctx); err != nil || len(idx([]string{"acme|gateway"})) != 0 {
		t.Errorf("feeds off: CVEs listed or %v", err)
	}
}

// The module order in wiredModules is the dependency order the manifests declare (checked for all modules by
// TestWiredModulesFollowDependencies); this pins the four the wiring added together. Later modules follow them.
func TestWiredModulesIncludeFindingsAndMitigationInOrder(t *testing.T) {
	t.Parallel()
	var pinned []string // other modules wired between them (sensors) do not change this order
	for _, id := range ids(wiredModules()) {
		if slices.Contains([]string{"core", "feeds", "inventory", "findings", "mitigation"}, id) {
			pinned = append(pinned, id)
		}
	}
	got := strings.Join(pinned, ",")
	if got != "core,feeds,inventory,findings,mitigation" {
		t.Errorf("wired modules: %s", got)
	}
}

// Review H3: NVD ranges that changed for a few CVEs rematch only the devices of those CVEs, once each; the first fill
// rematches every matching device once (not once per device and CVE).
func TestWiringRangesUpdateRematchesOnlyItsDevices(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.addFortiGate()
	s.kev("CVE-2026-2001", "Fortinet", "FortiOS")
	s.kev("CVE-2026-2002", "Fortinet", "FortiOS")
	s.kev("CVE-2026-2003", "Mikrotik", "RouterOS")
	publish := func(ev feeds.RangesUpdatedEvent) int {
		t.Helper()
		before := s.events(inventory.EventMatchChanged)
		if err := s.publish(t.Context(), events.Event{Name: feeds.EventRangesUpdated, Data: ev}); err != nil {
			t.Fatal(err)
		}
		return s.events(inventory.EventMatchChanged) - before
	}
	if n := publish(feeds.RangesUpdatedEvent{CVEs: []string{"CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003"}, First: true}); n != 1 {
		t.Fatalf("first fill: %d match events, want 1 (one device)", n)
	}
	if n := publish(feeds.RangesUpdatedEvent{CVEs: []string{"CVE-2026-2003"}}); n != 0 {
		t.Fatalf("a RouterOS update rematched %d devices; no device runs it", n)
	}
	if n := publish(feeds.RangesUpdatedEvent{CVEs: []string{"CVE-2026-2001", "CVE-2026-2002"}}); n != 1 {
		t.Fatalf("a FortiOS update: %d match events, want 1", n)
	}
}

// startRuns starts the stack's run manager, as serve does: the runs of the module services built on it (sensor-active's service scan,
// a vulnerability check) then start. A test that builds its own sensor-active service gives it a manager of its own instead.
func (s *stack) startRuns() {
	s.t.Helper()
	if err := s.d.Runs.Start(s.t.Context()); err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(s.d.Runs.Close)
}

// The pass that counted every device tells feeds (ReachMoved): the older CVEs of the devices' software are asked for at once. A box that
// may read the project's CVE pack takes them from it and leaves the CVE records feed in its back-off; one whose CVE records come from an
// address of its own asks for that feed's pull, which fills them from the whole list, whatever the back-off says.
func TestWiringACompletePassAsksForTheOlderCVEsFill(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ url, want string }{
		"the CVE pack":          {"", "retry_wait"},
		"an address of its own": {"https://cves.example.org/cvelist", "queued"},
	} {
		t.Run(name, func(t *testing.T) { t.Parallel(); passAsksForOlderCVEs(t, c.url, c.want) })
	}
}

func passAsksForOlderCVEs(t *testing.T, url, want string) {
	t.Helper()
	s := newStack(t)
	now := time.Now().UTC()
	if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 1, last_success = ?, last_fetch = ?, failures = 2, status = 'error'
			WHERE id IN ('cve-org', 'nvd-recent')`, store.FormatTS(now.Add(-time.Hour)), store.FormatTS(now))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if url != "" {
		if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET url = ? WHERE id = 'cve-org'`, url)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	s.withPack()
	s.kev("CVE-2026-1001", "Fortinet", "FortiOS")
	s.addFortiGate()
	state := func() any {
		t.Helper()
		c, b := s.do("GET", "/feeds/sources", "admin", "")
		if c != 200 {
			t.Fatalf("GET /feeds/sources: %d %v", c, b)
		}
		for _, f := range at(b, "items").([]any) {
			if f.(map[string]any)["id"] == "cve-org" {
				return f.(map[string]any)["state"]
			}
		}
		t.Fatal("no cve-org feed")
		return nil
	}
	if got := state(); got != "retry_wait" {
		t.Fatalf("before the pass: %v, want retry_wait", got)
	}
	if _, err := s.d.Findings.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := state(); got != want {
		t.Fatalf("after a pass that counted every device: %v, want %s", got, want)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	if loading, err := fs.OldTierLoading(t.Context()); err != nil || !loading {
		t.Fatalf("the older CVEs are not said to load: %v %v", loading, err)
	}
}

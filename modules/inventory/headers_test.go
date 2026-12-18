package inventory_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/inventory"
)

// What the passive sensor reads from request and reply headers (switch "headers"): the User-Agent of a phone's own SIP request
// (sipua), the family of system a web request names (webua: a token, never the text) and the Server line of an on-link web server's
// reply (httpserver, the kind the box's own scan also sends).

// A phone's SIP user agent is read against Recog's sip_user_agents into its maker, model and firmware, "Possibly", and Confirm saves
// them as typing would.
func TestSIPUASuggestionThroughConfirm(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ ua, vendor, model string }{
		{"Grandstream GXP1610 1.0.4.152", "Grandstream", "GXP1610"},
		{"Yealink SIP-T46G 28.81.0.40", "Yealink", "T46G"},
	} {
		e := newEnv(t)
		e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
		id := e.nakedDevice(vmCard1, "192.0.2.10")
		e.say(passiveSay(vmCard1, observe.SaysSIPUA, c.ua, e.now))
		if n := e.count(`SELECT count(*) FROM inv_says WHERE kind = 'sipua' AND text = ?`, c.ua); n != 1 {
			t.Errorf("%q: the version was redacted or the text not kept", c.ua)
		}
		g := e.suggestions(id)
		if len(g) != 1 || g[0].SourceKind != "sipua" || g[0].Vendor != c.vendor || !strings.Contains(g[0].Model, c.model) || g[0].Certainty >= 0.9 {
			t.Fatalf("%q: %+v", c.ua, g)
		}
		e.e1(id, g[0])
		d, err := e.svc.Detail(e.ctx(), id)
		if err != nil {
			t.Fatal(err)
		}
		if d.Asset.Vendor == nil || d.Asset.Vendor.Value != c.vendor || d.Asset.Model == nil || d.Asset.Model.Value != g[0].Model {
			t.Errorf("%q confirmed: %+v %+v", c.ua, d.Asset.Vendor, d.Asset.Model)
		}
	}
}

// A web request's family is information only: an OS family with no version (not confirmable), never a maker, a model or a type; a
// text that is not one of the tokens is dropped.
func TestWebUANeverConfirmable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	before := e.svc.SaysStats().Dropped
	for _, bad := range []string{"Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Microsoft Windows 10", "ChromeOS", "linux"} {
		e.say(passiveSay(vmCard1, observe.SaysWebUA, bad, e.now))
	}
	if got := e.svc.SaysStats().Dropped - before; got != 5 || e.count(`SELECT count(*) FROM inv_says`) != 0 {
		t.Fatalf("texts that are no token: dropped %d", got)
	}
	e.say(passiveSay(vmCard1, observe.SaysWebUA, "Microsoft Windows", e.now))
	g := e.suggestions(id)
	if len(g) != 1 || g[0].SourceKind != "webua" || g[0].OS != "Microsoft Windows" || g[0].OSConfirmable || g[0].Vendor != "" || g[0].Model != "" || g[0].Type != "" || g[0].Certainty >= 0.9 {
		t.Errorf("%+v", g)
	}
}

// One card that speaks for several systems (measured: a package manager's "Linux" 98 times and a browser's "Apple Mac OS X" twice from
// one MAC) gives no family: the rows stay as the memory of it until they expire after 7 days, then a single family reads again.
func TestWebUAManyFamiliesGiveNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	for range 98 {
		e.tick(time.Minute)
		e.say(passiveSay(vmCard1, observe.SaysWebUA, "Linux", e.now))
	}
	if g := e.suggestions(id); len(g) != 1 || g[0].OS != "Linux" {
		t.Fatalf("one family: %+v", g)
	}
	for range 2 {
		e.tick(time.Minute)
		e.say(passiveSay(vmCard1, observe.SaysWebUA, "Apple Mac OS X", e.now))
	}
	if g := e.suggestions(id); len(g) != 0 || e.count(`SELECT count(*) FROM inv_recog WHERE kind = 'webua'`) != 0 {
		t.Errorf("two families from one card still give a reading: %+v", g)
	}
	e.tick(time.Hour)
	e.say(passiveSay(vmCard1, observe.SaysWebUA, "Linux", e.now))
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("the conflict ended with the next token: %+v", g)
	}
	// a week later only Linux was heard again: the Mac token expires and the family reads again
	for range 8 {
		e.tick(24 * time.Hour)
		e.say(passiveSay(vmCard1, observe.SaysWebUA, "Linux", e.now))
	}
	if err := e.svc.PruneSays(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(id); len(g) != 1 || g[0].OS != "Linux" {
		t.Errorf("after the other family expired: %+v", g)
	}
}

// The header kinds through the paths of a text: sipua at most 2 rows and 30 days, webua at most 4 rows and 7 days, both follow a
// merge and a split by the card that said them.
func TestHeaderKindsLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	kept := e.foundDevice(vmCard1, "192.0.2.10")
	e.tick(time.Minute)
	gone := e.nakedDevice(vmCard2, "192.0.2.11")
	for _, ua := range []string{"Grandstream GXP1610 1.0.4.150", "Grandstream GXP1610 1.0.4.151", "Grandstream GXP1610 1.0.4.152"} {
		e.tick(time.Minute)
		e.say(passiveSay(vmCard2, observe.SaysSIPUA, ua, e.now))
	}
	for _, f := range []string{"Microsoft Windows", "Apple Mac OS X", "Apple iOS", "Google Android", "Linux", "Google Chrome OS"} {
		e.tick(time.Minute)
		e.say(passiveSay(vmCard2, observe.SaysWebUA, f, e.now))
	}
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = 'sipua'`, gone); n != 2 {
		t.Errorf("sipua rows %d, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = 'webua'`, gone); n != 4 {
		t.Errorf("webua rows %d, want 4", n)
	}
	if err := e.svc.Merge(e.ctx(), admin, kept, gone); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind IN ('sipua', 'webua')`, kept); n != 6 {
		t.Errorf("a merge moved %d header rows, want 6", n)
	}
	nw, err := e.svc.Split(e.ctx(), admin, kept, vmCard2)
	if err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, kept) != 0 || e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, nw) != 6 {
		t.Error("a split does not give the card's header texts back to its device")
	}
	e.tick(inventory.WebUATTL + time.Hour)
	if err := e.svc.PruneSays(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM inv_says WHERE kind = 'webua'`) != 0 || e.count(`SELECT count(*) FROM inv_says WHERE kind = 'sipua'`) != 2 {
		t.Error("after 7 days the web families must go and the SIP texts stay")
	}
	e.tick(inventory.SaysTTL)
	if err := e.svc.PruneSays(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM inv_says`) != 0 || e.count(`SELECT count(*) FROM inv_recog`) != 0 {
		t.Error("texts or readings outlive 30 days")
	}
	// a family older than 7 days is not taken at all
	e.say(passiveSay(vmCard2, observe.SaysWebUA, "Linux", e.now.Add(-inventory.WebUATTL-time.Hour)))
	if e.count(`SELECT count(*) FROM inv_says`) != 0 {
		t.Error("a stale family was kept")
	}
}

// The Server line of a web server, heard by the box's own scan and read by the passive sensor in a reply, is one row: the role of
// who sent it first, the card of the passive sensor, the times of both; the reading is the same either way. A web server's software
// alone gives nothing.
func TestPassiveServerLineIsTheScanRow(t *testing.T) {
	t.Parallel()
	const line = "Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)"
	for _, scanFirst := range []bool{true, false} {
		e := newEnv(t)
		id := e.nakedDevice(vmCard1, "192.0.2.10")
		scan := observe.Says{Role: observe.SaysFromScan, Kind: observe.SaysHTTPServer, Device: id, Text: line, HeardAt: e.now}
		passive := passiveSay(vmCard1, observe.SaysHTTPServer, line, e.now.Add(time.Minute))
		first, second := scan, passive
		if !scanFirst {
			first, second = passive, scan
		}
		e.say(first)
		one := e.suggestions(id)
		e.tick(time.Hour)
		e.say(second)
		var role, mac, firstSeen, lastSeen string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT role, mac, first_seen, last_seen FROM inv_says WHERE asset_id = ? AND kind = 'httpserver'`, id).Scan(&role, &mac, &firstSeen, &lastSeen); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, id); n != 1 {
			t.Errorf("scan first %v: %d rows", scanFirst, n)
		}
		if role != string(first.Role) || mac != vmCard1 || firstSeen >= lastSeen {
			t.Errorf("scan first %v: role %s mac %q seen %s..%s", scanFirst, role, mac, firstSeen, lastSeen)
		}
		if g := e.suggestions(id); len(g) != 1 || len(one) != 1 || g[0].Vendor != one[0].Vendor || g[0].Vendor != "Sonos" {
			t.Errorf("scan first %v: %+v then %+v", scanFirst, one, g)
		}
	}
	e := newEnv(t)
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	for _, l := range []string{"Apache", "cloudflare", "Angie", "nginx/1.18.0 (Ubuntu)", "Microsoft-IIS/10.0"} {
		e.say(passiveSay(vmCard1, observe.SaysHTTPServer, l, e.now))
	}
	if g := e.suggestions(id); len(g) != 0 || e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ?`, id) != 0 {
		t.Errorf("a web server's software gave a suggestion: %+v", g)
	}
}

// Rows kept under older redaction rules (a 12-hex MAC, a mail address, a host under .net) are redacted again once when the revision
// changes: two that become one keep the earliest first and the latest last heard time, an mDNS row that would change goes, the
// readings follow, one audit row; a second pass changes nothing.
func TestRedactPassRedactsOldRowsOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	old := func(kind, text, first, last string) {
		e.t.Helper()
		if err := e.db.Write(e.ctx(), func(tx dbTx) error {
			_, err := tx.ExecContext(e.ctx(), `INSERT INTO inv_says (asset_id, kind, text_hash, role, mac, text, first_seen, last_seen) VALUES (?, ?, ?, 'scan', '', ?, ?, ?)`,
				id, kind, hashOf(text), text, first, last)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	at := func(d time.Duration) string { return store.FormatTS(e.now.Add(-d)) }
	old("httpserver", "Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3) 010203040506", at(5*time.Hour), at(4*time.Hour))
	old("httpserver", "Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3) 0a0b0c0d0e0f", at(3*time.Hour), at(time.Hour))
	old("sysdescr", "Acme Switch 2.1 contact admin@acme.net mgmt files.acme.net", at(time.Hour), at(time.Hour))
	old("mdns", "md=Anna kitchen 10.1.1.1", at(time.Hour), at(time.Hour))
	if err := e.db.Write(e.ctx(), func(tx dbTx) error { // what the old text was read as
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES (?, 'httpserver', 'vendor', 'Sonos', '', 'http_servers:00000000', 0.8, ?, ?)`, id, at(time.Hour), at(time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RecogPass(e.ctx()); err != nil { // the job runs the redaction pass first
		t.Fatal(err)
	}
	got := strings.Join(e.saysOf(id), "|")
	want := "httpserver Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3) - " + at(5*time.Hour) + " " + at(time.Hour) + "|sysdescr Acme Switch 2.1 contact - mgmt - " + at(time.Hour) + " " + at(time.Hour)
	if got != want {
		t.Errorf("after the pass:\n %s\nwant\n %s", got, want)
	}
	rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT text, text_hash FROM inv_says`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var text, hash string
		if err := rows.Scan(&text, &hash); err != nil {
			t.Fatal(err)
		}
		if hash != hashOf(text) {
			t.Errorf("%q keeps a hash that is not its text's", text)
		}
	}
	_ = rows.Close()
	if n := e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ?`, id); n != 0 { // the old reading was of a text that no longer is
		t.Errorf("%d readings outlive the texts they were read from", n)
	}
	if n := countOf(e.auditActions(), "inventory.says_redacted"); n != 1 {
		t.Errorf("audit rows %d", n)
	}
	before := strings.Join(e.saysOf(id), "|")
	if err := e.svc.RedactPass(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if after := strings.Join(e.saysOf(id), "|"); after != before || countOf(e.auditActions(), "inventory.says_redacted") != 1 {
		t.Errorf("a second pass changed something: %s", after)
	}
}

func hashOf(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

package inventory_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

const (
	hpServerLine = "HP HTTP Server; HP Officejet 6500 E709n - CB057A; Serial Number: SG1234567; Rainbow Built:Sat Dec 13, 2008 10:58:21AM {abc123, ASIC id 0x00ffc2105}"
	cameraRealm  = `Basic realm="DCS-930L"`
)

func scanSay(id string, k observe.SaysKind, text string, at time.Time) observe.Says {
	return observe.Says{Role: observe.SaysFromScan, Kind: k, Device: id, Text: text, HeardAt: at}
}

// A Server line the box's own scan heard is kept, read and offered as a suggestion with its own source; nothing else changes.
func TestScanServerLineIsASuggestionOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6d:70", "192.0.2.70")
	e.say(scanSay(id, observe.SaysHTTPServer, hpServerLine, e.now))
	g := e.suggestions(id)
	if len(g) != 1 || g[0].SourceKind != "httpserver" || g[0].Vendor != "HP" || g[0].Type != "printer" || g[0].Certainty >= 0.9 || g[0].OS != "" {
		t.Fatalf("%+v", g)
	}
	var text, role string
	if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT text, role FROM inv_says WHERE asset_id = ? AND kind = 'httpserver'`, id).Scan(&text, &role); err != nil {
		t.Fatal(err)
	}
	if role != "scan" || strings.Contains(text, "SG1234567") || strings.Contains(text, "abc123") || !strings.Contains(text, "HP HTTP Server") {
		t.Errorf("kept %q from role %s", text, role)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = ? AND field IN ('vendor', 'model', 'kind')`, id); n != 0 {
		t.Errorf("a Server line made %d observations", n)
	}
	// "Not this" works for the new kind like for any other
	if err := e.svc.DismissSuggestion(e.ctx(), admin, id, "httpserver"); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("dismissed: %+v", g)
	}
}

// A line of software only (nginx, Apache) gives no suggestion, and a stream's Server line is read from its own file.
func TestScanSoftwareLineGivesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6d:71", "192.0.2.71")
	e.say(scanSay(id, observe.SaysHTTPServer, "nginx/1.18.0 (Ubuntu)", e.now), scanSay(id, observe.SaysRTSPServer, "Hipcam RealServer/V1.0", e.now))
	g := e.suggestions(id)
	if len(g) != 1 || g[0].SourceKind != "rtspserver" || g[0].Vendor != "Hipcam" || g[0].Type != "camera" {
		t.Errorf("%+v", g)
	}
}

// The sign-in prompt is text a person typed: it is read and never kept.
func TestRealmNotKept(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6d:72", "192.0.2.72")
	e.say(scanSay(id, observe.SaysHTTPRealm, cameraRealm, e.now))
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, id); n != 0 {
		t.Fatalf("%d texts kept of a sign-in prompt", n)
	}
	g := e.suggestions(id)
	if len(g) != 1 || g[0].SourceKind != "httprealm" || g[0].Vendor != "D-Link" || g[0].Model != "DCS-930L" || g[0].Type != "camera" || g[0].Certainty > 0.6 {
		t.Fatalf("%+v", g)
	}
	// the reading goes with the device: a merge moves it, a delete removes it, an expiry removes it
	e.tick(inventory.SaysTTL + time.Hour)
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("a prompt's reading older than the retention is shown: %+v", g)
	}
	if err := e.svc.PruneSays(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ?`, id); n != 0 {
		t.Errorf("%d readings after the retention", n)
	}
}

func TestRealmReadingFollowsMerge(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	kept := e.foundDevice(vmCard1, "192.0.2.10")
	e.tick(time.Minute)
	gone := e.foundDevice(vmCard2, "192.0.2.11")
	e.say(scanSay(gone, observe.SaysHTTPRealm, cameraRealm, e.now), scanSay(gone, observe.SaysHTTPServer, hpServerLine, e.now))
	if err := e.svc.Merge(e.ctx(), admin, kept, gone); err != nil {
		t.Fatal(err)
	}
	// (the prompt's card has nothing left to offer next to the Server line's: a field is shown once, so the rows are counted)
	for _, k := range []string{"httprealm", "httpserver"} {
		if e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ? AND kind = ?`, kept, k) == 0 {
			t.Errorf("a merge did not give the kept device the %s reading", k)
		}
	}
	if e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ?`, gone) != 0 || e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = 'httpserver'`, kept) == 0 {
		t.Error("a merge leaves readings behind or loses the kept texts")
	}
	if err := e.svc.DeleteDevice(e.ctx(), admin, kept, ""); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"inv_says", "inv_recog"} {
		if n := e.count(`SELECT count(*) FROM `+tbl+` WHERE asset_id = ?`, kept); n != 0 {
			t.Errorf("%s keeps %d rows of a deleted device", tbl, n)
		}
	}
}

// What names the machine or its network never stays in a Server line: addresses, host names, MACs, serials; versions do.
func TestNoHostInServerSays(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6d:73", "192.0.2.73")
	in := "Acme-Cam/1.2.3.4 (v10.2.1.9) gw.office.example.com 192.168.1.5 fe80::1ff:fe23:4567:890a aa:bb:cc:dd:ee:ff printer.local SN: 123456789 Node.js"
	e.say(scanSay(id, observe.SaysHTTPServer, in, e.now))
	var text string
	if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT text FROM inv_says WHERE asset_id = ? AND kind = 'httpserver'`, id).Scan(&text); err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"example.com", "192.168.1.5", "fe80", "aa:bb", "printer.local", "123456789"} {
		if strings.Contains(text, leak) {
			t.Errorf("%q kept in %q", leak, text)
		}
	}
	for _, kept := range []string{"Acme-Cam/1.2.3.4", "(v10.2.1.9)", "Node.js"} {
		if !strings.Contains(text, kept) {
			t.Errorf("%q lost from %q", kept, text)
		}
	}
}

func TestScanSaysCapsAndTTL(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6d:74", "192.0.2.74")
	for i, l := range []string{"Alpha/1", "Beta/2", "Gamma/3"} {
		e.tick(time.Minute)
		e.say(scanSay(id, observe.SaysHTTPServer, l, e.now), scanSay(id, observe.SaysRTSPServer, l+" rtsp", e.now))
		_ = i
	}
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = 'httpserver'`, id); n != 2 {
		t.Errorf("%d Server lines kept, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = 'rtspserver'`, id); n != 1 {
		t.Errorf("%d stream lines kept, want 1", n)
	}
	// a text at the cap may be cut: neither kept nor read; a stale row is dropped
	before := e.svc.SaysStats()
	e.say(scanSay(id, observe.SaysHTTPServer, strings.Repeat("A", observe.MaxSaysText), e.now), scanSay(id, observe.SaysHTTPServer, "Old/1", e.now.Add(-inventory.SaysTTL-time.Hour)))
	after := e.svc.SaysStats()
	if after.TooLong != before.TooLong+1 || after.Dropped != before.Dropped+1 {
		t.Errorf("stats %+v -> %+v", before, after)
	}
	// a scan text of an unknown device makes no device
	n := e.count(`SELECT count(*) FROM inv_asset`)
	e.say(scanSay("no-such-device", observe.SaysHTTPServer, hpServerLine, e.now))
	if e.count(`SELECT count(*) FROM inv_asset`) != n {
		t.Error("a text made a device")
	}
}

// The product line is information: never a field of the patch a Confirm sends, never offered as the OS, left out when the device
// already names it.
func TestFamilyIsNeverConfirmable(t *testing.T) {
	t.Parallel()
	if _, ok := reflect.TypeOf(inventory.Patch{}).FieldByName("Family"); ok {
		t.Fatal("a device patch can set a family")
	}
	e := newEnv(t)
	e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
	id := e.nakedDevice("52:54:00:76:6d:75", "192.0.2.75")
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: id, Text: "1.3.6.1.4.1.12356.106.1", HeardAt: e.now})
	g := e.suggestions(id)
	if len(g) != 1 || g[0].Family != "FortiSwitch" || g[0].Vendor != "Fortinet" || g[0].OS != "" || g[0].OSConfirmable || g[0].Model != "" {
		t.Fatalf("%+v", g)
	}
	// the device's own model names the line: the page does not say it twice
	e.tick(time.Minute)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: mustAddr("192.0.2.75")}, Field: observe.Model, Value: "FortiSwitch-124E", Source: observe.SNMP, Confidence: 0.9})
	for _, s := range e.suggestions(id) {
		if s.Family != "" {
			t.Errorf("the product line is shown next to a model that names it: %+v", s)
		}
	}
}

// A model guessed from a table of object ids is not shown when another text of the device names another model.
func TestGeneratedModelHiddenWhenAnotherModelIsStated(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := e.nakedDevice("52:54:00:76:6d:76", "192.0.2.76")
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: a, Text: "1.3.6.1.4.1.12356.101.1.306", HeardAt: e.now})
	g := e.suggestions(a)
	if len(g) != 1 || g[0].Model != "FortiGate-30E" || g[0].Certainty >= 0.9 {
		t.Fatalf("the table's model: %+v", g)
	}
	e.say(observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysMDNS, MAC: "52:54:00:76:6d:76", Text: "model=MacBookPro18,3", HeardAt: e.now})
	for _, s := range e.suggestions(a) {
		if s.SourceKind == "sysobjid" && s.Model != "" {
			t.Errorf("a guessed model next to another stated one: %+v", s)
		}
	}
	// the same model stated by another text keeps it
	b := e.nakedDevice("52:54:00:76:6d:77", "192.0.2.77")
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: b, Text: "1.3.6.1.4.1.12356.101.1.306", HeardAt: e.now})
	if g := e.suggestions(b); len(g) != 1 || g[0].Model == "" {
		t.Errorf("%+v", g)
	}
}

// Two texts that name the same system at different versions give no system suggestion.
func TestDisagreeingVersionsGiveNone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	if g := e.suggestions(id); len(g) != 1 || g[0].OS != ciscoOS {
		t.Fatalf("control: %+v", g)
	}
	e.say(observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysLLDP, MAC: vmCard1, Text: "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE12, RELEASE SOFTWARE (fc1)", HeardAt: e.now})
	for _, s := range e.suggestions(id) {
		if s.OS != "" {
			t.Errorf("two versions of one system, and one is offered: %+v", s)
		}
	}
}

// The words of a sign-in prompt are typed by a person: whatever the fingerprint captured of them never becomes a stored model value
// unless it is one short token with a digit in it.
func TestRealmTextNeverBecomesAStoredModel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6d:78", "192.0.2.78")
	for _, realm := range []string{`Basic realm="DCS-Kitchen Camera John"`, `Basic realm="TP-LINK Wireless N Router of Alice WR841N"`, `Basic realm="DCS-` + strings.Repeat("x1", 40) + `"`} {
		e.tick(time.Minute)
		e.say(scanSay(id, observe.SaysHTTPRealm, realm, e.now))
		var models []string
		rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT value FROM inv_recog WHERE asset_id = ? AND field = 'model'`, id)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			models = append(models, v)
		}
		_ = rows.Close()
		for _, m := range models {
			if strings.ContainsAny(m, " ") || len(m) > 32 {
				t.Errorf("%q stored a prompt's words as a model: %q", realm, m)
			}
		}
	}
	e.say(scanSay(id, observe.SaysHTTPRealm, `Basic realm="DCS-930L"`, e.now.Add(time.Minute)))
	if g := e.suggestions(id); len(g) != 1 || g[0].Model != "DCS-930L" {
		t.Errorf("a one-token model with a digit is still offered: %+v", g)
	}
}

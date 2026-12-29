package response_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/response"
)

// #376: a known-bad connection of the Logs module (logs.ioc_hit.detected, the IocHit of logs L4) is an event of the
// ioc_connection trigger. The hit is read from a syslog line, which a LAN host can forge, so every field is checked at the edge, at most
// 60 hits an hour reach the rules, and a pre-approved rule leaves a domain-only hit and an action on the device to a person.

func pubIoc(e *env, data map[string]any) {
	e.t.Helper()
	e.must(e.bus.send(context.Background(), events.Event{Name: response.EventIocHit, Data: data}))
}

func iocHit(id, src, dest, kind string) map[string]any {
	return map[string]any{"id": id, "ts": "2026-11-12T10:00:00.250Z", "asset_id": "a-pc", "asset_name": "PC-SALES-02", "src_ip": src, "dest": dest,
		"dest_kind": kind, "seen_via": "syslog:Office firewall", "feeds": []string{"IPsum", "Tor exit list"}, "confidence": 0.92}
}

func TestIocHitEvent(t *testing.T) {
	e := newEnv(t)
	e.dir.devices["a-pc"] = response.DeviceInfo{ID: "a-pc", Name: "PC-SALES-02", IP: "192.168.10.105", Kind: "pc", Approved: true}
	e.svc.Subscribe(e.bus)
	pubIoc(e, iocHit("h1", "192.168.10.105", "185.220.101.47", "ip"))
	pubIoc(e, iocHit("h1", "192.168.10.105", "185.220.101.47", "ip")) // the same hit again: one event
	pubIoc(e, iocHit("h2", "::ffff:192.168.10.105", "CDN-Update.BadHost.example", "domain"))
	for name, bad := range map[string]map[string]any{
		"no id":             iocHit("", "192.168.10.105", "185.220.101.47", "ip"),
		"id with a newline": iocHit("h\n3", "192.168.10.105", "185.220.101.47", "ip"),
		"public source":     iocHit("h4", "8.8.8.8", "185.220.101.47", "ip"),
		"100/8 source":      iocHit("h15", "100.128.0.5", "185.220.101.47", "ip"), // only 100.64/10 is local
		"shell in source":   iocHit("h5", "192.168.10.105; reboot", "185.220.101.47", "ip"),
		"domain as ip":      iocHit("h6", "192.168.10.105", "badhost.example", "ip"),
		"ip with a quote":   iocHit("h7", "192.168.10.105", "185.220.101.47\"", "ip"),
		"private dest":      iocHit("h10", "192.168.10.105", "10.0.0.5", "ip"),
		"CGNAT dest":        iocHit("h11", "192.168.10.105", "100.100.1.2", "ip"), // a Tailscale peer
		"documentation":     iocHit("h12", "192.168.10.105", "198.51.100.7", "ip"),
		"benchmarking":      iocHit("h13", "192.168.10.105", "198.18.0.9", "ip"),
		"6to4 dest":         iocHit("h14", "192.168.10.105", "2002:c000:204::1", "ip"),
		"unknown kind":      iocHit("h8", "192.168.10.105", "185.220.101.47", "url"),
		"confidence > 1": func() map[string]any {
			h := iocHit("h9", "192.168.10.105", "185.220.101.47", "ip")
			h["confidence"] = 92
			return h
		}(),
	} {
		pubIoc(e, bad)
		if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE trigger = 'ioc_connection'`); n != 2 {
			t.Fatalf("%s: %d events stored, want 2", name, n)
		}
	}
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE id = 'ioc:h1' AND ts = '2026-11-12T10:00:00.250Z' AND asset_id = 'a-pc' AND device_kind = 'pc'
		AND fields LIKE '%"dest_ip":"185.220.101.47"%' AND fields LIKE '%"dest_domain":""%' AND fields LIKE '%"confidence":"0.92"%' AND fields LIKE '%"feeds":"IPsum, Tor exit list"%'`); n != 1 {
		t.Fatal("the fields of an address hit were not kept")
	}
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE id = 'ioc:h2' AND fields LIKE '%"src_ip":"192.168.10.105"%' AND fields LIKE '%"dest_domain":"cdn-update.badhost.example"%' AND fields LIKE '%"dest_ip":""%'`); n != 1 {
		t.Fatal("the mapped source or the domain in its canonical spelling was not kept")
	}
	// A rule on the trigger fields: block the listed address.
	e.rule("Block", "ioc_connection", blockAction(60), func(in *response.RuleInput) {
		in.Conditions = []response.Condition{{Field: "dest_kind", Op: "eq", Value: "ip"}}
	})
	sum, err := e.svc.Evaluate(e.ctx())
	e.must(err)
	if l := e.actions(); sum.Requests != 1 || len(l) != 1 || !strings.Contains(l[0].Items[0].Title, "185.220.101.47") {
		t.Fatalf("summary %+v, requests %+v", sum, l)
	}
}

// A device in the RFC 6598 shared address space is a LAN device, as logs reads it (signature.LocalOK).
func TestIocHitFromASharedAddressSpaceDevice(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	pubIoc(e, iocHit("h1", "100.66.254.7", "185.220.101.47", "ip"))
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE id = 'ioc:h1' AND fields LIKE '%"src_ip":"100.66.254.7"%'`); n != 1 {
		t.Fatalf("%d events from a 100.64/10 device, want 1", n)
	}
}

func TestIocPreApprovalOnlyBlocksAListedAddress(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.rule("Block destination", "ioc_connection", blockAction(60), func(in *response.RuleInput) { in.PreApproved = true })
	// A low-risk device action on the device of the hit may be pre-approved, yet it waits for a person: the syslog line can be forged.
	e.conns.list = []response.ConnectionInfo{{Connection: response.Connection{ID: "cn-http", Name: "NAC", Enabled: true, Kind: "http", WriteTools: []string{"w"}}, Target: "https://nac.lan"}}
	act, err := e.svc.AddAction(e.ctx(), admin, response.CatalogInput{Name: "Quarantine an address", Description: "d", ConnectionID: "cn-http", Risk: response.RiskLow, Enabled: true,
		Run: response.Tpl{Method: "POST", Path: "/q", Body: `{"ip":"{ip}"}`}, Rollback: response.Tpl{Method: "DELETE", Path: "/q/{ip}"}})
	e.must(err)
	e.rule("Quarantine the device", "ioc_connection", []response.RuleAction{{ActionID: act.ID, Params: map[string]string{"ip": "{{trigger.src_ip}}"}, TTLMin: intp(60)}},
		func(in *response.RuleInput) {
			in.PreApproved = true
			in.Conditions = []response.Condition{{Field: "dest_kind", Op: "eq", Value: "ip"}}
		})
	// putting the LAN device of the hit on the block list is refused when it is planned (not_publishable), pre-approved or not
	e.rule("Block the device", "ioc_connection", []response.RuleAction{{ActionID: "blocklist_add", Params: map[string]string{"ip": "{{trigger.src_ip}}"}, TTLMin: intp(60)}},
		func(in *response.RuleInput) { in.PreApproved = true })
	e.rule("Block a fixed address on a domain hit", "ioc_connection", []response.RuleAction{{ActionID: "blocklist_add", Params: map[string]string{"ip": "203.0.113.200"}, TTLMin: intp(60)}},
		func(in *response.RuleInput) {
			in.PreApproved = true
			in.Conditions = []response.Condition{{Field: "dest_kind", Op: "eq", Value: "domain"}}
		})
	pubIoc(e, iocHit("h1", "192.168.10.105", "185.220.101.47", "ip"))
	pubIoc(e, iocHit("h2", "192.168.10.106", "badhost.example", "domain"))
	_, err = e.svc.Evaluate(e.ctx())
	e.must(err)
	got := map[string]response.ActionRequest{}
	for _, a := range e.actions() {
		got[a.Items[0].Title] = a
	}
	for title, a := range got {
		auto := strings.Contains(title, "185.220.101.47") // only the listed address of an address hit runs without a person
		if auto && (a.Status == "pending" || !a.PreApproved) || !auto && (a.Status != "pending" || a.PreApproved) {
			t.Errorf("%s: status %s, pre-approved %v", title, a.Status, a.PreApproved)
		}
	}
	if len(got) != 3 {
		t.Fatalf("requests: %+v", got)
	}
	if !e.logHas("refused", "not_publishable: Block the device: 192.168.10.105 is not a public address") {
		t.Error("blocking the LAN device of the hit was not refused with not_publishable")
	}
	for _, why := range []string{"names a domain only", "device of a syslog line"} {
		if !e.logHas("request", why) && !e.logHas("proposal", why) && e.count(`SELECT COUNT(*) FROM resp_log WHERE detail LIKE '%' || ? || '%'`, why) == 0 {
			t.Errorf("no log line says %q", why)
		}
	}
}

func TestIocHourlyCap(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	for i := 0; i < 70; i++ {
		pubIoc(e, iocHit("flood-"+strconv.Itoa(i), "192.168.10.105", "185.220.102."+strconv.Itoa(i), "ip"))
	}
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE trigger = 'ioc_connection'`); n != 60 {
		t.Errorf("%d events stored this hour, want the cap of 60", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM resp_log WHERE detail LIKE 'ioc_cap:%'`); n != 1 {
		t.Errorf("%d cap lines in the log, want 1", n)
	}
	e.clock.Advance(61 * time.Minute) // the next hour lets hits through again
	pubIoc(e, iocHit("next-hour", "192.168.10.105", "185.220.103.1", "ip"))
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE id = 'ioc:next-hour'`); n != 1 {
		t.Error("a hit of the next hour did not reach the rules")
	}
}

// Weak hits that fill the hour must not keep a sure one (a command-and-control server) away from the rules.
func TestIocSureHitHasRoomOfItsOwn(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	hit := func(id string, i int, conf float64) map[string]any {
		h := iocHit(id, "192.168.10.105", "185.220.102."+strconv.Itoa(i), "ip")
		h["confidence"] = conf
		return h
	}
	for i := 0; i < 70; i++ {
		pubIoc(e, hit("weak-"+strconv.Itoa(i), i, 0.6))
	}
	pubIoc(e, hit("sure", 100, 0.95))
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE id = 'ioc:sure'`); n != 1 {
		t.Fatal("a sure hit after 70 weak ones did not reach the rules")
	}
	for i := 0; i < 70; i++ {
		pubIoc(e, hit("sure-"+strconv.Itoa(i), i+101, 0.9))
	}
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE trigger = 'ioc_connection'`); n != 120 {
		t.Errorf("%d events stored, want 60 of each kind", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM resp_log WHERE detail LIKE 'ioc_cap:%'`); n != 2 {
		t.Errorf("%d cap lines in the log, want one for each room", n)
	}
}

// Logs announces a hit again under the same id when it saw more of it: that takes no room of the hour.
func TestIocHitAnnouncedAgainTakesNoRoom(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	for i := 0; i < 70; i++ {
		pubIoc(e, iocHit("same", "192.168.10.105", "185.220.101.47", "ip"))
	}
	pubIoc(e, iocHit("other", "192.168.10.105", "185.220.101.48", "ip"))
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE id = 'ioc:other'`); n != 1 {
		t.Fatal("repeats of one hit used up the hour")
	}
}

// Logs keeps the id of a hit that became surer (a second feed lists the destination): the rules see it again, so a condition on
// confidence that the first announcement did not meet can match. The same or a lower confidence is not a new event.
func TestIocHitAnnouncedAgainSurerRunsTheRules(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.rule("Block sure ones", "ioc_connection", blockAction(60), func(in *response.RuleInput) {
		in.Conditions = []response.Condition{{Field: "confidence", Op: "gte", Value: "0.9"}}
	})
	announce := func(conf float64) {
		t.Helper()
		h := iocHit("h1", "192.168.10.105", "185.220.101.47", "ip")
		h["confidence"] = conf
		pubIoc(e, h)
		_, err := e.svc.Evaluate(e.ctx())
		e.must(err)
	}
	announce(0.6)
	if l := e.actions(); len(l) != 0 {
		t.Fatalf("requests at 0.6: %+v", l)
	}
	announce(0.95)
	if l := e.actions(); len(l) != 1 {
		t.Fatalf("%d requests after the hit became surer, want 1", len(l))
	}
	announce(0.95)
	announce(0.92)
	announce(0.6)
	if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE trigger = 'ioc_connection'`); n != 2 {
		t.Fatalf("%d events stored, want one for each rise of the confidence", n)
	}
}

// What a person reads of the event says what was seen: a connection, an attempt that was stopped, or only a lookup of the name.
func TestIocEventSaysWhatWasSeen(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	for id, x := range map[string]struct {
		field, want string
	}{"s1": {"", " connected to badhost.example, listed by"}, "s2": {"blocked", " tried to reach badhost.example, listed by"}, "s3": {"looked_up", " looked up badhost.example, listed by"}} {
		h := iocHit(id, "192.168.10.105", "badhost.example", "domain")
		if x.field != "" {
			h[x.field] = true
		}
		pubIoc(e, h)
		if n := e.count(`SELECT COUNT(*) FROM resp_events WHERE id = ? AND instr(summary, ?) > 0`, "ioc:"+id, x.want); n != 1 {
			t.Errorf("%s: the summary does not say %q", id, x.want)
		}
	}
}

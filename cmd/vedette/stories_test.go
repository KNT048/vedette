package main

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs"
)

// A guessed administrator password and the account made with it, from a FortiGate's lines to the incident and its messages, through
// the wired loop, the event log and notify.
func TestWiringABreakInIsOneCriticalIncident(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	now := time.Date(2026, 11, 24, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	s := newStackWith(t, func(d *deps) { d.Clock = clock })
	s.enableNotify()
	s.telegramOn()
	s.setModule("logs", true)
	device := s.addFortiGate()
	svc := logsService(*s.d)
	fw, err := svc.AddSource(t.Context(), "admin@acme.example", logs.Input{Kind: "fortigate", Name: "FW-HQ", SenderIP: "192.168.30.1", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	running := false
	for _, j := range logs.Jobs(svc) {
		if j.Name == "stories" {
			running = true
			go func() { defer close(done); _ = j.Run(ctx) }()
		}
	}
	if !running {
		t.Fatal("no stories job")
	}
	defer func() { stop(); <-done }()

	const attacker = "203.0.113.50"
	head := func(logid string) string {
		return `<189>date=2026-11-24 time=08:00:00 devname="FW-HQ" devid="FG80FTK22091472" logid="` + logid + `" type="event" subtype="system" level="notice" vd="root" `
	}
	signin := func(logid, status string) string {
		return head(logid) + fmt.Sprintf(`logdesc="Admin login" user="admin" ui="https(%s)" srcip=%s action="login" status=%q msg="Administrator admin login"`, attacker, attacker, status)
	}
	send := func(text ...string) {
		t.Helper()
		var lines []logs.Line
		for _, x := range text {
			lines = append(lines, logs.Line{SourceID: fw.ID, At: clock(), Text: x})
		}
		if _, err := svc.Ingest(t.Context(), lines); err != nil {
			t.Fatal(err)
		}
	}
	// Six wrong passwords six minutes apart: no burst that would also open the sign-in page story.
	for range 6 {
		send(signin("0100032002", "failed"))
		advance(6 * time.Minute)
	}
	send(signin("0100032001", "success"))
	eventually(t, "the incident of the sign-in", func() bool { return s.count(`SELECT count(*) FROM notify_incident WHERE kind = 'access'`) == 1 })
	advance(time.Minute)
	send(head("0100044547") + fmt.Sprintf(`logdesc="Object attribute configured" user="admin" ui="GUI(%s)" action="Add" cfgtid=1 cfgpath="system.admin" cfgobj="support2" cfgattr="accprofile[super_admin] password[*]" msg="Add system.admin support2"`, attacker))
	eventually(t, "the new administrator in the incident", func() bool {
		return s.count(`SELECT count(*) FROM notify_incident_step WHERE type = 'account_added'`) == 1
	})

	if n := s.count(`SELECT count(*) FROM notify_incident WHERE kind = 'access'`); n != 1 {
		t.Fatalf("%d access incidents, want 1", n)
	}
	if n := s.count(`SELECT count(*) FROM notify_incident WHERE kind = 'access' AND severity = 'critical' AND status = 'new' AND question IS NULL AND account = 'admin' AND address = ? AND story <> ''`, attacker); n != 1 {
		t.Fatal("the incident is not the critical, unasked one of this person")
	}
	if n := s.count(`SELECT count(*) FROM notify_incident_step`); n < 3 {
		t.Fatalf("%d steps: the refusals, the sign-in and the account", n)
	}
	if n := s.count(`SELECT count(*) FROM notify_incident_device WHERE asset_id = ?`, device); n != 1 {
		t.Fatalf("the firewall is not among the devices (%d)", n)
	}
	if n := s.count(`SELECT count(*) FROM notify_pending p JOIN notify_incident i ON p.notice_id LIKE i.id || '%' WHERE i.kind = 'access'`); n == 0 {
		t.Fatal("no message is queued")
	}
}

package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/notify/channel"
)

const tgHost = "api.telegram.org"

func alert(n int, level health.Level) health.Alert {
	return health.Alert{EpisodeID: fmt.Sprintf("ep-%d", n), Code: "backup.failed", ObjectID: fmt.Sprintf("sch-%d", n), Object: fmt.Sprintf("job %d", n),
		Level: level, Title: "The backup failed", What: "What changed since the last good backup would be lost.", Action: "Run the backup again.", Link: "/settings/backup"}
}

func (e *env) raise(summary bool, alerts ...health.Alert) []string {
	e.t.Helper()
	ids, err := e.svc.HealthSink().Open(e.ctx(), alerts, summary)
	if err != nil {
		e.t.Fatalf("open: %v", err)
	}
	return ids
}

func (e *env) delivery(id string) health.Delivery {
	e.t.Helper()
	d, err := e.svc.HealthSink().Delivery(e.ctx(), id)
	if err != nil {
		e.t.Fatalf("delivery: %v", err)
	}
	return d
}

func (e *env) resend(ids ...string) {
	e.t.Helper()
	if err := e.svc.HealthSink().Resend(e.ctx(), ids); err != nil {
		e.t.Fatalf("resend: %v", err)
	}
}

func (e *env) end(id string, why health.EndReason) {
	e.t.Helper()
	if err := e.svc.HealthSink().End(e.ctx(), id, why); err != nil {
		e.t.Fatalf("end: %v", err)
	}
}

// settle lets the messages that wait a moment go, and sends them.
func (e *env) settle() {
	e.t.Helper()
	e.clock.Add(time.Minute)
	e.flush()
}

func (e *env) messages(host string) []string {
	var out []string
	for _, c := range e.net.to(host) {
		if strings.Contains(c.Path, "sendMessage") || host != tgHost {
			out = append(out, c.Body)
		}
	}
	return out
}

func (e *env) view(id string) notify.Incident {
	e.t.Helper()
	d, err := e.svc.IncidentDetail(e.ctx(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return d.Incident
}

func wantState(t *testing.T, d health.Delivery, want health.SendState) {
	t.Helper()
	if d.State != want {
		t.Fatalf("delivery = %+v, want %s", d, want)
	}
}

func TestSystemAlertIsOpenedOnceAndSent(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	first := e.raise(false, alert(1, health.High))
	if again := e.raise(false, alert(1, health.High)); again[0] != first[0] {
		t.Fatalf("the same episode made a second incident: %v, %v", first, again)
	}
	wantState(t, e.delivery(first[0]), health.SendPending)
	e.flush()
	wantState(t, e.delivery(first[0]), health.SendDelivered)
	got := e.messages(tgHost)
	if len(got) != 1 || !strings.Contains(got[0], "The backup failed: job 1") {
		t.Fatalf("messages = %v", got)
	}
	d := e.view(first[0])
	if d.Kind != notify.IncidentSystem || len(d.Sends) != 1 || d.Link != "/settings/backup" || d.NotSent != nil {
		t.Fatalf("incident = %+v", d)
	}
	e.resend(first[0])
	e.flush()
	if n := len(e.messages(tgHost)); n != 1 {
		t.Fatalf("a channel that has the alert got it again: %d messages", n)
	}
}

func TestSystemAlertWhileNotifyIsOffIsLeftForLater(t *testing.T) {
	off := true
	e := newEnv(t, func(c *notify.Config) { c.Modules = gateFunc(func(string) bool { return !off }) })
	if _, err := e.svc.HealthSink().Open(e.ctx(), []health.Alert{alert(1, health.High)}, false); !errors.Is(err, health.ErrSinkOff) {
		t.Fatalf("open while off = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM notify_incident`); n != 0 {
		t.Fatalf("%d incidents recorded while off", n)
	}
	off = false
	e.telegram(notify.Low)
	id := e.raise(false, alert(1, health.High))[0]
	e.flush()
	wantState(t, e.delivery(id), health.SendDelivered)
}

func TestSystemAlertWithNoChannelGoesWithTheFirstOne(t *testing.T) {
	e := newEnv(t)
	ids := e.raise(false, alert(1, health.High), alert(2, health.High))
	wantState(t, e.delivery(ids[0]), health.SendFailed)
	d := e.view(ids[0])
	if d.NotSent == nil || d.NotSent.Reason != notify.UnsentNoChannel {
		t.Fatalf("not sent = %+v", d.NotSent)
	}
	before := e.count(`SELECT count(*) FROM notify_system_notice`)
	e.resend(ids...) // nothing to send to: nothing written
	if after := e.count(`SELECT count(*) FROM notify_system_notice`); after != before {
		t.Fatalf("a retry with no channel wrote %d rows", after-before)
	}
	e.telegram(notify.Low)
	e.resend(ids...)
	e.flush()
	if got := e.messages(tgHost); len(got) != 1 || !strings.Contains(got[0], "2 problems") {
		t.Fatalf("messages = %v", got)
	}
	wantState(t, e.delivery(ids[0]), health.SendDelivered)
	wantState(t, e.delivery(ids[1]), health.SendDelivered)
}

func TestSystemAlertSurvivesAnOutage(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	e.net.failTelegram(500)
	id := e.raise(false, alert(1, health.High))[0]
	e.flush()
	wantState(t, e.delivery(id), health.SendFailed)
	e.net.failTelegram(200)
	e.clock.Add(time.Hour)
	e.resend(id)
	wantState(t, e.delivery(id), health.SendPending)
	e.flush()
	wantState(t, e.delivery(id), health.SendDelivered)
}

func TestSystemRecoveryIsToldOnlyToThoseWhoGotTheProblem(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	e.slack(notify.Critical) // never gets a high problem
	id := e.raise(false, alert(1, health.High))[0]
	e.flush()
	e.end(id, health.EndRecovered)
	e.flush()
	if n := len(e.messages(tgHost)); n != 1 {
		t.Fatalf("the recovery did not wait for others that end with it: %d messages", n)
	}
	e.settle()
	got := e.messages(tgHost)
	if len(got) != 2 || !strings.Contains(got[1], "Solved: the backup failed: job 1") {
		t.Fatalf("messages = %v", got)
	}
	if n := len(e.messages("hooks.slack.com")); n != 0 {
		t.Fatalf("slack never had the problem and got %d messages", n)
	}
	d := e.view(id)
	if d.Status != notify.StatusResolved || d.ResolvedReason == nil || !strings.Contains(*d.ResolvedReason, "works again") || len(d.Sends) != 2 {
		t.Fatalf("incident = %+v", d)
	}
	e.end(id, health.EndRecovered) // again: nothing
	e.settle()
	if n := len(e.messages(tgHost)); n != 2 {
		t.Fatalf("ending twice told twice: %d", n)
	}
}

// A recovery reads at a glance, and a webhook gets it as its own event carrying the incident's id, one per incident, so a
// system behind it closes what it opened instead of opening a second ticket.
func TestSystemRecoveryReadsAtAGlanceAndIsItsOwnWebhookEvent(t *testing.T) {
	e := newEnv(t)
	e.svc.SetWebhookClientForTest(&http.Client{Transport: e.net})
	e.telegram(notify.Low)
	e.save(channel.Webhook, notify.ChannelInput{Enabled: true, Fields: map[string]string{"url": "https://hooks.company.com/vedette"}, Secret: "0123456789abcdef0123", MinSeverity: notify.Low})
	var alerts []health.Alert
	for n := 1; n <= 4; n++ {
		a := alert(n, health.High)
		a.Title = "A log source went silent"
		alerts = append(alerts, a)
	}
	ids := e.raise(false, alerts[0])
	e.flush()
	e.end(ids[0], health.EndRecovered)
	e.settle()
	got := e.messages(tgHost)
	if len(got) != 2 || !strings.Contains(got[1], "Solved: a log source went silent: job 1") || strings.Contains(got[1], "High") {
		t.Fatalf("one recovery = %v", got)
	}

	more := e.raise(true, alerts[1:]...)
	e.flush()
	for _, id := range more {
		e.end(id, health.EndRecovered)
	}
	e.settle()
	if got = e.messages(tgHost); len(got) != 4 || !strings.Contains(got[3], "Solved: 3 problems") || !strings.Contains(got[3], "A log source went silent: job 3") {
		t.Fatalf("several recoveries = %v", got)
	}

	events := map[string]int{}
	for _, body := range e.messages("hooks.company.com") {
		var p struct{ Event, ID, Title string }
		if err := json.Unmarshal([]byte(body), &p); err != nil {
			t.Fatal(err)
		}
		events[p.Event+" "+p.ID]++
		if p.Event == "incident.resolved" && !strings.HasPrefix(p.Title, "Solved: a log source went silent") {
			t.Fatalf("webhook title = %q", p.Title)
		}
	}
	want := map[string]int{}
	for _, id := range append(ids, more...) {
		want["incident.created "+id], want["incident.resolved "+id] = 1, 1
	}
	if !maps.Equal(events, want) {
		t.Fatalf("webhook events = %v, want %v", events, want)
	}
}

func TestSystemEndForAnotherReasonSendsNothing(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	id := e.raise(false, alert(1, health.High))[0]
	e.flush()
	e.end(id, health.EndTurnedOff)
	e.settle()
	if n := len(e.messages(tgHost)); n != 1 {
		t.Fatalf("%d messages", n)
	}
}

func TestSystemRecoveryInQuietHoursWithdrawsTheWaitingProblem(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	if _, err := e.svc.SaveRules(e.ctx(), "admin@acme.example", notify.Rules{Quiet: notify.Quiet{Enabled: true, From: "09:00", To: "12:00", AllowCritical: true}}); err != nil {
		t.Fatal(err)
	}
	ids := e.raise(false, alert(1, health.High), alert(2, health.High))
	wantState(t, e.delivery(ids[0]), health.SendPending)
	e.end(ids[0], health.EndRecovered)
	e.clock.Add(3 * time.Hour)
	e.flush()
	got := e.messages(tgHost)
	if len(got) != 1 || strings.Contains(got[0], "job 1") || !strings.Contains(got[0], "job 2") {
		t.Fatalf("messages = %v", got)
	}
}

func TestSystemGroupedMessageWaitingIsRebuiltWhenOneEnds(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	ids := e.raise(true, alert(1, health.High), alert(2, health.High), alert(3, health.High))
	e.end(ids[1], health.EndRecovered)
	e.flush()
	got := e.messages(tgHost)
	if len(got) != 1 || !strings.Contains(got[0], "2 problems") || strings.Contains(got[0], "job 2") {
		t.Fatalf("messages = %v", got)
	}
	wantState(t, e.delivery(ids[0]), health.SendDelivered)
	wantState(t, e.delivery(ids[2]), health.SendDelivered)
}

func TestSystemLevelRiseSendsAgain(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	id := e.raise(false, alert(1, health.High))[0]
	e.flush()
	if _, err := e.svc.HandleIncident(e.ctx(), "it@acme.example", id, notify.StatusAcknowledged, ""); err != nil {
		t.Fatal(err)
	}
	sink := e.svc.HealthSink()
	for range 2 { // a repeat of the same level sends nothing more
		if err := sink.Raise(e.ctx(), id, alert(1, health.Critical)); err != nil {
			t.Fatal(err)
		}
		e.flush()
	}
	if n := len(e.messages(tgHost)); n != 2 {
		t.Fatalf("%d messages", n)
	}
	wantState(t, e.delivery(id), health.SendDelivered)
	d := e.view(id)
	if d.Severity != notify.Critical || d.Status != notify.StatusNew {
		t.Fatalf("incident = %+v", d)
	}
	e.end(id, health.EndRecovered)
	e.settle()
	if n := len(e.messages(tgHost)); n != 3 {
		t.Fatalf("one recovery expected: %d messages", n)
	}
}

func TestThirtySystemAlertsAreOneMessageEachWay(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	var list []health.Alert
	for n := range 30 {
		list = append(list, alert(n, health.High))
	}
	ids := e.raise(false, list...)
	e.flush()
	if got := e.messages(tgHost); len(got) != 1 || !strings.Contains(got[0], "30 problems") || !strings.Contains(got[0], "and 10 more") {
		t.Fatalf("messages = %v", got)
	}
	for _, id := range ids {
		wantState(t, e.delivery(id), health.SendDelivered)
		e.end(id, health.EndRecovered)
	}
	e.settle()
	if got := e.messages(tgHost); len(got) != 2 || !strings.Contains(got[1], "Solved: 30 problems") {
		t.Fatalf("messages = %v", got)
	}
}

func TestAPersonsResolveOfASystemAlertIsKept(t *testing.T) {
	e := newEnv(t)
	id := e.raise(false, alert(1, health.High))[0]
	if _, err := e.svc.HandleIncident(e.ctx(), "it@acme.example", id, notify.StatusResolved, "known"); err != nil {
		t.Fatal(err)
	}
	if d := e.delivery(id); !d.Closed {
		t.Fatalf("delivery = %+v, want closed", d)
	}
	e.telegram(notify.Low)
	e.resend(id)
	if err := e.svc.HealthSink().Raise(e.ctx(), id, alert(1, health.Critical)); err != nil {
		t.Fatal(err)
	}
	if again := e.raise(false, alert(1, health.High)); again[0] != id {
		t.Fatalf("a closed episode was opened again: %v", again)
	}
	e.end(id, health.EndRecovered)
	e.settle()
	if n := len(e.messages(tgHost)); n != 0 {
		t.Fatalf("%d messages about an alert a person closed", n)
	}
	d := e.view(id)
	if d.HandledBy == nil || *d.HandledBy != "it@acme.example" {
		t.Fatalf("incident = %+v", d)
	}
}

func TestARaisedSystemAlertThatDidNotArriveIsSentAgain(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	id := e.raise(false, alert(1, health.High))[0]
	e.flush()
	e.net.failTelegram(500)
	if err := e.svc.HealthSink().Raise(e.ctx(), id, alert(1, health.Critical)); err != nil {
		t.Fatal(err)
	}
	e.flush()
	wantState(t, e.delivery(id), health.SendFailed)
	e.net.failTelegram(200)
	e.resend(id)
	e.flush()
	wantState(t, e.delivery(id), health.SendDelivered)
}

func TestSystemTriggerHoldsMediumByDefault(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	id := e.raise(false, alert(1, health.Medium))[0]
	e.flush()
	wantState(t, e.delivery(id), health.SendWithheld)
	if n := len(e.messages(tgHost)); n != 0 {
		t.Fatalf("%d messages", n)
	}
	if _, err := e.svc.SaveTriggers(e.ctx(), "admin@acme.example", []notify.Trigger{{ID: "system", On: true, Min: notify.Medium}}, nil); err != nil {
		t.Fatal(err)
	}
	e.resend(id)
	e.flush()
	wantState(t, e.delivery(id), health.SendDelivered)
}

func TestSystemProblemsAreListedByLevelFromTheCatalogue(t *testing.T) {
	e := newEnv(t)
	v, err := e.svc.Channels(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, x := range health.Catalogue() {
		if x.Alert {
			want += len(x.Levels)
		}
	}
	if len(v.SystemProblems) != want || v.SystemProblems[0].Level != notify.Critical {
		t.Fatalf("problems = %d, want %d, first %+v", len(v.SystemProblems), want, v.SystemProblems[0])
	}
}

func TestReportTopIncidentsLeaveOutVedettesOwnProblems(t *testing.T) {
	e := newEnv(t)
	e.raise(false, alert(1, health.Critical))
	if _, _, err := e.svc.OpenIncident(e.ctx(), notify.IncidentInput{Kind: notify.IncidentTrap, Source: "192.0.2.7", Target: "trap", Title: "Decoy touched",
		Severity: notify.High, Link: "/logs"}); err != nil {
		t.Fatal(err)
	}
	now := e.clock.Now()
	p, err := e.svc.IncidentsIn(e.ctx(), now.Add(-time.Hour), now.Add(time.Hour), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Top) != 1 || p.Top[0].Kind != notify.IncidentTrap || len(p.Groups) != 1 {
		t.Fatalf("top = %+v, groups = %+v", p.Top, p.Groups)
	}
}

func failing(e *env) []health.Problem {
	e.t.Helper()
	got, known, err := e.svc.HealthChecks()[0].Run(context.Background())
	if err != nil || !known {
		e.t.Fatalf("check: %v %v", known, err)
	}
	return got
}

func TestAFailingChannelIsToldThroughAnother(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	e.slack(notify.Low)
	e.net.failTelegram(500)
	e.raise(false, alert(1, health.High))
	e.flush()
	if got := failing(e); len(got) != 0 {
		t.Fatalf("one failed message is no failing channel: %+v", got)
	}
	e.clock.Add(time.Minute)
	e.raise(false, alert(2, health.High))
	e.flush()
	got := failing(e)
	if len(got) != 1 || got[0].ObjectID != "telegram" || got[0].Code != "channel.failing" {
		t.Fatalf("problems = %+v", got)
	}
	slack, tg := len(e.messages("hooks.slack.com")), len(e.messages(tgHost))
	a := health.Alert{EpisodeID: "ep-ch", Code: "channel.failing", ObjectID: "telegram", Object: "Telegram", Level: health.High, Title: "An alert channel is failing"}
	id := e.raise(false, a)[0]
	e.flush()
	if len(e.messages("hooks.slack.com")) != slack+1 || len(e.messages(tgHost)) != tg {
		t.Fatal("the failing channel's alert must go through the other one only")
	}
	wantState(t, e.delivery(id), health.SendDelivered)

	e.net.failTelegram(200)
	e.clock.Add(time.Minute)
	if res, err := e.svc.TestChannel(e.ctx(), "admin@acme.example", channel.Telegram); err != nil || !res.OK {
		t.Fatalf("test: %+v %v", res, err)
	}
	if got := failing(e); len(got) != 0 {
		t.Fatalf("a passed test ends it: %+v", got)
	}
}

func TestARefusedSignInFailsTheChannelAtOnceAndOffEndsIt(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	e.net.failTelegram(401)
	e.raise(false, alert(1, health.High))
	e.flush()
	if got := failing(e); len(got) != 1 {
		t.Fatalf("problems = %+v", got)
	}
	e.save(channel.Telegram, notify.ChannelInput{Enabled: false, Fields: map[string]string{"chat_id": "-1002145678901"}, MinSeverity: notify.Low})
	if got := failing(e); len(got) != 0 {
		t.Fatalf("a channel that is off is not failing: %+v", got)
	}
	why, err := e.svc.HealthChecks()[0].Ended(e.ctx(), "channel.failing", "telegram")
	if err != nil || why != health.EndTurnedOff {
		t.Fatalf("ended = %q %v", why, err)
	}
}

func TestSendDirectUsesTheSettingsKeptInMemory(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	e.flush()
	a := health.Alert{EpisodeID: "ep-db", Code: "storage.failing", Level: health.Critical, Title: "Vedette cannot save data", Link: "/settings"}
	if err := e.db.Close(); err != nil {
		t.Fatal(err)
	}
	sink := e.svc.HealthSink()
	for range 3 {
		if err := sink.SendDirect(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.messages(tgHost); len(got) != 1 || !strings.Contains(got[0], "Vedette cannot save data") {
		t.Fatalf("messages = %v", got)
	}
	e.net.failTelegram(500)
	e.clock.Add(7 * time.Hour)
	if err := sink.SendDirect(context.Background(), a); err == nil {
		t.Fatal("no channel took it: an error is expected")
	}
}

func TestSendDirectSaysWhenNoChannelHasTheAlertYet(t *testing.T) {
	e := newEnv(t)
	e.telegram(notify.Low)
	e.flush()
	a := health.Alert{EpisodeID: "ep-db", Code: "storage.failing", Level: health.Critical, Title: "Vedette cannot save data", Link: "/settings"}
	e.net.failTelegram(500)
	sink := e.svc.HealthSink()
	for call := range 2 { // the second comes while the send waits to be tried again
		if err := sink.SendDirect(context.Background(), a); err == nil {
			t.Fatalf("call %d: nil, but no channel has the alert", call+1)
		}
	}
}

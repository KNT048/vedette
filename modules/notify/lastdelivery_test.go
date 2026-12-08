package notify_test

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/notify/channel"
)

// Each channel carries its newest send (the first row of it in History, ordered at DESC, rowid DESC) on GET /notify/channels and in
// the answer of PUT /notify/channels/{type}, however many messages the other channels sent since; nil for a channel that never sent.
// A failed send is ok false; a delayed one (it is sent again by itself) is delayed true.
func TestChannelsCarryTheirLastDelivery(t *testing.T) {
	e := newEnv(t)
	base := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	ts := func(d time.Duration) string { return base.Add(d).Format("2006-01-02T15:04:05.000Z") }
	send := func(tx *sql.Tx, id string, ch channel.Type, at string, ok, delayed int) error {
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO notify_send (id, kind, ref_id, channel, "to", at, ok, delayed, what, link, message) VALUES (?, 'incident', 'ref', ?, 'to', ?, ?, ?, 'a title', '/incidents', '{}')`,
			id, string(ch), at, ok, delayed)
		return err
	}
	e.write(func(tx *sql.Tx) error {
		for i := range 600 { // more than History lists: the email send below is not on its first page
			if err := send(tx, fmt.Sprintf("tg-%d", i), channel.Telegram, ts(time.Duration(i)*time.Minute), 1, 0); err != nil {
				return err
			}
		}
		if err := send(tx, "em-old", channel.Email, ts(-2*time.Hour), 1, 0); err != nil {
			return err
		}
		return send(tx, "em-new", channel.Email, ts(-time.Hour), 1, 0) // the newest email send, written before the telegram ones in time
	})
	last := func() map[channel.Type]*notify.Delivery {
		t.Helper()
		v, err := e.svc.Channels(e.ctx())
		if err != nil {
			t.Fatal(err)
		}
		out := map[channel.Type]*notify.Delivery{}
		for _, c := range v.Channels {
			out[c.Type] = c.LastDelivery
		}
		return out
	}
	got := last()
	if d := got[channel.Email]; d == nil || *d != (notify.Delivery{At: ts(-time.Hour), OK: true}) {
		t.Fatalf("email = %+v, want its newest send", d)
	}
	if d := got[channel.Telegram]; d == nil || d.At != ts(599*time.Minute) || !d.OK {
		t.Fatalf("telegram = %+v", d)
	}
	if got[channel.Slack] != nil || got[channel.Webhook] != nil {
		t.Fatalf("a channel that never sent has a last delivery: slack %+v, webhook %+v", got[channel.Slack], got[channel.Webhook])
	}

	// Two sends at the same time: the one written last is the newest, as History lists it. It failed.
	e.write(func(tx *sql.Tx) error {
		if err := send(tx, "em-ok", channel.Email, ts(0), 1, 0); err != nil {
			return err
		}
		return send(tx, "em-fail", channel.Email, ts(0), 0, 0)
	})
	if d := last()[channel.Email]; d == nil || *d != (notify.Delivery{At: ts(0), OK: false}) {
		t.Fatalf("email after a failed send = %+v", d)
	}

	// A delayed send; the answer of a save carries it too.
	e.write(func(tx *sql.Tx) error { return send(tx, "tg-delayed", channel.Telegram, ts(time.Hour*24), 0, 1) })
	want := notify.Delivery{At: ts(24 * time.Hour), Delayed: true}
	if d := last()[channel.Telegram]; d == nil || *d != want {
		t.Fatalf("telegram after a delayed send = %+v", d)
	}
	c, err := e.svc.SaveChannel(e.ctx(), "admin@acme.example", channel.Telegram, notify.ChannelInput{Enabled: true,
		Fields: map[string]string{"chat_id": "-1002145678901"}, Secret: tgToken, MinSeverity: notify.High})
	if err != nil {
		t.Fatal(err)
	}
	if c.LastDelivery == nil || *c.LastDelivery != want {
		t.Fatalf("the saved channel's last delivery = %+v, want %+v", c.LastDelivery, want)
	}
}

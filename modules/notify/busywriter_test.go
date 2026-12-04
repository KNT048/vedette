package notify_test

import (
	"context"
	"database/sql"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/notify"
)

// holdWriter keeps the single writer busy until the returned function is called; it returns once the writer is taken.
func (e *env) holdWriter() (release func()) {
	e.t.Helper()
	held, rel, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_ = e.db.Write(context.Background(), func(*sql.Tx) error {
			close(held)
			<-rel
			return nil
		})
	}()
	<-held
	return func() { close(rel); <-done }
}

// A rise into an exploited layer is stored by findings with its event, and no later pass of findings raises it again. When another
// write holds the writer for longer than the handler may wait, the rise must still become a notice once the writer is free: the event
// stays in the log and notify's reader is handed it again. Time is the bubble's.
func TestAnUrgencyRiseIsToldWhenTheWriterWasBusyPastTheHandlersDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		live := &liveFindings{}
		live.at("f-1", 2, qnap)
		dir := &hookFindings{liveFindings: live, on: "f-1"}
		e := newEnv(t, func(c *notify.Config) { c.Findings = dir })
		e.telegram(notify.Low)
		e.plain()
		sub := e.svc.Subscriber()
		sub.Timeout = 50 * time.Millisecond
		e.bus.Subscribe(sub)
		released := make(chan func(), 1)
		dir.hook = func() { released <- e.holdWriter() } // the writer is taken while the handler reads the finding
		if err := e.bus.Bus.Publish(e.ctx(), events.Event{Name: notify.EventUrgencyRaised, Data: rise("f-1", 4, 2, e.clock.Now())}); err != nil {
			t.Fatal(err)
		}
		release := <-released
		synctest.Wait() // the handler's write gave up at its deadline; the reader waits to try again
		if n := e.count(`SELECT count(*) FROM notify_notice_finding WHERE finding_id = 'f-1'`); n != 0 {
			t.Fatalf("a notice was written while the writer was held: %d", n)
		}
		release()
		e.bus.idle()
		if n := e.count(`SELECT count(*) FROM notify_notice_finding WHERE finding_id = 'f-1' AND layer = 2`); n != 1 {
			t.Fatalf("notices of the rise of f-1 to layer 2: %d, want 1 (the rise was stored but never told)", n)
		}
	})
}

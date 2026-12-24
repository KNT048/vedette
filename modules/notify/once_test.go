package notify_test

import (
	"testing"

	"github.com/knt048/vedette/modules/notify"
)

// A caller that names its notice says one thing: saying it again, before or after the message left, sends nothing more. One
// that reached no channel is taken again.
func TestANamedNoticeIsSentOnce(t *testing.T) {
	e := newEnv(t)
	e.incident("held-release-1", notify.High) // no channel yet
	e.telegram(notify.Low)
	e.incident("held-release-1", notify.High)
	e.incident("held-release-1", notify.High) // while it waits in the queue
	e.flush()
	for range 3 {
		e.incident("held-release-1", notify.High)
		e.flush()
	}
	if got := e.messages(tgHost); len(got) != 1 {
		t.Fatalf("messages = %d, want 1: %v", len(got), got)
	}
}

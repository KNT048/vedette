package notify_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/notify"
)

// A step that only a waiting message named is not told once that message is dropped: the one that replaces it names it.
func TestAReplacedWaitingMessageHandsItsStepsToTheReplacement(t *testing.T) {
	for _, resolved := range []bool{false, true} {
		for _, wait := range []string{"quiet", "retry"} {
			for _, rises := range [][]string{{"critical"}, {"high", "critical"}} {
				t.Run(fmt.Sprint("resolved ", resolved, " ", wait, " rises ", len(rises)), func(t *testing.T) {
					e := newEnv(t)
					e.svc.Subscribe(e.bus)
					e.telegram(notify.Low)
					e.defaultTriggers()
					seen, rev := 0, 1
					if resolved {
						e.story(rev, "high", e.step("old", "account_added", "high", "added an old account")).publish()
						e.told(&seen)
						e.handle(e.access().ID, notify.StatusResolved)
						e.clock.Add(time.Hour)
					}
					if wait == "quiet" {
						e.quietNow()
					} else {
						e.net.status = map[string]int{"api.telegram.org": 429}
					}
					first := "high"
					if len(rises) == 2 {
						first = "medium"
					}
					steps := []map[string]any{e.step("backup", "backup_deleted", first, "deleted the backups")}
					publish := func(level string) {
						rev++
						e.story(rev, level, steps...).publish()
						e.flush()
						e.clock.Add(time.Second)
					}
					publish(first)
					for _, level := range rises {
						for i := range 7 {
							steps = append(steps, e.step(fmt.Sprint(level, i), "settings_changed", level, fmt.Sprint(level, " change ", i)))
						}
						publish(level)
					}
					e.net.status = nil
					seen = len(e.net.to("api.telegram.org"))
					e.clock.Add(9 * time.Hour)
					got := e.told(&seen)
					wantMessages(t, got, 1, "deleted the backups")
					if strings.Contains(got[0], "old account") {
						t.Fatalf("what was handled is told again:\n%s", textOf(got[0]))
					}
				})
			}
		}
	}
}

// What a message that went out has named stays told when a later one replaces a waiting one.
func TestWhatWentOutIsNotToldAgainByAReplacement(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	e.slack(notify.Low)
	e.defaultTriggers()
	e.story(1, "high", e.step("old", "account_added", "high", "added an old account")).publish()
	e.flush()
	e.handle(e.access().ID, notify.StatusResolved)
	e.clock.Add(time.Hour)
	seen := 0
	e.told(&seen)
	e.net.status = map[string]int{"hooks.slack.com": 429} // only one channel waits
	backup := e.step("backup", "backup_deleted", "high", "deleted the backups")
	e.story(2, "high", backup).publish()
	wantMessages(t, e.told(&seen), 1, "deleted the backups")
	e.clock.Add(time.Second)
	e.story(3, "critical", backup, e.step("c", "settings_changed", "critical", "changed the DNS server")).publish()
	got := e.told(&seen)
	wantMessages(t, got, 1, "changed the DNS server")
	if strings.Contains(got[0], "deleted the backups") {
		t.Fatalf("told twice:\n%s", textOf(got[0]))
	}
}

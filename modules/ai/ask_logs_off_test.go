package ai_test

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/server/servertest"
	"github.com/knt048/vedette/modules/ai/provider"
)

const switchLogsOff = `{"tier":"med","monthly_budget":1000000,"redact_pii":true,"logs_ai":false}`

// With the switch off, nothing an earlier turn read from the logs goes to a model: neither the answer and table of the turn that read
// them nor of a later turn that answered from them.
func TestWithTheSwitchOffAFollowUpSendsNothingReadFromTheLogs(t *testing.T) {
	a := readsTheLogs(t)
	a.fake.play(turn{text: "Twelve devices run Linux."})
	conv := a.askIn("operator", "", "How many devices run Linux?", 200, "")["conversation_id"].(string)
	a.fake.play(turn{calls: []provider.ToolCall{readFirewall}}, turn{text: "backup-svc signed in from 198.51.100.23."})
	a.askIn("operator", conv, "Who signed in from outside?", 200, "")
	a.fake.play(turn{text: "The second one was session 123456789."})
	a.askIn("operator", conv, "And the second one?", 200, "")

	a.want("PUT", "/ai/config", "admin", switchLogsOff, 200, "")
	a.fake.play(turn{text: "I cannot say."})
	n := len(a.fake.askRequests())
	a.askIn("operator", conv, "Which was it?", 200, "")
	sent := a.fake.askRequests()[n].Messages[0].Text
	for _, gone := range []string{"backup-svc", "198.51.100.23", "evil.example", "123456789", "Table the box showed", "kind=log_lines"} {
		if strings.Contains(sent, gone) {
			t.Errorf("sent %q: %s", gone, sent)
		}
	}
	for _, kept := range []string{"Who signed in from outside?", "And the second one?", "Twelve devices run Linux.", "reading log lines is switched off"} {
		if !strings.Contains(sent, kept) {
			t.Errorf("not sent %q: %s", kept, sent)
		}
	}
}

// The notice says the AI reads log lines, so it shows only while it really can, and waits until then.
func TestTheNoticeShowsOnlyWhileTheAICanReadLogLines(t *testing.T) {
	a := readsTheLogs(t)
	gate := servertest.NewGate()
	a.modules = gate
	a.svc = a.newService()
	a.h = a.handler(gate)
	a.run(t, `INSERT OR REPLACE INTO ai_setting (key, value, updated_at, updated_by) VALUES ('logs_notice', '{"open":true}', '2026-11-10T03:00:00.000Z', 'system')`)
	notice := func(what string, want bool) {
		t.Helper()
		if got := a.want("GET", "/ai/config", "admin", "", 200, "")["logs_ai_notice"]; got != want {
			t.Errorf("%s: notice %v, want %v", what, got, want)
		}
	}
	notice("a model not tested yet", true)
	a.logBox.Why = "No log source sends lines yet."
	notice("no source", false)
	a.logBox.Why = ""
	gate.Set("logs", false)
	notice("the Logs module off", false)
	gate.Set("logs", true)
	if err := a.svc.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	notice("a model that passed its test", true)
	a.run(t, `UPDATE ai_log_run SET result = '{"caught":1,"attacks":5,"ordinary":4}' WHERE kind = 'test'`)
	notice("a model that failed its test", false)
	a.run(t, `DELETE FROM ai_log_run`)
	notice("it can read again", true)
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{}), 200, "")
	notice("no model for the watch", false)
}

func (a *api) run(t *testing.T, q string) {
	t.Helper()
	if err := a.exec(q); err != nil {
		t.Fatal(err)
	}
}

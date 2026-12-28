package ai_test

import (
	"strings"
	"testing"
)

func TestTheTestOfAModelIsReadByViewersAndAskedForByAdministrators(t *testing.T) {
	t.Parallel()
	a := newAPI(t)
	if got := a.want("GET", "/ai/logs/test", "viewer", "", 200, "")["profiles"].(map[string]any); len(got) != 0 {
		t.Fatalf("no model: %v", got)
	}
	id := a.addProfile(cloudBody("Claude", keyA))["id"].(string)
	one := func() map[string]any {
		t.Helper()
		return a.want("GET", "/ai/logs/test", "viewer", "", 200, "")["profiles"].(map[string]any)[id].(map[string]any)
	}
	if got := one(); got["state"] != "not_run" || got["at"] != nil || got["text"] != "Not tested yet." || got["caught"] != 0.0 {
		t.Fatalf("%v", got)
	}
	a.want("POST", "/ai/logs/test/"+id, "operator", "", 403, "")
	a.want("POST", "/ai/logs/test/prof-nothing", "admin", "", 404, "not_found")
	asked := len(a.fake.reqsSent())
	if got := a.want("POST", "/ai/logs/test/"+id, "admin", "", 200, ""); got["state"] != "running" {
		t.Fatalf("%v", got)
	}
	a.want("POST", "/ai/logs/test/"+id, "admin", "", 200, "") // asked twice is one test
	var waiting int
	if err := a.db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM ai_log_run WHERE kind = 'test' AND state = 'waiting' AND asked_by = 'admin@acme.example'`).Scan(&waiting); err != nil || waiting != 1 {
		t.Fatalf("%d tests wait, %v", waiting, err)
	}
	if got := one(); got["state"] != "running" || len(a.fake.reqsSent()) != asked {
		t.Fatalf("%v: the request only queues", got)
	}
	if rows := strings.Join(a.auditRows(), "\n"); !strings.Contains(rows, "ai.test Claude test of the model for the log watch") {
		t.Errorf("audit: %s", rows)
	}
	// a model of neither job is not tested
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"ask-my-data": {id, ""}}), 200, "")
	a.want("POST", "/ai/logs/test/"+id, "admin", "", 409, "ai_unavailable")
	// with the skill of the watch off, a model that also checks is tested as the check
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"log-digest": {id, ""}}), 200, "")
	a.want("PUT", "/ai/skills/log-digest", "admin", `{"enabled":false}`, 200, "")
	m := a.want("POST", "/ai/logs/test/"+id, "admin", "", 409, "ai_unavailable")
	if !strings.Contains(m["error"].(map[string]any)["message"].(string), "AI watch") {
		t.Errorf("%v", m)
	}
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"log-digest": {id, ""}, "log-investigate": {id, ""}}), 200, "")
	a.want("POST", "/ai/logs/test/"+id, "admin", "", 200, "")
}

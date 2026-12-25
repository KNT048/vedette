package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/notify"
)

// An incident of what one person did reaches the parts of the box that name incident kinds.
func TestAnAccessIncidentIsCountedNamedAndKeptFromTheAI(t *testing.T) {
	s := newStack(t)
	s.enableNotify()
	s.setModule("logs", true)
	if code, b := s.do("POST", "/logs/sources", "admin", `{"kind":"fortigate","name":"fw-edge","sender_ip":"192.168.10.1","proto":"udp","port":514}`); code >= 300 {
		t.Fatalf("source: %d %v", code, b)
	}
	now := store.FormatTS(s.d.Clock())
	if err := s.publish(t.Context(), events.Event{Name: notify.EventLogStory, Data: map[string]any{"story": "st-1", "rev": 1, "kind": "actor", "level": "high",
		"title": "admin added an account on fw-edge", "what": "An account was added.", "action": "Change the password of admin.", "link": "/logs", "first": now, "last": now,
		"steps": []map[string]any{{"key": "k", "at": now, "n": 1, "type": "account_added", "level": "high", "text": "admin added Summer2026!"}}}}); err != nil {
		t.Fatal(err)
	}
	d, _, err := aiAskArea(s.d)(t.Context(), ai.AreaIncidents)
	if err != nil || len(d.Rows) != 1 {
		t.Fatalf("incidents: %+v %v", d, err)
	}
	if all := fmt.Sprint(d.Rows); !strings.Contains(all, "admin added an account") || strings.Contains(all, "Summer2026") || strings.Contains(all, "password") || strings.Contains(all, "was added") {
		t.Errorf("the AI reads the title only: %s", all)
	}
	code, ov := s.do("GET", "/detection/overview", "viewer", "")
	if code != 200 || at(ov, "kinds", 1, "kind") != "access" || at(ov, "kinds", 1, "incidents") != float64(1) {
		t.Fatalf("overview: %d %v", code, at(ov, "kinds"))
	}
	if at(ov, "watchers", 1, "id") != "logs" || at(ov, "watchers", 1, "detections_7d") != float64(1) {
		t.Errorf("logs watcher %v", at(ov, "watchers", 1))
	}
	if got := reportKind("access"); got != "Sign-ins and changes" {
		t.Errorf("report words %q", got)
	}
}

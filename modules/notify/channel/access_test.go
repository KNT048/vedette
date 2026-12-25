package channel

import (
	"fmt"
	"strings"
	"testing"
)

// A message of an access incident reads on a phone on every channel: title, what happened a line each, what to do, link.
func TestAccessMessageReadsOnEveryChannel(t *testing.T) {
	m := Message{ID: "in-1", Kind: "incident", IncidentKind: "access", Severity: "critical", Title: "admin took over fw-edge from 203.0.113.7",
		What: "Was this you or your IT provider? Answer on the incident page.", Action: "Change the password of admin.\nCheck what was changed.",
		Link: "https://box.example/incidents/in-1", More: 4}
	for i := range 6 {
		m.Items = append(m.Items, fmt.Sprintf("14:0%d admin did step %d %s", i, i, strings.Repeat("x", 130)))
	}
	for _, ch := range []Type{Telegram, Slack, Zalo, ZaloPersonal, Email, Webhook} {
		t.Run(string(ch), func(t *testing.T) {
			subject, text, err := Preview(ch, m)
			if err != nil {
				t.Fatal(err)
			}
			text = subject + "\n" + text
			for _, w := range []string{"took over", "Was this you", "admin did step 0", "admin did step 5", "Change the password", "4 more", "/incidents/in-1"} {
				if !strings.Contains(text, w) {
					t.Fatalf("%q is not there:\n%s", w, text)
				}
			}
			if ch != Webhook && (strings.Index(text, "step 5") > strings.Index(text, "Change the password") || strings.Index(text, "took over") > strings.Index(text, "step 0")) {
				t.Fatalf("title, steps, what to do:\n%s", text)
			}
		})
	}
}

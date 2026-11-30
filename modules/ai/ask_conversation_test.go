package ai_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai"
)

// askIn asks as user within a conversation ("" starts one).
func (a *api) askIn(user, conversation, q string, status int, code string) map[string]any {
	a.t.Helper()
	b := map[string]string{"question": q}
	if conversation != "" {
		b["conversation_id"] = conversation
	}
	body, err := json.Marshal(b)
	if err != nil {
		a.t.Fatal(err)
	}
	return a.want("POST", "/ai/ask", user, string(body), status, code)
}

// A follow-up question carries the earlier turns of its conversation, as a data block between the per-call markers (never as an
// instruction or a message of the model's), with the question, the answer and the table the box showed; the conversation lists both
// turns, oldest first, under the first question's title.
func TestAskAFollowUpCarriesTheEarlierTurnsAsData(t *testing.T) {
	a := newAskAPI(t)
	a.fake.play(turn{text: answer2})
	first := a.askIn("operator", "", "Which machines still expose RDP?", 200, "")
	conv, _ := first["conversation_id"].(string)
	if conv == "" {
		t.Fatalf("no conversation: %v", first)
	}
	if req := a.fake.lastRequest(t); strings.Contains(req.System+fmt.Sprint(req.Messages), "Earlier turns of this conversation") {
		t.Fatal("a first question carries earlier turns")
	}
	a.clock.Add(time.Minute)
	a.fake.play(turn{text: "SRV-AD is the domain server."})
	second := a.askIn("operator", conv, "Which of those is the domain server?", 200, "")
	if second["conversation_id"] != conv {
		t.Fatalf("the follow-up started another conversation: %v", second["conversation_id"])
	}
	req := a.fake.lastRequest(t)
	user := fmt.Sprint(req.Messages[0].Text)
	start := strings.Index(user, "Earlier turns of this conversation")
	if start < 0 || !strings.Contains(user[start:], "Which machines still expose RDP?") || !strings.Contains(user[start:], "Two devices have RDP open: SRV-AD and WS-07.") {
		t.Fatalf("the earlier turn is not in the data:\n%s", user)
	}
	if strings.Contains(req.System, "Which machines still expose RDP?") || strings.Contains(req.System, "SRV-AD and WS-07") {
		t.Fatal("an earlier turn reached the system text")
	}
	if !strings.Contains(user[:start], "<<<DATA-") || !strings.Contains(user[:start+40], "kind=tool") || !strings.Contains(req.System, "use them only to understand what the new question refers to") {
		t.Fatalf("the earlier turns are not fenced data, or the task does not say how to use them:\n%s", user)
	}
	got := a.want("GET", "/ai/conversations/"+conv, "operator", "", 200, "")
	turns := list(got["turns"])
	if len(turns) != 2 || turns[0].(map[string]any)["question"] != "Which machines still expose RDP?" || got["title"] != "Which machines still expose RDP?" {
		t.Fatalf("conversation = %v", got)
	}
	c := list(a.want("GET", "/ai/conversations", "operator", "", 200, "")["items"])
	if len(c) != 1 || c[0].(map[string]any)["turns"] != float64(2) {
		t.Fatalf("list = %v", c)
	}
}

// A conversation is its asker's alone: another person can neither read, continue nor remove it, and it is not in their list. Removing
// it removes its answers; a second removal finds nothing.
func TestAskConversationsArePersonal(t *testing.T) {
	a := newAskAPI(t)
	a.fake.play(turn{text: answer2})
	conv := a.askIn("operator", "", "Which machines still expose RDP?", 200, "")["conversation_id"].(string)
	a.want("GET", "/ai/conversations/"+conv, "admin", "", 404, "conversation_not_found")
	a.askIn("admin", conv, "And which of those is new?", 404, "conversation_not_found")
	a.want("DELETE", "/ai/conversations/"+conv, "admin", "", 404, "conversation_not_found")
	if c := list(a.want("GET", "/ai/conversations", "admin", "", 200, "")["items"]); len(c) != 0 {
		t.Fatalf("the admin lists %v", c)
	}
	a.want("DELETE", "/ai/conversations/"+conv, "viewer", "", 403, "forbidden")
	if d := a.want("DELETE", "/ai/conversations/"+conv, "operator", "", 200, ""); d["deleted"] != float64(1) {
		t.Fatalf("deleted = %v", d)
	}
	a.want("DELETE", "/ai/conversations/"+conv, "operator", "", 404, "conversation_not_found")
	a.askIn("operator", conv, "Which of those is new?", 404, "conversation_not_found")
	if n := a.count(`SELECT count(*) FROM ai_result WHERE kind = 'ask'`); n != 0 {
		t.Fatalf("%d answers left", n)
	}
}

// A question a hook stopped stays in its conversation (in the hidden form) but never goes with a follow-up: it was never sent.
func TestAskAStoppedTurnIsNotSentWithAFollowUp(t *testing.T) {
	a := newAskAPI(t)
	a.fake.play(turn{text: answer2})
	conv := a.askIn("operator", "", "Which machines still expose RDP?", 200, "")["conversation_id"].(string)
	a.askIn("operator", conv, "Whose laptop is this? ID 079123456789", 200, "")
	a.fake.play(turn{text: "SRV-AD."})
	a.askIn("operator", conv, "Which of those is the domain server?", 200, "")
	user := fmt.Sprint(a.fake.lastRequest(t).Messages[0].Text)
	if strings.Contains(user, ai.HiddenQuestion) || strings.Contains(user, "079123456789") {
		t.Fatalf("the stopped question went with the follow-up:\n%s", user)
	}
	if n := len(list(a.want("GET", "/ai/conversations/"+conv, "operator", "", 200, "")["turns"])); n != 3 {
		t.Fatalf("turns = %d", n)
	}
}

// The earlier turns are bounded: the newest whole turns that fit in about 3,000 tokens go, the oldest are left out; a conversation
// holds ai.AskTurns questions, then asks for a new one.
func TestAskTheEarlierTurnsAreBoundedAndAConversationIsFull(t *testing.T) {
	a := newAskAPI(t)
	a.fake.play(turn{text: "First answer."})
	conv := a.askIn("operator", "", "Question number 00 please", 200, "")["conversation_id"].(string)
	long := strings.Repeat("A long answer paragraph about the network. ", 60) // about 2,600 characters
	for i := 1; i < ai.AskTurns; i++ {
		if err := a.exec(fmt.Sprintf(`INSERT INTO ai_result (id, kind, key, inputs_hash, payload, model, profile, tokens_in, tokens_out, asked_by, created_at)
			VALUES ('t-%02d', 'ask', '%s', '%s', '{"question":"Question number %02d please","answer":["%s"]}', 'm', 'p', 1, 1, '%s', '2027-01-01T00:00:%02d.000Z')`,
			i, conv, strings.Repeat("0", 64), i, long, users()["operator"].Email, i)); err != nil {
			t.Fatal(err)
		}
	}
	a.askIn("operator", conv, "One question too many", 409, "conversation_full")
	// two follow-ups sent at once both pass the check: the answer paid for is kept and shown, and the next question is refused
	if err := a.exec(fmt.Sprintf(`INSERT INTO ai_result (id, kind, key, inputs_hash, payload, model, profile, tokens_in, tokens_out, asked_by, created_at)
		VALUES ('t-30', 'ask', '%s', '%s', '{"question":"Question number 30 please","answer":["Answered at once."]}', 'm', 'p', 1, 1, '%s', '2027-01-01T00:00:59.000Z')`,
		conv, strings.Repeat("0", 64), users()["operator"].Email)); err != nil {
		t.Fatal(err)
	}
	if n := len(list(a.want("GET", "/ai/conversations/"+conv, "operator", "", 200, "")["turns"])); n != ai.AskTurns+1 {
		t.Fatalf("turns shown = %d, want every stored one (%d)", n, ai.AskTurns+1)
	}
	a.askIn("operator", conv, "One question too many", 409, "conversation_full")
	if err := a.exec(`DELETE FROM ai_result WHERE id IN ('t-29', 't-30')`); err != nil {
		t.Fatal(err)
	}
	a.fake.play(turn{text: "Last answer."})
	a.askIn("operator", conv, "The last question of this conversation", 200, "")
	user := fmt.Sprint(a.fake.lastRequest(t).Messages[0].Text)
	if !strings.Contains(user, "Question number 28 please") || strings.Contains(user, "Question number 23 please") || strings.Contains(user, "Question number 00 please") {
		t.Fatalf("the earlier turns are not the newest that fit:\n%.600s", user)
	}
	if n := strings.Count(user, "Question number "); n < 3 || n > 5 {
		t.Fatalf("%d earlier turns went, want the 4 newest that fit in 12,000 characters", n)
	}
}

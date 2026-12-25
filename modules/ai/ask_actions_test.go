package ai_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

func incidentsArea(_ context.Context, area string) (ai.AreaData, bool, error) {
	if area != ai.AreaIncidents {
		return ai.AreaData{}, false, nil
	}
	return ai.AreaData{What: "incidents", Columns: []string{"Incident", "Status"}, Rows: []ai.AskRow{{Href: "/incidents/i-open", Cells: []string{"Port scan", "new"}}, {Href: "/incidents/i-done", Cells: []string{"Old one", "resolved"}}}}, true, nil
}

// oneIncident reads one incident out of incidentsArea, as the box reads it by its id.
func oneIncident(ctx context.Context, id string) (ai.AreaData, bool, error) {
	d, _, err := incidentsArea(ctx, ai.AreaIncidents)
	for _, r := range d.Rows {
		if r.Href == "/incidents/"+id {
			d.Rows = []ai.AskRow{r}
			return d, true, err
		}
	}
	return ai.AreaData{}, false, err
}

// S-AI-6: an action line is a suggestion: the box keeps what exists and can be done now, names it itself, and changes nothing.
func TestAskActionsAreOnlySuggestedAndNamedByTheBox(t *testing.T) {
	a := incidentAPI(t, incidentsArea, oneIncident)
	assets := []ai.AssetRow{{ID: "a-1", Name: "PC-1", IP: "10.0.0.1", Approved: true}, {ID: "a-new", Name: "Phone", IP: "10.0.0.2"}, {ID: "a-box", Name: "Vedette", IP: "10.0.0.3", IsBox: true}, {ID: "a-ign", Name: "TV", IP: "10.0.0.4", Ignored: true}}
	a.data.setAssets(assets...)
	for _, c := range []struct{ line, want string }{
		{"Action: check_device a-1", "[map[href:/devices/a-1 id:a-1 kind:check_device name:PC-1]]"},
		{"- **Action:** approve_device a-new.", "[map[href:/devices/a-new id:a-new kind:approve_device name:Phone]]"},
		{"Action: resolve_incident i-open", "[map[href:/incidents/i-open id:i-open kind:resolve_incident name:Port scan]]"},
		{"Action: approve_device a-1", "[]"}, // approved already
		{"Action: check_device a-box", "[]"},
		{"Action: check_device a-ign", "[]"},
		{"Action: check_device a-none", "[]"},
		{"Action: resolve_incident i-done", "[]"},
		{"Action: delete_device a-1", "[]"},
		{"Action: handle_finding f-none", "[]"},
	} {
		a.fake.play(turn{text: "Do this next.\n\n" + c.line})
		got := a.ask("What now, please?", 200, "")
		if s := fmt.Sprint(got["actions"]); s != c.want {
			t.Errorf("%s: actions = %s, want %s", c.line, s, c.want)
		}
		if s := fmt.Sprint(got["answer"]); s != "[Do this next.]" {
			t.Errorf("%s: answer = %s", c.line, s)
		}
	}
	// at most three, each once; the memory line may stand above them
	a.want("PUT", "/ai/memory/settings", "admin", `{"suggest_enabled":true}`, 200, "")
	a.fake.play(turn{calls: []provider.ToolCall{call("search_assets", `{}`)}}, turn{text: "Done.\n\nRemember: PC-1 makes the backups.\nAction: check_device a-1\nAction: check_device a-1\nAction: check_device a-new\nAction: approve_device a-new\nAction: resolve_incident i-open"})
	got := a.ask("What now, please?", 200, "")
	if len(list(got["actions"])) != 3 || fmt.Sprint(got["answer"]) != "[Done.]" || got["memories_suggested"] != float64(1) {
		t.Errorf("got = %v", got)
	}
	turns := list(a.want("GET", "/ai/conversations/"+got["conversation_id"].(string), "operator", "", 200, "")["turns"])
	if fmt.Sprint(turns[0].(map[string]any)["actions"]) != fmt.Sprint(got["actions"]) {
		t.Errorf("stored = %v", turns[0])
	}
}

// A block names the one device it is for by the box's own name; an id the box does not hold names none.
func TestAskCommandsNameTheirDevice(t *testing.T) {
	for id, want := range map[string]string{"a-srvad": "map[id:a-srvad name:SRV-AD]", "a-none": "<nil>", "": "<nil>"} {
		a := newAskAPI(t)
		a.fake.play(turn{calls: []provider.ToolCall{commandsCall("Run this.", block([]string{safeLine}, map[string]any{"device_id": id}))}})
		if got := fmt.Sprint(commandsOf(a.ask("Limit RDP please", 200, ""))[0]["device"]); got != want {
			t.Errorf("%q: device = %s, want %s", id, got, want)
		}
	}
}

// S-AI-6: the list the assistant reads is cut to the newest incidents; an incident past the cut can still be closed.
func TestAskResolvesAnIncidentTheListNoLongerHolds(t *testing.T) {
	a := incidentAPI(t, func(context.Context, string) (ai.AreaData, bool, error) {
		return ai.AreaData{What: "incidents", Columns: []string{"Incident", "Status"}}, true, nil
	}, oneIncident)
	for line, want := range map[string]string{
		"Action: resolve_incident i-open": "[map[href:/incidents/i-open id:i-open kind:resolve_incident name:Port scan]]",
		"Action: resolve_incident i-done": "[]",
		"Action: resolve_incident i-none": "[]",
	} {
		a.fake.play(turn{text: "Do this next.\n\n" + line})
		if s := fmt.Sprint(a.ask("What now, please?", 200, "")["actions"]); s != want {
			t.Errorf("%s: actions = %s, want %s", line, s, want)
		}
	}
}

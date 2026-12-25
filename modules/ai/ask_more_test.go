package ai_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

// areaAPI is newAskAPI with an area door.
func areaAPI(t *testing.T, area func(context.Context, string) (ai.AreaData, bool, error)) *api {
	t.Helper()
	a := newAskAPI(t)
	a.askArea = area
	return newAPIOver(a.env)
}

// incidentAPI is areaAPI with the door to one incident.
func incidentAPI(t *testing.T, area, incident func(context.Context, string) (ai.AreaData, bool, error)) *api {
	t.Helper()
	a := newAskAPI(t)
	a.askArea, a.askIncident = area, incident
	return newAPIOver(a.env)
}

// S-AI-5: read_box gives the model and the table the same rows, filtered by text; an exploited CVE carries how many devices here have it, those first.
func TestAskReadBox(t *testing.T) {
	a := areaAPI(t, func(_ context.Context, area string) (ai.AreaData, bool, error) {
		switch area {
		case ai.AreaExploited:
			return ai.AreaData{What: "vulnerabilities", Columns: []string{"CVE", "Vendor"}, Rows: []ai.AskRow{{Href: "/cve/CVE-2099-0001", Cells: []string{"CVE-2099-0001", "Acme"}}, {Href: "/cve/CVE-2022-27593", Cells: []string{"CVE-2022-27593", "QNAP"}}}}, true, nil
		case ai.AreaIncidents:
			return ai.AreaData{What: "incidents", Columns: []string{"Incident", "Severity"}, Rows: []ai.AskRow{{Href: "/incidents/i-1", Cells: []string{"Port scan from NAS", "high"}}, {Href: "/incidents/i-2", Cells: []string{"New device", "low"}}}}, true, nil
		}
		return ai.AreaData{}, false, nil
	})
	a.fake.play(turn{calls: []provider.ToolCall{call("read_box", `{"area":"incidents","text":"nas scan"}`), call("read_box", `{"area":"exploited"}`), call("read_box", `{"area":"honeypot"}`), call("read_box", `{"area":"users"}`)}}, turn{text: "Done."})
	got := a.ask("What is going on here?", 200, "")
	r := toolResults(a.fake.askRequests()[1])
	if !strings.Contains(r[0].Content, "Port scan from NAS") || strings.Contains(r[0].Content, "New device") || !strings.Contains(r[0].Content, `"total":1`) {
		t.Errorf("incidents = %s", r[0].Content)
	}
	if !strings.Contains(r[0].Content, `"id":"i-1"`) { // what "Action: resolve_incident <id>" needs
		t.Errorf("no id: %s", r[0].Content)
	}
	if i, j := strings.Index(r[1].Content, "CVE-2022-27593"), strings.Index(r[1].Content, "CVE-2099-0001"); i < 0 || j < i || !strings.Contains(r[1].Content, "1 of all 2 match a device here") {
		t.Errorf("exploited = %s", r[1].Content)
	}
	if !r[2].IsError || !strings.Contains(r[2].Content, "turned off") || !r[3].IsError {
		t.Errorf("off = %+v, unknown = %+v", r[2], r[3])
	}
	if tb, _ := got["table"].(map[string]any); fmt.Sprint(tb["columns"]) != "[CVE Vendor Devices here]" {
		t.Errorf("table = %v", tb)
	}
}

// The counts go with every question as data, without a name a hook could stop.
func TestAskCarriesTheCountsOfTheBox(t *testing.T) {
	a := newAskAPI(t)
	a.fake.play(turn{text: "Fine."})
	a.ask("How are we doing?", 200, "")
	req := a.fake.askRequests()[0]
	if m := req.Messages[0].Text; !strings.Contains(m, "4 devices (") || !strings.Contains(m, "open finding") || strings.Contains(m, "SRV-AD") {
		t.Errorf("message = %s", m)
	}
	if strings.Contains(req.System, "4 devices") {
		t.Error("the counts are in the instructions")
	}
}

func TestAskAbout(t *testing.T) {
	a := newAskAPI(t)
	body := func(kind, id string) string {
		return fmt.Sprintf(`{"question":"How do I secure this?","about":{"kind":%q,"id":%q}}`, kind, id)
	}
	a.fake.play(turn{text: "Fine."})
	a.want("POST", "/ai/ask", "operator", body("device", "a-srvad"), 200, "")
	reqs := a.fake.askRequests()
	if m := reqs[len(reqs)-1].Messages[0].Text; !strings.Contains(m, "the device with id a-srvad") || !strings.Contains(m, "Windows Server 2016") {
		t.Errorf("message = %s", m)
	}
	a.want("POST", "/ai/ask", "operator", body("device", "a-none"), 404, "not_found")
	a.want("POST", "/ai/ask", "operator", body("incident", "i-1"), 404, "not_found") // no incidents here
	a.want("POST", "/ai/ask", "operator", body("user", "u-1"), 400, "")
	// facts a rule of the company stops are left out, the id alone goes
	a.want("POST", "/ai/hooks", "admin", hookJSON("No 2016", "before_ai", "keywords", "Server 2016", "block", "Not that."), 200, "")
	a.fake.play(turn{text: "Fine."})
	a.want("POST", "/ai/ask", "operator", body("device", "a-srvad"), 200, "")
	reqs = a.fake.askRequests()
	if m := reqs[len(reqs)-1].Messages[0].Text; !strings.Contains(m, "the device with id a-srvad") || strings.Contains(m, "Server 2016") {
		t.Errorf("message = %s", m)
	}
}

// The progress of a question is its asker's, names each step with the box's line on it, and is gone when the question ends.
func TestAskProgress(t *testing.T) {
	a := newAskAPI(t)
	step := 0
	var during, other int
	var seen map[string]any
	a.fake.mu.Lock()
	a.fake.script = func(context.Context, ai.Profile, provider.Request) (provider.Response, error) {
		if step++; step == 1 {
			return provider.Response{ToolCalls: []provider.ToolCall{call("search_assets", `{"port":3389}`)}, Stop: provider.StopToolUse}, nil
		}
		during, seen, _ = a.do("GET", "/ai/ask/progress/page-0001", "operator", "") //nolint:contextcheck // a test helper that reads with the test's own context
		other, _, _ = a.do("GET", "/ai/ask/progress/page-0001", "admin", "")        //nolint:contextcheck // a test helper that reads with the test's own context
		return provider.Response{Text: "One."}, nil
	}
	a.fake.mu.Unlock()
	a.want("POST", "/ai/ask", "operator", `{"question":"Which machines still expose RDP?","progress_id":"page-0001"}`, 200, "")
	if during != 200 || seen["writing"] != true || !strings.Contains(fmt.Sprint(seen["steps"]), "tool:search_assets") || strings.Contains(fmt.Sprint(seen["steps"]), "SRV-AD") {
		t.Errorf("progress = %d %v", during, seen)
	}
	if other != 404 {
		t.Errorf("another person read it: %d", other)
	}
	a.want("GET", "/ai/ask/progress/page-0001", "operator", "", 404, "not_found")
	a.want("GET", "/ai/ask/progress/page-0001", "viewer", "", 403, "forbidden")
}

func TestAskSuggestionsFollowTheBox(t *testing.T) {
	a := newAskAPI(t)
	keys := func() string {
		out := ""
		for _, i := range list(a.want("GET", "/ai/ask/suggestions", "operator", "", 200, "")["items"]) {
			m := i.(map[string]any)
			out += m["key"].(string) + ":" + m["device"].(string) + " "
		}
		return out
	}
	if got := keys(); got != "fix_first: limit_rdp:SRV-AD limit_smb:SRV-AD " {
		t.Errorf("suggestions = %q", got)
	}
	a.data.setAssets()
	a.data.mu.Lock()
	a.data.findings = nil
	a.data.mu.Unlock()
	if got := keys(); got == "" { // kept a minute
		t.Error("the suggestions were read again at once")
	}
	a.clock.Add(time.Minute)
	if got := keys(); got != "" {
		t.Errorf("an empty box suggests %q", got)
	}
	if n := len(a.fake.askRequests()); n != 0 {
		t.Errorf("suggestions asked the AI %d times", n)
	}
}

// A list a model writes as markdown stays a list; bold marks go.
func TestAskKeepsListLines(t *testing.T) {
	a := newAskAPI(t)
	a.fake.play(turn{text: "Two things.\n\n- **SRV-AD**: patch it\n- NAS: update it\n\nThen rescan."})
	if got := fmt.Sprint(a.ask("What should I do?", 200, "")["answer"]); got != "[Two things. • SRV-AD: patch it • NAS: update it Then rescan.]" {
		t.Errorf("answer = %s", got)
	}
}

// S-AI-5: a question asked from an incident's page carries that incident, whether or not the list still holds it.
func TestAskAboutAnIncidentReadsItByItsID(t *testing.T) {
	a := incidentAPI(t, func(context.Context, string) (ai.AreaData, bool, error) {
		return ai.AreaData{What: "incidents", Columns: []string{"Incident", "Status"}}, true, nil
	}, oneIncident)
	a.fake.play(turn{text: "Fine."})
	a.want("POST", "/ai/ask", "operator", `{"question":"What is this?","about":{"kind":"incident","id":"i-open"}}`, 200, "")
	reqs := a.fake.askRequests()
	if m := reqs[len(reqs)-1].Messages[0].Text; !strings.Contains(m, "the incident with id i-open") || !strings.Contains(m, "Port scan") {
		t.Errorf("message = %s", m)
	}
	a.want("POST", "/ai/ask", "operator", `{"question":"What is this?","about":{"kind":"incident","id":"i-none"}}`, 404, "not_found")
}

// S-AI-5: a row can name more than it shows (the devices of an incident past the tenth); text finds it, and the text is not sent.
func TestAskReadBoxSearchesWhatARowDoesNotShow(t *testing.T) {
	a := areaAPI(t, func(context.Context, string) (ai.AreaData, bool, error) {
		return ai.AreaData{What: "incidents", Columns: []string{"Incident", "Devices"}, Rows: []ai.AskRow{
			{Href: "/incidents/i-1", Cells: []string{"Known-bad address", "37 devices: pc-01 and 36 more"}, Find: "pc-01 pc-37"},
			{Href: "/incidents/i-2", Cells: []string{"Port scan", "nas-01"}},
		}}, true, nil
	})
	a.fake.play(turn{calls: []provider.ToolCall{call("read_box", `{"area":"incidents","text":"pc-37"}`)}}, turn{text: "Done."})
	got := a.ask("Which incidents is PC 37 in?", 200, "")
	r := toolResults(a.fake.askRequests()[1])[0].Content
	if !strings.Contains(r, `"total":1`) || !strings.Contains(r, "Known-bad address") || strings.Contains(r, "pc-37") {
		t.Errorf("result = %s", r)
	}
	if s := fmt.Sprint(got["table"]); strings.Contains(s, "pc-37") {
		t.Errorf("table = %s", s)
	}
}

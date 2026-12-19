package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/response"
)

// responsePlanner is response.Planner over ai.Service.RunJob for the job response-plan (S-RESP-1). The model gets the finding, the
// device and the list of catalog actions it may propose, and answers with a JSON object of steps. It has no tool: it cannot read or change
// anything. What it names is checked by response (savePlan) before anything is stored; this adapter only moves text.
type responsePlanner struct {
	svc   *ai.Service
	cases caseSource   // the brief of the CVE; a zero source = the CVE id only
	log   *slog.Logger // nil = a failed activity row is not logged (tests)
}

func (p responsePlanner) Available(context.Context) bool { return p.svc.Available(ai.JobResponsePlan) }

const planSchema = `{"type":"object","properties":{"steps":{"type":"array","items":{"type":"object","properties":{` +
	`"kind":{"type":"string","enum":["contain","check","patch"]},"title":{"type":"string"},"detail":{"type":"string"},` +
	`"action_id":{"type":"string"},"params":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"value":{"type":"string"}},"required":["name","value"],"additionalProperties":false}},` +
	`"confidence":{"type":"number","minimum":0,"maximum":1},"evidence":{"type":"array","items":{"type":"string"},"maxItems":3}},` +
	`"required":["kind","title","detail","action_id","params","confidence","evidence"],"additionalProperties":false}}},"required":["steps"],"additionalProperties":false}`

const planTask = `Write a short response plan for one finding: a device that the box matched to a known vulnerability; the finding line of the device block says why it matters now (call it exploited only when it says attackers use it). Use only the facts in the data blocks. ` +
	`Give 2 to 5 steps, each with a kind: "contain" (limit exposure now), "check" (look for signs of compromise) or "patch" (fix it). ` +
	`A "contain" step may propose ONE action from the list of actions below: put its id in "action_id" and the values of its parameters in "params" as name and value pairs, using only the parameter names listed for it. ` +
	`Propose an action only when it clearly fits this device. For every other step set "action_id" to an empty string and "params" to an empty list. ` +
	`For a step that proposes an action, set "confidence" to how sure you are that it is right for this device, from 0 to 1, and put in "evidence" the ids of up to 3 reads from the list of reads below that show it fits; ` +
	`cite a read only for an action whose connection it went through, and never an id that is not in that list. For every other step set "confidence" to 0 and "evidence" to an empty list. ` +
	`You cannot run anything: a person reads the plan and decides. Never invent addresses, ids, versions or links that are not in the data. Reply with one JSON object only.`

type draftWire struct {
	Steps []struct {
		Kind     string `json:"kind"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
		ActionID string `json:"action_id"`
		Params   []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"params"`
		Confidence float64  `json:"confidence"`
		Evidence   []string `json:"evidence"`
	} `json:"steps"`
}

func parsePlan(text string) (response.PlanDraft, error) {
	var w draftWire
	dec := json.NewDecoder(bytes.NewReader([]byte(strings.TrimSpace(text))))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil || dec.More() || len(w.Steps) == 0 {
		return response.PlanDraft{}, ai.ErrBadOutput
	}
	var d response.PlanDraft
	for _, s := range w.Steps {
		x := response.DraftStep{Kind: s.Kind, Title: s.Title, Detail: s.Detail, ActionID: s.ActionID, Confidence: s.Confidence, Evidence: s.Evidence}
		for _, q := range s.Params {
			x.Params = append(x.Params, response.DraftParam{Name: q.Name, Value: q.Value})
		}
		d.Steps = append(d.Steps, x)
	}
	return d, nil
}

func (p responsePlanner) Plan(ctx context.Context, a response.PlanAsk) (response.PlanDraft, error) {
	t := a.Target
	var cat strings.Builder
	var conns []string
	for _, ac := range a.Actions {
		fmt.Fprintf(&cat, "- id %q: %s. %s Risk %s, %s.", ac.ID, ac.Name, ac.Description, ac.Risk, map[bool]string{true: "can be undone", false: "cannot be undone"}[ac.Reversible])
		if ac.ConnectionID != "" {
			fmt.Fprintf(&cat, " Runs through the connection %q.", ac.ConnectionID)
			if !slices.Contains(conns, ac.ConnectionID) {
				conns = append(conns, ac.ConnectionID)
			}
		}
		if len(ac.Params) == 0 {
			cat.WriteString(" No parameters.\n")
			continue
		}
		cat.WriteString(" Parameters:")
		for _, q := range ac.Params {
			fmt.Fprintf(&cat, " %s (%s)", q.Name, q.Label)
		}
		cat.WriteString("\n")
	}
	if cat.Len() == 0 {
		cat.WriteString("(none: propose no action)\n")
	}
	dev := fmt.Sprintf("Device: %s, IP %s, kind %s\nFinding: %s\n", t.AssetName, t.AssetIP, t.AssetKind, t.CVE)
	if t.Urgency != "" {
		dev += "Urgency: " + aiUrgencyText(t.Urgency) + "\n"
	}
	reads := p.readsOf(ctx, conns)
	var d response.PlanDraft
	ready := p.svc.Ready(ai.JobResponsePlan)
	res, err := p.svc.RunJob(ctx, ai.JobSpec{
		Job: ai.JobResponsePlan, Actor: "system", Task: planTask, Ask: []ai.AskQuery{{Asked: planAsked(a)}}, // asked only for a finding with no plan: a plan kept before was lost
		Question: "Write the response plan for this finding.",
		// The catalog is data, not Task: the before-AI hooks look at every data block, and they do not look at Task.
		Data: []ai.DataBlock{ai.Untrusted(ai.SourceFeed, "CVE brief "+t.CVE, p.factsOf(ctx, t.CVE)), ai.Untrusted(ai.SourceDevice, "the device of the finding", dev),
			ai.Untrusted(ai.SourceCustomer, "actions you may propose", cat.String()), ai.Untrusted(ai.SourceBox, "reads the box made in the last 24 hours", reads)},
		// a plan with its steps and actions is about 1,500 tokens; the rest is room for what the model thinks first
		Schema: &provider.Schema{Name: "response_plan", JSON: json.RawMessage(planSchema)}, MaxTokens: 6000,
		Summary: "Response plan for " + t.CVE,
		Check: func(text string) error {
			var perr error
			d, perr = parsePlan(text)
			return perr
		},
	})
	if err != nil {
		return response.PlanDraft{}, planError(err, ready)
	}
	d.Model, d.Profile = res.Model, res.Profile
	return d, nil
}

// planAsked is the plan's question in the ai module's ledger: the finding, and as its input the CVE, the device and the actions offered
// (a plan is asked once for them; a new device, CVE or action set is a new input).
func planAsked(a response.PlanAsk) ai.Asked {
	ids := make([]string, 0, len(a.Actions))
	for _, x := range a.Actions {
		ids = append(ids, x.ID)
	}
	slices.Sort(ids)
	return ai.Asked{Kind: ai.AskResponsePlan, Item: a.Target.FindingID, Print: strings.Join(append([]string{"rp1", a.Target.CVE, a.Target.AssetID}, ids...), "\x1f")}
}

var _ response.PlanLedger = responsePlanner{}

func (p responsePlanner) PlanState(ctx context.Context, a response.PlanAsk) (bool, time.Time, error) {
	q := ai.AskQuery{Asked: planAsked(a)} // the plan job asks only for a finding with no plan (a deleted one is asked once more)
	got, err := p.svc.AskStates(ctx, []ai.AskQuery{q})
	if err != nil {
		return false, time.Time{}, err
	}
	st := got[q.Asked]
	return st.Due, st.Until, nil
}

func (p responsePlanner) PlanKept(ctx context.Context, a response.PlanAsk) error {
	return p.svc.AskDone(ctx, []ai.Asked{planAsked(a)})
}

func (p responsePlanner) PlanDiscarded(ctx context.Context, a response.PlanAsk) error {
	return p.svc.AskDiscard(ctx, []ai.Asked{planAsked(a)})
}

// readsOf lists, as text, the reads the box made in the last 24 hours through the connections of the offered actions: the only
// ids the model may cite as evidence. Each line is the box's own record (ai.ReadRecord), not text a device or the model wrote. A failed
// lookup lists none: the plan is made without them.
func (p responsePlanner) readsOf(ctx context.Context, conns []string) string {
	l, err := p.svc.RecentReads(ctx, conns)
	if err != nil || len(l) == 0 {
		return "(none: cite no read)\n"
	}
	var b strings.Builder
	for _, r := range l {
		fmt.Fprintf(&b, "- id %q, through the connection %q: %s\n", r.ID, r.ConnectionID, r.Summary)
	}
	return b.String()
}

// Proposed writes the activity row that links the plan to what the box sent to response for it. A failed write is logged:
// the proposals and requests themselves are in the response log already.
func (p responsePlanner) Proposed(ctx context.Context, t response.PlanTarget, sent []response.SentProposal) {
	var links []ai.ActivityLink
	var out strings.Builder
	for _, s := range sent {
		links = append(links, ai.ActivityLink{Kind: "proposal", ID: s.ProposalID})
		if s.RequestID != "" {
			links = append(links, ai.ActivityLink{Kind: "action", ID: s.RequestID})
		}
		fmt.Fprintf(&out, "%s %s %s %s\n", s.ProposalID, s.ActionID, s.Outcome, s.RequestID)
	}
	n := len(sent)
	summary := fmt.Sprintf("Sent %d AI-generated proposal%s of the response plan for %s to Response (no AI call)", n, map[bool]string{true: "", false: "s"}[n == 1], t.CVE)
	if err := p.svc.RecordProposals(ctx, ai.ProposalRecord{Summary: summary, Input: t.FindingID + " " + t.CVE, Output: out.String(), Links: links}); err != nil && p.log != nil {
		p.log.WarnContext(ctx, "ai: could not record the proposals of a plan", "finding", t.FindingID, "error", err)
	}
}

// aiConfigRead is response's Evidence.ConfigRead: the ai module's record of a read, with the connection it went through. The summary is
// the box's own line; a read relates to an action only through that connection, so Relates stays empty.
func aiConfigRead(svc *ai.Service) func(ctx context.Context, id string) (response.EvidenceRef, bool, error) {
	return func(ctx context.Context, id string) (response.EvidenceRef, bool, error) {
		r, ok, err := svc.ConfigRead(ctx, id)
		if err != nil || !ok {
			return response.EvidenceRef{}, false, err
		}
		return response.EvidenceRef{ID: r.ID, Summary: r.Summary, Connection: r.ConnectionID}, true, nil
	}
}

// planError sorts a failure of RunJob. The AI is unavailable (the run stops) when no profile can run the job (ready != nil) or this
// month's AI budget is spent (budget_reached), the runaway fuse of the ai module tripped (rate_limited), or background AI jobs are paused by the hourly limit (ai_paused). Anything else (ai_cut_off, ai_bad_format, blocked_by_hook, provider_error, unreachable, ai_timeout) is about this finding
// only: the caller backs the finding off and goes on.
func planError(err, ready error) error {
	ae, ok := apierr.As(err)
	if ok && (ready != nil || ae.Code == "budget_reached" || ae.Code == "rate_limited" || ae.Code == "ai_paused") { // rate_limited: also the job held after its provider refused
		return fmt.Errorf("%w: %s", response.ErrPlanUnavailable, ae.Message)
	}
	if ok && (ae.Code == "repeat_limit" || ae.Code == "run_limit" || ae.Code == "already_asked") { // a safety limit of the ai module stopped this finding's plan: say which
		return planRefused{err: err, why: ae.Message}
	}
	return err
}

// planRefused is a plan a safety limit of the ai module stopped (the same input too many times today, a run past its limit): the
// response module shows its sentence on the finding instead of "the AI call failed".
type planRefused struct {
	err error
	why string
}

func (p planRefused) Error() string      { return p.err.Error() }
func (p planRefused) Unwrap() error      { return p.err }
func (p planRefused) PlanReason() string { return p.why }

// factsOf is the brief of a CVE as text, the one the finding's page and the assistant read; a lookup that fails or finds nothing gives the
// id alone (the plan is then thinner, not refused).
func (p responsePlanner) factsOf(ctx context.Context, cve string) string {
	if p.cases.feeds != nil {
		if b, ok, err := p.cases.feeds.Brief(ctx, cve); err == nil && ok {
			c := findingCase{Brief: b, Known: true}
			return c.briefFeedText(c.Links())
		}
	}
	return "CVE: " + cve + "\n"
}

// responseCritical lists the open critical findings that call for action now (urgency under attack to critical on an edge device:
// findings.Announced) with their device and the CVE's facts, for the plan job. A critical finding with no sign of exploitation is an
// update to plan, not a response. A device a person ignored gets no plan (Views leaves its findings out; the device read checks again).
type responseCritical struct {
	fnd *findings.Service
	inv findings.Inventory
}

func (r responseCritical) list(ctx context.Context) ([]response.PlanTarget, error) {
	all, err := r.fnd.Views(ctx, findings.ViewFilter{OpenOnly: true})
	if err != nil {
		return nil, err
	}
	var open []findings.View
	var ids []string
	for _, v := range all {
		if v.Severity != nil && findings.SeverityBand(*v.Severity) == "critical" && findings.Announced(v.Finding) {
			open = append(open, v)
			ids = append(ids, v.Finding.AssetID)
		}
	}
	if len(open) == 0 {
		return nil, nil
	}
	assets, err := r.inv.Assets(ctx, ids)
	if err != nil {
		return nil, err
	}
	var out []response.PlanTarget
	for _, v := range open {
		f := v.Finding
		a, ok := assets[f.AssetID]
		if !ok || a.Ignored {
			continue
		}
		name := a.IP
		if n := aiVal(a.Name, 64); n != "" && a.Name != a.ID { // the name every page shows (inventory.Names: the name in Vedette first), as the AI gets text
			name = n
		}
		t := response.PlanTarget{FindingID: f.ID, CVE: f.CVE, AssetID: f.AssetID, AssetName: name, AssetIP: a.IP, AssetKind: a.Kind, Urgency: findings.LayerCode(f.Urgency)}
		if a.IP == "—" { // unknown address
			t.AssetIP = ""
		}
		out = append(out, t)
	}
	return out, nil
}

package ai

import (
	"context"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/api/apijson"
	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/server"
)

// AIHandlers implements the operations of the ai module built so far: profiles, keys, assignments, the shared token
// settings (S-AI-1), explaining a CVE, usage and runs (S-AI-2, S-AI-4, S-AI-6). Embed it in the composite handler of cmd/vedette. The role of each route comes from the route table, so
// nothing here checks roles.
//
// ogen generates a separate struct per operation for the same schema, so answers are built from the domain types (their JSON
// names are the wire names) and decoded into the generated ones; request bodies go the other way.
//
//nolint:revive // the name is distinct on purpose: cmd/vedette embeds every module's handler struct and two fields named Handlers would not compile
type AIHandlers struct{ svc *Service }

// NewAIHandlers returns the handlers of the module.
func NewAIHandlers(svc *Service) *AIHandlers { return &AIHandlers{svc: svc} }

// convert re-reads v, through its JSON form, as T.
func convert[T any](v any) (*T, error) {
	out, err := apijson.Into[T](v)
	if err != nil {
		return nil, fmt.Errorf("ai: %w", err)
	}
	return out, nil
}

// actor is the signed-in user's email; the route table guarantees a principal on these routes.
func actor(ctx context.Context) (string, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return "", apierr.Unauthenticated()
	}
	return p.Email, nil
}

// AiGetAiConfig implements GET /ai/config (viewer).
func (h *AIHandlers) AiGetAiConfig(ctx context.Context) (*oas.AiGetAiConfigOK, error) {
	// When the saved settings could not be loaded, the default tier and cap are not the saved ones: say so instead of showing them.
	if h.svc.Degraded() != "" {
		return nil, h.svc.errDegraded()
	}
	return convert[oas.AiGetAiConfigOK](h.svc.Config(ctx))
}

// AiPutAiConfig implements PUT /ai/config (admin).
func (h *AIHandlers) AiPutAiConfig(ctx context.Context, req *oas.AiPutAiConfigReq) (*oas.AiPutAiConfigOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in := Settings{Tier: Tier(req.Tier), RedactPII: req.RedactPii}
	if n, ok := req.MonthlyBudget.Get(); ok { // null: unlimited (0)
		if n < MinMonthlyBudget {
			return nil, mapErr(perr("invalid_cap", "The monthly AI budget must be a whole number of tokens of at least 1, or unlimited."))
		}
		in.MonthlyBudget = n
	}
	cur := h.svc.snap.Load().cfg // the automatic reading's settings stay as saved unless the request names them
	in.AutoReadOff, in.DailyReads, in.ResearchMode, in.ResearchShare = cur.AutoReadOff, cur.DailyReads, cur.ResearchMode, cur.ResearchShare
	in.ResearchOldWeb, in.LogsAIOff = cur.ResearchOldWeb, cur.LogsAIOff
	if v, ok := req.LogsAi.Get(); ok {
		in.LogsAIOff = !v
	}
	in.RunLimit, in.RepeatLimit, in.HourlyLimit, in.ConversationLimit = cur.RunLimit, cur.RepeatLimit, cur.HourlyLimit, cur.ConversationLimit // absent: unchanged; null: off
	for _, l := range []struct {
		v   oas.OptNilInt
		dst *int
	}{{req.RunLimit, &in.RunLimit}, {req.RepeatLimit, &in.RepeatLimit}, {req.HourlyLimit, &in.HourlyLimit}, {req.ConversationLimit, &in.ConversationLimit}} {
		if !l.v.Set {
			continue
		}
		if n, ok := l.v.Get(); ok {
			if n < 1 {
				return nil, mapErr(perr("invalid_limit", "A safety limit must be a whole number of at least 1, or off."))
			}
			*l.dst = n
		} else {
			*l.dst = 0
		}
	}
	if v, ok := req.AutoRead.Get(); ok {
		in.AutoReadOff = !v
	}
	if v, ok := req.DailyReads.Get(); ok {
		if v < 1 {
			return nil, mapErr(perr("invalid_daily_reads", "The automatic reads a day must be a whole number from 1 to %d.", MaxDailyReads))
		}
		in.DailyReads = v
	}
	if v, ok := req.ResearchMode.Get(); ok {
		in.ResearchMode = string(v)
	}
	if v, ok := req.ResearchOldBoxOnly.Get(); ok {
		in.ResearchOldWeb = !v
	}
	if v, ok := req.ResearchShare.Get(); ok {
		if v < 1 {
			return nil, mapErr(perr("invalid_research_share", "The research share must be a whole percent from 1 to %d.", maxResearchShare))
		}
		in.ResearchShare = v
	}
	v, err := h.svc.SetConfig(ctx, who, in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPutAiConfigOK](v)
}

// AiGetAiProfiles implements GET /ai/profiles (viewer).
func (h *AIHandlers) AiGetAiProfiles(ctx context.Context) (*oas.AiGetAiProfilesOK, error) {
	return convert[oas.AiGetAiProfilesOK](struct {
		Items []ProfileView `json:"items"`
	}{h.svc.ProfilesWithHealth(ctx)})
}

// AiPostAiProfiles implements POST /ai/profiles (admin).
func (h *AIHandlers) AiPostAiProfiles(ctx context.Context, req *oas.AiPostAiProfilesReq) (*oas.AiPostAiProfilesOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[ProfileInput](req)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.AddProfile(ctx, who, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiProfilesOK](v)
}

// AiPutAiProfilesID implements PUT /ai/profiles/{id} (admin).
func (h *AIHandlers) AiPutAiProfilesID(ctx context.Context, req *oas.AiPutAiProfilesIDReq, params oas.AiPutAiProfilesIDParams) (*oas.AiPutAiProfilesIDOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[ProfileInput](req)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.EditProfile(ctx, who, params.ID, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPutAiProfilesIDOK](v)
}

// AiDeleteAiProfilesID implements DELETE /ai/profiles/{id} (admin).
func (h *AIHandlers) AiDeleteAiProfilesID(ctx context.Context, params oas.AiDeleteAiProfilesIDParams) (*oas.AiDeleteAiProfilesIDOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	cleared, err := h.svc.DeleteProfile(ctx, who, params.ID)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiDeleteAiProfilesIDOK](struct {
		ClearedJobs []Job `json:"cleared_jobs"`
	}{cleared})
}

// AiPostAiPauseResume implements POST /ai/pause/resume (admin): background jobs paused by the hourly limit run again.
func (h *AIHandlers) AiPostAiPauseResume(ctx context.Context) (*oas.AiPostAiPauseResumeOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.svc.ResumeBackground(ctx, who); err != nil {
		return nil, err
	}
	return &oas.AiPostAiPauseResumeOK{Resumed: true}, nil
}

// AiPostAiProfilesTest implements POST /ai/profiles/test (admin).
func (h *AIHandlers) AiPostAiProfilesTest(ctx context.Context, req *oas.AiPostAiProfilesTestReq) (*oas.AiPostAiProfilesTestOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[ProfileInput](req)
	if err != nil {
		return nil, err
	}
	res, err := h.svc.TestProfile(ctx, who, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiProfilesTestOK](res)
}

// AiPostAiProfilesModels implements POST /ai/profiles/models (admin).
func (h *AIHandlers) AiPostAiProfilesModels(ctx context.Context, req *oas.AiPostAiProfilesModelsReq) (*oas.AiPostAiProfilesModelsOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[ProfileInput](req)
	if err != nil {
		return nil, err
	}
	ids, err := h.svc.ListModels(ctx, who, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiProfilesModelsOK](struct {
		Models []string `json:"models"`
	}{ids})
}

// AiGetAiAssignments implements GET /ai/assignments (viewer).
func (h *AIHandlers) AiGetAiAssignments(context.Context) (*oas.AiGetAiAssignmentsOK, error) {
	return convert[oas.AiGetAiAssignmentsOK](h.svc.Assignments())
}

// AiPutAiAssignments implements PUT /ai/assignments (admin).
func (h *AIHandlers) AiPutAiAssignments(ctx context.Context, req *oas.AiPutAiAssignmentsReq) (*oas.AiPutAiAssignmentsOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[AssignmentsView](req)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.SetAssignments(ctx, who, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPutAiAssignmentsOK](v)
}

// AiGetAiAssignmentsSuggestion implements GET /ai/assignments/suggestion (viewer).
func (h *AIHandlers) AiGetAiAssignmentsSuggestion(_ context.Context, params oas.AiGetAiAssignmentsSuggestionParams) (*oas.AiGetAiAssignmentsSuggestionOK, error) {
	return convert[oas.AiGetAiAssignmentsSuggestionOK](h.svc.Suggestion(params.InternalOnly == oas.AiGetAiAssignmentsSuggestionInternalOnlyTrue))
}

// AiPostAiCveIDExplain implements POST /ai/cve/{id}/explain (operator).
func (h *AIHandlers) AiPostAiCveIDExplain(ctx context.Context, params oas.AiPostAiCveIDExplainParams) (*oas.AiPostAiCveIDExplainOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.ExplainCVE(ctx, who, params.ID)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiCveIDExplainOK](v)
}

// AiGetAiCveIDCached implements GET /ai/cve/{id}/cached (viewer): what was generated before, with no AI call.
func (h *AIHandlers) AiGetAiCveIDCached(ctx context.Context, params oas.AiGetAiCveIDCachedParams) (*oas.AiGetAiCveIDCachedOK, error) {
	ex, err := h.svc.CachedCVE(ctx, params.ID)
	if err != nil {
		return nil, err
	}
	nw, err := h.svc.CachedNews(ctx, params.ID)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiCveIDCachedOK](struct {
		Explain *ExplainResult `json:"explain"`
		News    *NewsResult    `json:"news"`
	}{ex, nw})
}

// AiPostAiCveIDNews implements POST /ai/cve/{id}/news (operator): the box fetches the public sources, the AI summarises them.
func (h *AIHandlers) AiPostAiCveIDNews(ctx context.Context, params oas.AiPostAiCveIDNewsParams) (*oas.AiPostAiCveIDNewsOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.NewsCVE(ctx, who, params.ID)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiCveIDNewsOK](v)
}

// AiGetAiUsage implements GET /ai/usage (viewer).
func (h *AIHandlers) AiGetAiUsage(ctx context.Context) (*oas.AiGetAiUsageOK, error) {
	v, err := h.svc.Usage(ctx)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiUsageOK](v)
}

// AiGetAiRuns implements GET /ai/runs (viewer).
func (h *AIHandlers) AiGetAiRuns(ctx context.Context) (*oas.AiGetAiRunsOK, error) {
	runs, err := h.svc.Runs(ctx)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiRunsOK](struct {
		Items []RunView `json:"items"`
	}{runs})
}

// AiGetAiActivity implements GET /ai/activity (operator).
func (h *AIHandlers) AiGetAiActivity(ctx context.Context, params oas.AiGetAiActivityParams) (*oas.AiGetAiActivityOK, error) {
	f := ActivityFilter{Job: params.Job.Or("")}
	if r, ok := params.Result.Get(); ok {
		f.Result = ActivityResult(r)
	}
	f.From, f.To = params.From.Or(time.Time{}), params.To.Or(time.Time{})
	page, err := h.svc.ListActivity(ctx, f)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiActivityOK](page)
}

// AiGetAiActivityVerify implements GET /ai/activity/verify (operator).
func (h *AIHandlers) AiGetAiActivityVerify(ctx context.Context) (*oas.AiGetAiActivityVerifyOK, error) {
	res, err := h.svc.VerifyActivity(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"ok": res.OK, "count": res.Count, "broken_at": nil, "entry_id": nil}
	if !res.OK {
		out["broken_at"] = res.BrokenAt
		if res.EntryID != "" {
			out["entry_id"] = res.EntryID
		}
	}
	return convert[oas.AiGetAiActivityVerifyOK](out)
}

// AiGetAiActivitySettings implements GET /ai/activity/settings (admin).
func (h *AIHandlers) AiGetAiActivitySettings(ctx context.Context) (*oas.AiGetAiActivitySettingsOK, error) {
	days, err := h.svc.RetentionDays(ctx)
	if err != nil {
		return nil, err
	}
	return &oas.AiGetAiActivitySettingsOK{RetentionDays: days}, nil
}

// AiPutAiActivitySettings implements PUT /ai/activity/settings (admin).
func (h *AIHandlers) AiPutAiActivitySettings(ctx context.Context, req *oas.AiPutAiActivitySettingsReq) (*oas.AiPutAiActivitySettingsOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	days, err := h.svc.SetRetention(ctx, who, req.RetentionDays)
	if err != nil {
		return nil, mapErr(err)
	}
	return &oas.AiPutAiActivitySettingsOK{RetentionDays: days}, nil
}

// AiGetAiRules implements GET /ai/rules (admin).
func (h *AIHandlers) AiGetAiRules(context.Context) (*oas.AiGetAiRulesOK, error) {
	return convert[oas.AiGetAiRulesOK](h.svc.RulesView())
}

// AiPostAiRules implements POST /ai/rules (admin).
func (h *AIHandlers) AiPostAiRules(ctx context.Context, req *oas.AiPostAiRulesReq) (*oas.AiPostAiRulesOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[RuleInput](req)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.AddRule(ctx, who, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiRulesOK](v)
}

// AiPutAiRulesID implements PUT /ai/rules/{id} (admin).
func (h *AIHandlers) AiPutAiRulesID(ctx context.Context, req *oas.AiPutAiRulesIDReq, params oas.AiPutAiRulesIDParams) (*oas.AiPutAiRulesIDOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[RuleInput](req)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.EditRule(ctx, who, params.ID, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPutAiRulesIDOK](v)
}

// AiDeleteAiRulesID implements DELETE /ai/rules/{id} (admin).
func (h *AIHandlers) AiDeleteAiRulesID(ctx context.Context, params oas.AiDeleteAiRulesIDParams) error {
	who, err := actor(ctx)
	if err != nil {
		return err
	}
	return h.svc.DeleteRule(ctx, who, params.ID)
}

// AiGetAiHooks implements GET /ai/hooks (admin).
func (h *AIHandlers) AiGetAiHooks(context.Context) (*oas.AiGetAiHooksOK, error) {
	return convert[oas.AiGetAiHooksOK](h.svc.HooksView())
}

// AiPostAiHooks implements POST /ai/hooks (admin).
func (h *AIHandlers) AiPostAiHooks(ctx context.Context, req *oas.AiPostAiHooksReq) (*oas.AiPostAiHooksOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[HookJSON](req)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.AddHook(ctx, who, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiHooksOK](v)
}

// AiPutAiHooksID implements PUT /ai/hooks/{id} (admin).
func (h *AIHandlers) AiPutAiHooksID(ctx context.Context, req *oas.AiPutAiHooksIDReq, params oas.AiPutAiHooksIDParams) (*oas.AiPutAiHooksIDOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in, err := convert[HookJSON](req)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.EditHook(ctx, who, params.ID, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPutAiHooksIDOK](v)
}

// AiDeleteAiHooksID implements DELETE /ai/hooks/{id} (admin).
func (h *AIHandlers) AiDeleteAiHooksID(ctx context.Context, params oas.AiDeleteAiHooksIDParams) error {
	who, err := actor(ctx)
	if err != nil {
		return err
	}
	return h.svc.DeleteHook(ctx, who, params.ID)
}

// AiPutAiHooksBuiltinID implements PUT /ai/hooks/builtin/{id} (admin).
func (h *AIHandlers) AiPutAiHooksBuiltinID(ctx context.Context, req *oas.AiPutAiHooksBuiltinIDReq, params oas.AiPutAiHooksBuiltinIDParams) (*oas.AiPutAiHooksBuiltinIDOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.SetBuiltinHook(ctx, who, params.ID, req.Enabled)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPutAiHooksBuiltinIDOK](v)
}

// AiPostAiHooksTest implements POST /ai/hooks/test (admin).
func (h *AIHandlers) AiPostAiHooksTest(ctx context.Context, req *oas.AiPostAiHooksTestReq) (*oas.AiPostAiHooksTestOK, error) {
	in, err := convert[HookTestInput](req)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.TestHook(ctx, *in)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiHooksTestOK](v)
}

// AiPostAiAsk implements POST /ai/ask (operator): the AI answers from the box's data with read-only tools (S-AI-5, S-AI-6), as a new
// conversation or the next turn of one of the person's own.
func (h *AIHandlers) AiPostAiAsk(ctx context.Context, req *oas.AiPostAiAskReq) (*oas.AiPostAiAskOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	opt := AskOptions{Conversation: req.ConversationID.Or(""), ProgressID: req.ProgressID.Or("")}
	if a, ok := req.About.Get(); ok {
		opt.About = &AskAbout{Kind: string(a.Kind), ID: a.ID}
	}
	v, err := h.svc.AskWith(ctx, who, req.Question, opt)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiAskOK](v)
}

// AiGetAiAskProgressID implements GET /ai/ask/progress/{id} (operator): how far a running question of the person is.
func (h *AIHandlers) AiGetAiAskProgressID(ctx context.Context, params oas.AiGetAiAskProgressIDParams) (*oas.AiGetAiAskProgressIDOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.AskProgressOf(who, params.ID)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiAskProgressIDOK](v)
}

// AiGetAiAskSuggestions implements GET /ai/ask/suggestions (operator): questions worth asking now, with no AI call.
func (h *AIHandlers) AiGetAiAskSuggestions(ctx context.Context) (*oas.AiGetAiAskSuggestionsOK, error) {
	items, err := h.svc.AskSuggestions(ctx)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiAskSuggestionsOK](struct {
		Items []AskSuggestion `json:"items"`
	}{items})
}

// AiGetAiConversations implements GET /ai/conversations (viewer): the person's own conversations, the most recently used first.
func (h *AIHandlers) AiGetAiConversations(ctx context.Context) (*oas.AiGetAiConversationsOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	items, err := h.svc.Conversations(ctx, who)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiConversationsOK](struct {
		Items []ConversationView `json:"items"`
	}{items})
}

// AiGetAiConversationsID implements GET /ai/conversations/{id} (viewer): one of the person's conversations with its turns.
func (h *AIHandlers) AiGetAiConversationsID(ctx context.Context, params oas.AiGetAiConversationsIDParams) (*oas.AiGetAiConversationsIDOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.Conversation(ctx, who, params.ID)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiConversationsIDOK](v)
}

// AiDeleteAiConversationsID implements DELETE /ai/conversations/{id} (operator): removes one of the person's conversations.
func (h *AIHandlers) AiDeleteAiConversationsID(ctx context.Context, params oas.AiDeleteAiConversationsIDParams) (*oas.AiDeleteAiConversationsIDOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	n, err := h.svc.DeleteConversation(ctx, who, params.ID)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiDeleteAiConversationsIDOK](struct {
		Deleted int `json:"deleted"`
	}{n})
}

// AiGetAiLogsWatch implements GET /ai/logs/watch (viewer).
func (h *AIHandlers) AiGetAiLogsWatch(ctx context.Context, params oas.AiGetAiLogsWatchParams) (*oas.AiGetAiLogsWatchOK, error) {
	v, err := h.svc.LogWatch(ctx, params.Offset.Or(0), params.Limit.Or(0))
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiLogsWatchOK](v)
}

// AiPostAiLogsWatch implements POST /ai/logs/watch (operator): look now.
func (h *AIHandlers) AiPostAiLogsWatch(ctx context.Context) (*oas.AiPostAiLogsWatchOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.LookNow(ctx, who)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiLogsWatchOK](v)
}

// AiGetAiLogsChecksStory implements GET /ai/logs/checks/{story} (viewer).
func (h *AIHandlers) AiGetAiLogsChecksStory(ctx context.Context, params oas.AiGetAiLogsChecksStoryParams) (*oas.AiGetAiLogsChecksStoryOK, error) {
	v, err := h.svc.LogCheck(ctx, params.Story)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiLogsChecksStoryOK](v)
}

// AiPostAiLogsChecksStory implements POST /ai/logs/checks/{story} (operator): check now.
func (h *AIHandlers) AiPostAiLogsChecksStory(ctx context.Context, params oas.AiPostAiLogsChecksStoryParams) (*oas.AiPostAiLogsChecksStoryOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.CheckNow(ctx, who, params.Story)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiLogsChecksStoryOK](v)
}

// AiGetAiLogsLearnSource implements GET /ai/logs/learn/{source} (viewer).
func (h *AIHandlers) AiGetAiLogsLearnSource(ctx context.Context, params oas.AiGetAiLogsLearnSourceParams) (*oas.AiGetAiLogsLearnSourceOK, error) {
	v, err := h.svc.LogLearn(ctx, params.Source)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiLogsLearnSourceOK](v)
}

// AiPostAiLogsLearnSource implements POST /ai/logs/learn/{source} (admin): look at its lines now.
func (h *AIHandlers) AiPostAiLogsLearnSource(ctx context.Context, req *oas.AiPostAiLogsLearnSourceReq, params oas.AiPostAiLogsLearnSourceParams) (*oas.AiPostAiLogsLearnSourceOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	since, _ := req.Since.Get()
	v, err := h.svc.LearnNow(ctx, who, params.Source, since)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiLogsLearnSourceOK](v)
}

// AiPostAiLogsNotice implements POST /ai/logs/notice (admin).
func (h *AIHandlers) AiPostAiLogsNotice(ctx context.Context, req *oas.AiPostAiLogsNoticeReq) (*oas.AiPostAiLogsNoticeOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.CloseLogsNotice(ctx, who, req.TurnOff)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiLogsNoticeOK](v)
}

package ai

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
)

// SlotView is the primary and fallback profile id of one job (nil = none).
type SlotView struct {
	Primary  *string `json:"primary"`
	Fallback *string `json:"fallback"`
}

// AssignmentsView is the body and the answer of the assignments endpoints: every job, and the privacy rule.
type AssignmentsView struct {
	InternalOnly bool                `json:"internal_only"`
	Jobs         map[string]SlotView `json:"jobs"`
}

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func viewOf(a Assignments) AssignmentsView {
	v := AssignmentsView{InternalOnly: a.InternalOnly, Jobs: make(map[string]SlotView, len(Jobs()))}
	for _, j := range Jobs() {
		s := a.Jobs[j]
		v.Jobs[string(j)] = SlotView{Primary: ptr(s.Primary), Fallback: ptr(s.Fallback)}
	}
	return v
}

// Assignments returns the saved assignments.
func (s *Service) Assignments() AssignmentsView { return viewOf(s.snap.Load().assign) }

// SetAssignments saves the assignments and the privacy rule. A job left out of the body is unassigned. The whole state is checked
// first (INV-3): a cloud profile cannot hold a job that sends internal data while the rule is on.
func (s *Service) SetAssignments(ctx context.Context, who string, in AssignmentsView) (AssignmentsView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.degraded != "" {
		return AssignmentsView{}, s.errDegraded()
	}
	cur := s.snap.Load()
	asg := Assignments{InternalOnly: in.InternalOnly, Jobs: make(map[Job]Slot, len(in.Jobs))}
	for name, sl := range in.Jobs {
		var slot Slot
		if sl.Primary != nil {
			slot.Primary = *sl.Primary
		}
		if sl.Fallback != nil {
			slot.Fallback = *sl.Fallback
		}
		asg.Jobs[Job(name)] = slot
	}
	next := &snapshot{profiles: cur.profiles, assign: asg, cfg: cur.cfg}
	if err := next.check(); err != nil {
		return AssignmentsView{}, mapErr(err)
	}
	// A profile whose key is lost (#847) stays where it was assigned, but is not given a new job: it could not answer it.
	for j, slot := range asg.Jobs {
		was := cur.assign.Jobs[j]
		for _, id := range []string{slot.Primary, slot.Fallback} {
			if p, ok := cur.find(id); ok && p.KeyLost && id != was.Primary && id != was.Fallback {
				return AssignmentsView{}, profileKeyLostFor(p.Name, j.Name())
			}
		}
	}
	for _, j := range Jobs() { // every job, so the saved rows and the router agree
		if _, ok := asg.Jobs[j]; !ok {
			asg.Jobs[j] = Slot{}
		}
	}
	now := s.cfg.Clock()
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, j := range Jobs() {
			slot := asg.Jobs[j]
			if _, err := tx.ExecContext(ctx, `UPDATE ai_assignment SET primary_profile_id = ?, fallback_profile_id = ? WHERE job = ?`, nullable(slot.Primary), nullable(slot.Fallback), string(j)); err != nil {
				return fmt.Errorf("ai: save assignment: %w", err)
			}
		}
		var changed []Job // a job routed to another profile: its provider's refusals may end
		for _, j := range Jobs() {
			if asg.Jobs[j] != cur.assign.Jobs[j] {
				changed = append(changed, j)
			}
		}
		if err := adminRearm(ctx, tx, changed, now); err != nil {
			return err
		}
		if err := upsertSetting(ctx, tx, "assign", struct {
			InternalOnly bool `json:"internal_only"`
		}{asg.InternalOnly}, now, who); err != nil {
			return err
		}
		rule := "off"
		if asg.InternalOnly {
			rule = "on"
		}
		return s.auditTx(ctx, tx, who, "ai.assign", "jobs", "privacy rule "+rule)
	})
	if err != nil {
		return AssignmentsView{}, err
	}
	if err := s.apply(ctx, next); err != nil {
		return AssignmentsView{}, err
	}
	return viewOf(asg), nil
}

// fastModel marks models meant for bulk work: a small, quick model suits a job that runs often on lots of text.
var fastModel = regexp.MustCompile(`(?i)haiku|mini|luna|flash|lite|nano|\b[1-9]b\b|:[1-9]b\b`)

// batchJobs run often on lots of text, so they get a fast model; the rest need reasoning and get a strong one. The AI watch is not one
// of them, however often it runs: a small model calls harmless things break-ins (logexam.go).
var batchJobs = map[Job]bool{JobTranslateAdvisory: true, JobCVENews: true, JobWeeklyReport: true}

// Suggestion proposes assignments without saving them: a fast model for bulk jobs, a strong one for reasoning jobs; a job that
// sends internal data prefers an internal profile and a job on public data prefers the cloud. Profiles the rule forbids are left out.
func (s *Service) Suggestion(internalOnly bool) AssignmentsView {
	sn := s.snap.Load()
	asg := Assignments{InternalOnly: internalOnly, Jobs: make(map[Job]Slot, len(Jobs()))}
	for _, j := range Jobs() {
		var ok []Profile
		for _, p := range sn.profiles {
			// response-plan is opt-in: Suggest then Save must not switch it on, as AddProfile does not.
			if j != JobResponsePlan && asg.Allowed(j, p.Profile) {
				ok = append(ok, p.Profile)
			}
		}
		wantFast := batchJobs[j] || j == JobResearchCVEs // research: the quick layer first
		rank := func(p Profile) int {
			r := 0
			if fastModel.MatchString(p.Model) != wantFast {
				r += 2
			}
			if j.CarriesInternalData() != (p.Location == LocationInternal) {
				r++
			}
			return r
		}
		sort.SliceStable(ok, func(a, b int) bool { return rank(ok[a]) < rank(ok[b]) })
		var slot Slot
		if len(ok) > 0 {
			slot.Primary = ok[0].ID
		}
		if len(ok) > 1 {
			slot.Fallback = ok[1].ID
			if j == JobResearchCVEs { // research escalates to a strong model: the first one that is not a quick model, when there is one
				for _, p := range ok[1:] {
					if !fastModel.MatchString(p.Model) {
						slot.Fallback = p.ID
						break
					}
				}
			}
		}
		asg.Jobs[j] = slot
	}
	return viewOf(asg)
}

// ConfigView is the shared token settings and which jobs can run now.
type ConfigView struct {
	Configured    bool            `json:"configured"`
	Tier          Tier            `json:"tier"`
	MonthlyBudget *int            `json:"monthly_budget"` // null = unlimited
	MonthUsed     int             `json:"month_used"`     // tokens this month, all profiles
	RenewsOn      string          `json:"renews_on"`      // the local date the budgets start again (YYYY-MM-DD)
	RedactPII     bool            `json:"redact_pii"`
	TierEstimates map[Tier]*int   `json:"tier_estimates"`
	JobsReady     map[string]bool `json:"jobs_ready"`
	AutoRead      bool            `json:"auto_read"`   // the automatic reading of vendor advisories for possible findings is on
	DailyReads    int             `json:"daily_reads"` // its AI calls a day
	ReadsToday    int             `json:"reads_today"` // its AI calls so far today
	// The research of CVEs (research.go): its mode, the share of the monthly budget its automatic runs may spend, the tokens it spent
	// this month, and the tokens one research takes per mode (never money).
	ResearchMode  string `json:"research_mode"`
	ResearchShare int    `json:"research_share"`
	// ResearchOldBoxOnly: a CVE published more than 24 months ago is researched from the box's own data only, never with web tools.
	ResearchOldBoxOnly bool                        `json:"research_old_box_only"`
	LogsAI             bool                        `json:"logs_ai"`        // the AI may read log lines
	LogsAINotice       bool                        `json:"logs_ai_notice"` // the page says once that it does now
	ResearchUsedMonth  int                         `json:"research_used_month"`
	ResearchEstimates  map[string]ResearchEstimate `json:"research_estimates"`
	// The safety limits (guards.go), null = off, the tokens of the last hour and the pause of background jobs (null while they run).
	RunLimit          *int       `json:"run_limit"`
	RepeatLimit       *int       `json:"repeat_limit"`
	HourlyLimit       *int       `json:"hourly_limit"`
	ConversationLimit *int       `json:"conversation_limit"`
	LastHourTokens    int        `json:"last_hour_tokens"`
	Paused            *PauseView `json:"paused"`
}

// Config returns the settings. Tier is the configured level (the monthly budget never lowers it).
func (s *Service) Config(ctx context.Context) ConfigView {
	sn := s.snap.Load()
	v := ConfigView{RunLimit: budgetOrNil(sn.cfg.RunLimit), RepeatLimit: budgetOrNil(sn.cfg.RepeatLimit), HourlyLimit: budgetOrNil(sn.cfg.HourlyLimit), ConversationLimit: budgetOrNil(sn.cfg.ConversationLimit), Paused: s.pauseView(ctx),
		Tier: s.meter.Tier(), MonthlyBudget: budgetOrNil(sn.cfg.MonthlyBudget), MonthUsed: s.meter.Used(), RenewsOn: s.meter.Renews().Format("2006-01-02"), RedactPII: s.redactPII(),
		TierEstimates: map[Tier]*int{}, JobsReady: make(map[string]bool, len(Jobs()))}
	for _, p := range sn.profiles {
		v.Configured = v.Configured || p.Usable()
	}
	for _, t := range []Tier{TierMin, TierMed, TierMax} {
		var n *int
		if tokens, ok := t.EstimatePerDay(); ok {
			n = &tokens
		}
		v.TierEstimates[t] = n
	}
	for _, j := range Jobs() {
		c, _ := s.router.Candidates(j)
		v.JobsReady[string(j)] = len(c) > 0
	}
	ar := s.AutoReadState(ctx)
	v.AutoRead, v.DailyReads, v.ReadsToday = ar.Auto, ar.Daily, min(ar.Used, ar.Daily)
	v.ResearchMode, v.ResearchShare, v.ResearchEstimates = s.ResearchMode(), sn.cfg.researchShare(), s.ResearchEstimates(ctx)
	v.ResearchOldBoxOnly, v.LogsAI = !sn.cfg.ResearchOldWeb, !sn.cfg.LogsAIOff
	v.LogsAINotice = v.LogsAI && s.logsNoticeOpen(ctx)
	v.ResearchUsedMonth, _ = s.ResearchUsedMonth(ctx)
	v.LastHourTokens, _ = s.lastHourTokens(ctx) // what the hourly limit counts now; 0 when it cannot be read
	return v
}

// SetConfig saves the tier, the shared monthly budget and the PII setting.
func (s *Service) SetConfig(ctx context.Context, who string, in Settings) (ConfigView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.degraded != "" {
		return ConfigView{}, s.errDegraded()
	}
	if err := in.validate(); err != nil {
		return ConfigView{}, mapErr(err)
	}
	cur := s.snap.Load()
	now := s.cfg.Clock()
	// redact_pii is the switch of the block-pii hook (INV-12): one row, written with the rest of the settings.
	hcur := s.harness.Load()
	on := map[string]bool{}
	for k, v := range hcur.builtin {
		on[k] = v
	}
	on[HookBlockPII] = in.RedactPII
	hnext, err := hcur.with(nil, on, nil)
	if err != nil {
		return ConfigView{}, err
	}
	err = s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := upsertSetting(ctx, tx, "config", in, now, who); err != nil {
			return err
		}
		if err := saveHookSwitch(ctx, tx, HookBlockPII, in.RedactPII); err != nil {
			return err
		}
		return s.auditTx(ctx, tx, who, "ai.config", "tier", fmt.Sprintf("tier=%s, monthly_budget=%s, redact_pii=%t, auto_read=%t, daily_reads=%d, research_mode=%s, research_share=%d, research_old_box_only=%t, logs_ai=%t", in.Tier, budgetText(in.MonthlyBudget), in.RedactPII,
			!in.AutoReadOff, in.dailyReads(), cmpStr(in.ResearchMode, ResearchBalanced), in.researchShare(), !in.ResearchOldWeb, !in.LogsAIOff))
	})
	if err != nil {
		return ConfigView{}, err
	}
	if err := s.meter.SetConfig(in.Tier, in.MonthlyBudget); err != nil {
		return ConfigView{}, fmt.Errorf("ai: apply token settings: %w", err)
	}
	s.snap.Store(&snapshot{profiles: cur.profiles, assign: cur.assign, cfg: in})
	s.harness.Store(hnext)
	s.settingsChanged()
	return s.Config(ctx), nil
}

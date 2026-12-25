// Package ai is the library behind the AI assistant module: provider profiles, per-job routing with
// fallback, the token meter, the hook runner, the read-only tool filter, prompt assembly and the
// hash-chained activity log. It has no HTTP, no database and no scheduler; the module wiring connects it to core.
package ai

import "strconv"

// Job is one of the eleven AI jobs (INV-2).
type Job string

// The eleven AI jobs, as in contract.ts.
const (
	JobExplainFinding    Job = "explain-finding"
	JobMitigationConfig  Job = "mitigation-config"
	JobCVENews           Job = "cve-news"
	JobLogDigest         Job = "log-digest"
	JobLogInvestigate    Job = "log-investigate"
	JobAskMyData         Job = "ask-my-data"
	JobWeeklyReport      Job = "weekly-report"
	JobPDPLAssessment    Job = "pdpl-assessment"
	JobTranslateAdvisory Job = "translate-advisory"
	JobResponsePlan      Job = "response-plan"
	// JobResearchCVEs researches a CVE Vedette's own data cannot decide for one release line (research.go): the primary profile is the
	// quick layer, the fallback the strong layer the quick answer escalates to.
	JobResearchCVEs Job = "research-cves"
)

// Jobs lists every job in contract order.
func Jobs() []Job {
	return []Job{JobExplainFinding, JobMitigationConfig, JobCVENews, JobLogDigest, JobLogInvestigate,
		JobAskMyData, JobWeeklyReport, JobPDPLAssessment, JobTranslateAdvisory, JobResponsePlan, JobResearchCVEs}
}

// Valid reports whether j is one of the jobs.
func (j Job) Valid() bool {
	for _, k := range Jobs() {
		if j == k {
			return true
		}
	}
	return false
}

// CarriesInternalData reports whether the job sends the customer's logs or device data to the model.
// Only the two jobs that work on public text (CVE advisories) do not (INV-3, `AI_JOBS` in the mock).
func (j Job) CarriesInternalData() bool {
	return j != JobCVENews && j != JobTranslateAdvisory
}

// Name is the phrase used in error messages ("... for explaining findings").
func (j Job) Name() string {
	switch j {
	case JobExplainFinding:
		return "explaining findings"
	case JobMitigationConfig:
		return "writing mitigation configs"
	case JobCVENews:
		return "CVE news"
	case JobLogDigest:
		return "AI watch"
	case JobLogInvestigate:
		return "AI check"
	case JobAskMyData:
		return "asking your data"
	case JobWeeklyReport:
		return "the weekly report"
	case JobPDPLAssessment:
		return "the data protection assessment"
	case JobTranslateAdvisory:
		return "translating advisories"
	case JobResponsePlan:
		return "response plans"
	case JobResearchCVEs:
		return "researching CVEs"
	}
	return string(j)
}

// Tier is the token level (INV-4): min, med or max.
type Tier string

// The three token levels.
const (
	TierMin Tier = "min"
	TierMed Tier = "med"
	TierMax Tier = "max"
)

// Valid reports whether t is a known level.
func (t Tier) Valid() bool { return t == TierMin || t == TierMed || t == TierMax }

// EstimatePerDay is the rough token use per day shown in the UI (no money). ok is false for max,
// which depends on the number of alerts.
func (t Tier) EstimatePerDay() (tokens int, ok bool) {
	switch t {
	case TierMin:
		return 10_000, true
	case TierMed:
		return 60_000, true
	}
	return 0, false
}

// Monthly budgets in tokens (INV-4, PRE-3). An administrator sets any whole number of tokens, or none: the box's budget may be
// unlimited (0 in Settings, null on the API) and a profile may have no own limit (0, null), and then only the provider's own limits
// apply. MaxMonthlyBudget only keeps a number exact everywhere it goes (a JSON number in the browser), so it is no cap anyone meets.
const (
	MinMonthlyBudget = 1
	MaxMonthlyBudget = 1<<53 - 1
	// DefaultMonthlyBudget is the shared budget of a fresh box and the limit a profile form offers when one is switched on.
	DefaultMonthlyBudget = 12_000_000
	// earlierMonthlyBudget was that default before the AI read log lines: a box that had a model then keeps it (settleBudget).
	earlierMonthlyBudget = 6_000_000
	// legacyMaxBudget is the highest budget a release before unlimited budgets reads; what this release stores for those releases
	// (legacyBudget) stays within it, so a rollback reads a valid value.
	legacyMinBudget = 1_000
	legacyMaxBudget = 150_000_000
)

// ValidMonthlyBudget reports whether n is allowed as a set shared budget or a set per-profile limit (0, none, is checked apart).
func ValidMonthlyBudget(n int) bool { return n >= MinMonthlyBudget && n <= MaxMonthlyBudget }

// budgetText is a budget for the audit log: its number, or "unlimited".
func budgetText(n int) string {
	if n <= 0 {
		return "unlimited"
	}
	return strconv.Itoa(n)
}

// budgetOrNil is a budget as the API shows it: null for unlimited (0).
func budgetOrNil(n int) *int {
	if n <= 0 {
		return nil
	}
	return &n
}

// legacyBudget is n as a release before unlimited budgets can read it: none (0) or more than it reads is its highest budget.
func legacyBudget(n int) int {
	if n <= 0 || n > legacyMaxBudget {
		return legacyMaxBudget
	}
	return max(n, legacyMinBudget)
}

package ai

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/linesql"
	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/ai/provider"
)

// ModuleID is the id of this module in the registry.
const ModuleID = "ai"

// secretPurpose is the core_secret purpose of an API key (DATA_MODEL 5.4).
const secretPurpose = "ai_profile.api_key"

// MaxProfiles is how many AI profiles a box holds.
const MaxProfiles = 12

// Settings are the shared token settings (`ai_setting` key config, INV-4).
type Settings struct {
	Tier Tier `json:"tier"`
	// MonthlyBudget is the box's monthly budget in tokens; 0 = unlimited (only the providers' own limits apply). Stored as "budget";
	// "monthly_budget" keeps the value a release before unlimited budgets reads (legacyBudget), see MarshalJSON.
	MonthlyBudget int  `json:"-"`
	RedactPII     bool `json:"redact_pii"`
	// AutoReadOff switches off the automatic reading of vendor advisories for possible findings after each match pass (on by default,
	// so a box saved before it existed reads them); a person's "Check with AI" still runs.
	AutoReadOff bool `json:"auto_read_off,omitempty"`
	// DailyReads is how many AI calls the automatic reading may make a day (0: DefaultDailyReads).
	DailyReads int `json:"daily_reads,omitempty"`
	// ResearchMode is how the research of CVEs escalates: economy, balanced or thorough ("": balanced).
	ResearchMode string `json:"research_mode,omitempty"`
	// ResearchShare is the percent of the monthly budget the automatic research may spend (0: DefaultResearchShare).
	ResearchShare int `json:"research_share,omitempty"`
	// ResearchOldWeb lets the research of a CVE published more than researchOldMonths ago use web tools; false (the default, also for
	// a box saved before it existed): such a CVE is researched from the box's own digest and excerpts only (ResearchBoxOnlyBefore).
	ResearchOldWeb bool `json:"research_old_web,omitempty"`
	// LogsAIOff keeps the AI from the log lines: no watch, no check of incidents, no log tools for Ask (on by default, so a box saved before
	// it existed has it on).
	LogsAIOff bool `json:"logs_ai_off,omitempty"`
	// The safety limits against a run that never stops (guards.go), each 0 = off, and on by default (DefaultSettings: a setting saved
	// before they existed keeps the defaults, since a stored value replaces a default only when it is there). They hold whatever the
	// monthly budget is, also unlimited.
	RunLimit    int `json:"run_limit"`    // the most tokens one run of a job may use, every turn, tool call and retry of it together
	RepeatLimit int `json:"repeat_limit"` // how many times a day a background job may run on the same input
	HourlyLimit int `json:"hourly_limit"` // tokens in the last hour, all jobs, past which background jobs pause until resumed
	// ConversationLimit is the most tokens the questions of one Ask conversation may use together.
	ConversationLimit int `json:"conversation_limit"`
}

// settingsJSON is Settings as stored, without its methods.
type settingsJSON Settings

// MarshalJSON stores the budget twice: exactly ("budget", 0 = unlimited) and as a release before unlimited budgets reads it
// ("monthly_budget", within its range), so a rollback starts with a valid setting.
func (s Settings) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct { //nolint:wrapcheck // encoding/json's own error
		settingsJSON
		Budget int `json:"budget"`
		Legacy int `json:"monthly_budget"`
	}{settingsJSON(s), s.MonthlyBudget, legacyBudget(s.MonthlyBudget)})
}

// UnmarshalJSON reads "budget", or "monthly_budget" from a setting saved before unlimited budgets.
func (s *Settings) UnmarshalJSON(b []byte) error {
	var v struct {
		settingsJSON
		Budget *int `json:"budget"`
		Legacy int  `json:"monthly_budget"`
	}
	v.settingsJSON = settingsJSON(*s)
	if err := json.Unmarshal(b, &v); err != nil {
		return err //nolint:wrapcheck // encoding/json's own error
	}
	*s = Settings(v.settingsJSON)
	if v.Legacy != 0 { // neither key: the budget stays as it was (the default)
		s.MonthlyBudget = v.Legacy
	}
	if v.Budget != nil {
		s.MonthlyBudget = *v.Budget
	}
	return nil
}

// Unlimited says the box has no monthly budget: nothing is stopped by it, nothing warns about it, the tokens are still counted.
func (s Settings) Unlimited() bool { return s.MonthlyBudget == 0 }

// The automatic reading's calls a day: the default and the range an administrator may set.
const (
	DefaultDailyReads = 300
	MaxDailyReads     = 5000
)

// dailyReads is the automatic reading's calls a day.
func (s Settings) dailyReads() int {
	if s.DailyReads <= 0 {
		return DefaultDailyReads
	}
	return s.DailyReads
}

// hookTimeout is the time one after_ai pass or one hook test may take.
func (s *Service) hookTimeout() time.Duration {
	if s.cfg.HookTimeout > 0 {
		return s.cfg.HookTimeout
	}
	return 5 * time.Second
}

// DefaultSettings is what a fresh box starts with. The budget is 12,000,000 tokens a month, of which the log watch may take 45 % and the
// check of incidents 15 %; no single day of an incident is cut short by a daily cap.
func DefaultSettings() Settings {
	return Settings{Tier: TierMed, MonthlyBudget: DefaultMonthlyBudget, RedactPII: true, RunLimit: DefaultRunLimit, RepeatLimit: DefaultRepeatLimit, HourlyLimit: DefaultHourlyLimit, ConversationLimit: DefaultConversationLimit}
}

func (s Settings) validate() error {
	if !s.Tier.Valid() {
		return perr("invalid_tier", "Pick a tier: minimum, medium or maximum.")
	}
	if s.MonthlyBudget != 0 && !ValidMonthlyBudget(s.MonthlyBudget) {
		return perr("invalid_cap", "The monthly AI budget must be a whole number of tokens of at least 1, or unlimited.")
	}
	if s.DailyReads < 0 || s.DailyReads > MaxDailyReads {
		return perr("invalid_daily_reads", "The automatic reads a day must be a whole number from 1 to %d.", MaxDailyReads)
	}
	if s.ResearchMode != "" && !ValidResearchMode(s.ResearchMode) {
		return perr("invalid_research_mode", "Pick a research mode: economy, balanced or thorough.")
	}
	if s.RunLimit < 0 || s.RunLimit > MaxMonthlyBudget || s.HourlyLimit < 0 || s.HourlyLimit > MaxMonthlyBudget || s.ConversationLimit < 0 || s.ConversationLimit > MaxMonthlyBudget {
		return perr("invalid_limit", "A token limit must be a whole number of tokens of at least 1, or off.")
	}
	if s.RepeatLimit < 0 || s.RepeatLimit > maxRepeatLimit {
		return perr("invalid_limit", "The runs a day on the same input must be a whole number from 1 to %d, or off.", maxRepeatLimit)
	}
	if s.ResearchShare < 0 || s.ResearchShare > maxResearchShare {
		return perr("invalid_research_share", "The research share must be a whole percent from 1 to %d.", maxResearchShare)
	}
	return nil
}

// Config wires a Service. DB, Secrets and Audit are required.
type Config struct {
	DB      *store.DB
	Secrets *secrets.Store
	Audit   *audit.Log
	Log     *slog.Logger

	Clock func() time.Time // nil = time.Now
	// Sleep waits d on Clock, or until ctx ends (its error then): how the automatic reading keeps its pace. nil = a timer; a test with
	// its own clock moves it instead.
	Sleep func(ctx context.Context, d time.Duration) error
	// Zone returns the IANA name of the box time zone (core_org.timezone). The meter reads it once when the service starts: a
	// change of zone applies after a restart. nil or empty or unknown = DefaultTimeZone.
	Zone func(context.Context) string
	// Factory builds the client of a profile; nil = Profile.Provider with BoxAddrs. Tests inject fakes: no test calls a real provider.
	Factory func(Profile) (provider.Provider, error)
	// BoxAddrs is the machine's addresses (vedette-host, the container's gateway): no profile reaches Vedette's own ports there, at
	// save and at every connection (loopback and core's own interfaces are refused on every port). known=false or nil:
	// those ports are refused on every address.
	BoxAddrs func() (addrs []netip.Addr, known bool)
	// Proxy is the box's proxy (nil: none): cloud profiles, the CVE news and the reference pages go through it.
	Proxy *outproxy.Router
	// SelfAddrs lists more addresses that are Vedette itself (the honeypot's decoys): no profile there on any port. nil: none.
	SelfAddrs func() []netip.Addr
	// Facts is what the box knows about a CVE and the devices it matches (feeds, findings, inventory), read through the ports of
	// those modules. nil = explaining a CVE answers 409 ai_unavailable.
	Facts Facts
	// Modules says whether the ai module is on (the module registry); nil = on. It is asked by the doors other modules use.
	Modules interface{ Enabled(id string) bool }
	// ChainPruner moves the anchor and the head of a hash chain when old rows are removed, in the caller's transaction. Core owns those
	// tables (core_chain_anchor, core_chain_head) and offers the helper (chainhead.Prune, issue #194); until then it is nil and
	// the retention prune is off: the setting is saved, nothing is removed.
	ChainPruner ChainPruner
	// Data is what the read tools of "Ask your data" search (inventory, findings, feeds); nil = those tools are not offered.
	Data Data
	// Updates is what to install on a device to clear its CVEs (findings): the device_updates tool, offered with Data (which finds
	// the device by IP or name); nil = not offered.
	Updates Updates
	// Conns lists and calls the read tools of the connections (core/conn/read); nil = no connection tools.
	Conns ConnReader
	// ConnTargets returns the address of each connection by id (core/conn List). While the privacy rule is on, only the tools of a
	// connection whose address is inside the network are offered; nil = none are (fail closed).
	ConnTargets func(ctx context.Context) (map[string]string, error)
	// AskArea reads one area of read_box (AskAreas): short rows, no log line, no secret. The bool is false while the module of the area is off.
	// nil = the tool is not offered. The adapter is in cmd/vedette.
	AskArea func(ctx context.Context, area string) (AreaData, bool, error)
	// AskIncident reads one incident by its id as AskArea(AreaIncidents) shapes it, with that one row: AskArea is cut to the newest, and a
	// question or a suggested action may name an older one. The bool is false for an id the box does not hold and while notify is off.
	// nil = no incident is held.
	AskIncident func(ctx context.Context, id string) (AreaData, bool, error)
	// Logs is what the AI reads of the logs (logport.go); nil = no log tools, no watch, no check, and nothing of the budget kept for them.
	Logs LogBox
	// LineSQL runs a statement of log_query over log lines (linesql.Run). nil: linesql.Run when the binary has its child
	// (linesql.Ready), else the tool is not offered.
	LineSQL func(context.Context, string, []linesql.Row) (linesql.Result, error)
	// MaskLine is the masking of log lines of the logs module, run a second time on every line before it goes to a model; nil = only the
	// masking of device secrets runs here.
	MaskLine func(string) string
	// AskTimeout bounds one question in all: every model turn and every tool call. 0 = 2 minutes. Tests set a tiny one.
	AskTimeout time.Duration
	// HookTimeout bounds the after_ai hooks of one call and one hook test. 0 = 5 seconds. Tests set a tiny one to run out of time.
	HookTimeout time.Duration
	// Build is the version of the running build. A new one asks once more the questions that failed on the box's own request or
	// reading of the answer (askNewBuild): a new build is what can change them. "" = never.
	Build string
}

// stored is a profile as the service holds it: the library profile (with its key opened) and the id of its sealed key.
type stored struct {
	Profile
	secretID  string
	lostLast4 string    // KeyLost: the last four characters saved with the key, so the page names which key to enter again
	lastTest  *LastTest // the last connection test of the profile as saved; nil = not tested since it was added or its connection changed
}

// snapshot is one immutable generation of the saved settings. A change builds the next one, writes it, then swaps it in.
type snapshot struct {
	profiles []stored // creation order
	assign   Assignments
	cfg      Settings
}

func (sn *snapshot) find(id string) (stored, bool) {
	for _, p := range sn.profiles {
		if p.ID == id {
			return p, true
		}
	}
	return stored{}, false
}

func (sn *snapshot) libProfiles() []Profile {
	out := make([]Profile, len(sn.profiles))
	for i, p := range sn.profiles {
		out[i] = p.Profile
	}
	return out
}

func (sn *snapshot) byID() map[string]Profile {
	m := make(map[string]Profile, len(sn.profiles))
	for _, p := range sn.profiles {
		m[p.ID] = p.Profile
	}
	return m
}

// check is the rule set of the router applied before anything is written: a state that fails here is never saved.
func (sn *snapshot) check() error {
	for _, p := range sn.profiles {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	return sn.assign.Validate(sn.byID())
}

func cloneAssign(a Assignments) Assignments {
	out := Assignments{InternalOnly: a.InternalOnly, Jobs: make(map[Job]Slot, len(Jobs()))}
	maps.Copy(out.Jobs, a.Jobs)
	return out
}

// Service holds the saved AI settings (profiles, keys, assignments, token settings) and the router and meter built from them.
// Every change is validated against the router's rules first, then written with its audit row in one transaction, and only then
// handed to the router, so the router never runs a state the rules forbid (INV-3).
type Service struct {
	// settingsHook is run after the settings changed (OnSettingsChanged); nil = none
	settingsHook atomic.Pointer[func()]
	modelsMu     sync.Mutex             // guards modelsAt (the rate limit of ListModels)
	modelsAt     map[string][]time.Time // per admin: when the last model-list calls started
	cfg          Config
	calls        callLog // every request a profile got and how it ended (the profiles' health, health.go)
	router       *Router
	meter        *Meter
	loc          *time.Location                  // the box time zone: the day of the meter and of "today" in the usage view
	harness      atomic.Pointer[harness]         // the rules, the hooks and the switches of the built-in hooks in force (slice 4a)
	skillsOff    atomic.Pointer[map[string]bool] // the skills switched off (slice 4b); never nil after New
	degraded     string                          // why the saved settings could not be loaded; "" = loaded
	mu           sync.Mutex                      // serialises changes
	testSlot     chan struct{}                   // one place: a hook test runs while it holds it, so tests cannot pile up work
	indexSlot    chan struct{}                   // one place: the documents of the knowledge base are read one at a time (slice 4c)
	logWake      chan struct{}                   // one place: something was queued for the AI watch or check (logwatch.go)
	logMu        sync.Mutex                      // one caller at a time hands findings on (settleLogs)
	queued       atomic.Int64                    // uploads that hold their bytes in memory until they are read
	indexing     sync.WaitGroup                  // the readers in flight: a test waits for them
	snap         atomic.Pointer[snapshot]
	suggested    suggestionBook
	asking       progressBook             // the running questions, for the page
	drafts       map[string]draftTest     // per admin, the last test of settings not saved yet, kept for the profile saved with them; under mu
	alerted      atomic.Pointer[string]   // the break the last alert named (its first bad row, or "tail"): the same break is not raised again until a restart
	started      time.Time                // when this process built the service (healthchecks.go)
	verified     atomic.Bool              // the chain was verified at least once since the start
	news         *newsFetcher             // the box's own fetcher of public pages for CVE news (S-AI-3)
	refs         *refFetcher              // the box's own fetcher of a possible CVE's reference pages
	fuseMu       sync.Mutex               // guards fuse
	fuse         map[Job]*fuseWindow      // calls of each job in the current minute (the runaway fuse)
	pauseMonth   string                   // the month the reasons in pauseNoted belong to (fuseMu)
	pauseNoted   map[string]bool          // the reasons of scheduled-job stops already logged this month (fuseMu): one line a month per reason
	autoNext     time.Time                // the earliest start of the next automatic reading or identification call (fuseMu, paceAuto)
	pendMu       sync.Mutex               // guards pending
	pending      map[string]pendingReport // per identification, the calls it last said it still needs (ReportIdentifyPending)
}

// New loads the settings and builds the router and the meter. A saved state that the rules refuse is an error: the service does
// not start with it (fail closed).
func New(ctx context.Context, cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.Secrets == nil || cfg.Audit == nil {
		return nil, errors.New("ai: service needs DB, Secrets and Audit")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleep
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	zone := ""
	if cfg.Zone != nil {
		zone = cfg.Zone(ctx)
	}
	loc, err := LoadLocation(zone)
	if err != nil {
		cfg.Log.WarnContext(ctx, "ai: unknown time zone; using the default", "zone", zone)
		if loc, err = LoadLocation(""); err != nil {
			return nil, err
		}
	}
	// Until the saved harness is loaded (and if it cannot be): no custom rules or hooks, every built-in hook on.
	h0, err := newHarness(nil, nil, nil)
	if err != nil {
		return nil, err
	}
	s := &Service{cfg: cfg, loc: loc, testSlot: make(chan struct{}, 1), indexSlot: make(chan struct{}, 1), logWake: make(chan struct{}, 1), news: newNewsFetcher(cfg.Clock, cfg.Proxy), refs: newRefFetcher(systemResolve, nil, cfg.Proxy), started: cfg.Clock()}
	s.harness.Store(h0)
	none := map[string]bool{}
	s.skillsOff.Store(&none)
	sn, err := s.load(ctx)
	if err == nil {
		err = s.settleBudget(ctx, sn)
	}
	if err == nil {
		err = s.build(sn, loc)
	}
	if err == nil {
		var h *harness
		if h, err = s.loadHarness(ctx); err == nil {
			s.harness.Store(h)
			if !sn.cfg.RedactPII && h.builtin[HookBlockPII] {
				// Before the switch existed, redact_pii=false was saved but nothing enforced it, so migration 0003 starts the switch on.
				cfg.Log.InfoContext(ctx, "ai: the saved redact_pii setting is off, but it was never enforced before; Block personal data is on. Turn it off in Settings, AI, if you want that")
			}
		} else {
			err = fmt.Errorf("load rules and hooks: %w", err)
		}
	}
	if err == nil {
		var off map[string]bool
		if off, err = s.loadSkills(ctx); err == nil {
			s.skillsOff.Store(&off)
		}
	}
	if err == nil {
		// today's usage comes back from ai_activity, so the level in force and the caps survive a restart (INV-4)
		if err = s.seedMeter(ctx); err != nil {
			err = fmt.Errorf("load today's usage: %w", err)
		}
	}
	if err != nil {
		// A saved state that cannot be loaded (a key that cannot be opened, a profile that a newer rule refuses) must not stop the
		// box from starting: the AI module starts with no profiles, says so in the log, reports itself as degraded, and refuses
		// every change, so the rows that could not be read are not overwritten blind.
		s.degraded = err.Error()
		cfg.Log.ErrorContext(ctx, "ai: the saved AI settings could not be loaded; the module starts without profiles and refuses changes until this is fixed", "error", err)
		empty := &snapshot{cfg: DefaultSettings(), assign: Assignments{Jobs: make(map[Job]Slot, len(Jobs()))}}
		if err := s.build(empty, loc); err != nil {
			return nil, err
		}
	}
	if err := s.recoverLogRuns(ctx); err != nil {
		cfg.Log.WarnContext(ctx, "ai: could not end the runs of the logs a restart cut off; they stay running until the next start", "error", err)
	}
	if err := s.checkFTS(ctx); err != nil {
		cfg.Log.WarnContext(ctx, "ai: could not check the knowledge index", "error", err)
	}
	if err := s.recoverKnowledge(ctx); err != nil {
		cfg.Log.WarnContext(ctx, "ai: could not end the documents a restart cut off; they stay unfinished until the next start", "error", err)
	}
	if err := s.askNewBuild(ctx); err != nil {
		cfg.Log.WarnContext(ctx, "ai: could not mark the questions a new build may ask again; they keep their wait", "error", err)
	}
	return s, nil
}

// budgetSettledKey marks, in ai_setting, that the box's budget was settled when the default changed.
const budgetSettledKey = "budget_settled"

// settleBudget runs once, at the first start of a box with this default. A box that has a model and stored no setting of its own spent
// at most the earlier default: that number is written, so an update never raises what a box may spend. A box without a model, a fresh
// one too, takes the new default. A stored setting is left as it is.
func (s *Service) settleBudget(ctx context.Context, sn *snapshot) error {
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { //nolint:wrapcheck // wrapped below, or the store's own error
		now := s.cfg.Clock()
		r, err := tx.ExecContext(ctx, `INSERT INTO ai_setting (key, value, updated_at, updated_by) VALUES (?, '{}', ?, 'system') ON CONFLICT (key) DO NOTHING`,
			budgetSettledKey, store.FormatTS(now))
		if err != nil {
			return fmt.Errorf("ai: settle the budget: %w", err)
		}
		if first, _ := r.RowsAffected(); first == 0 || len(sn.profiles) == 0 {
			return nil
		}
		// its model was set up before the AI read log lines: the page says once that it does now
		if err := upsertSetting(ctx, tx, logsNoticeSetting, logsNotice{Open: true}, now, "system"); err != nil {
			return err
		}
		r, err = tx.ExecContext(ctx, `INSERT INTO ai_setting (key, value, updated_at, updated_by) VALUES ('config', ?, ?, 'system') ON CONFLICT (key) DO NOTHING`,
			fmt.Sprintf(`{"budget":%d,"monthly_budget":%d}`, earlierMonthlyBudget, earlierMonthlyBudget), store.FormatTS(now))
		if err != nil {
			return fmt.Errorf("ai: keep the budget: %w", err)
		}
		if kept, _ := r.RowsAffected(); kept == 1 {
			sn.cfg.MonthlyBudget = earlierMonthlyBudget
		}
		return nil
	})
}

// own is where the self-connection rule reads the addresses of Vedette itself.
func (s *Service) own() provider.OwnSources {
	return provider.OwnSources{Machine: s.cfg.BoxAddrs, Self: s.cfg.SelfAddrs, Via: s.cfg.Proxy}
}

// build makes the meter and the router of a snapshot and publishes it.
func (s *Service) build(sn *snapshot, loc *time.Location) error {
	meter, err := NewMeter(MeterConfig{Clock: s.cfg.Clock, Location: loc, GlobalCap: sn.cfg.MonthlyBudget, Tier: sn.cfg.Tier})
	if err != nil {
		return err
	}
	factory := s.cfg.Factory
	if factory == nil {
		factory = func(p Profile) (provider.Provider, error) { return p.provider(s.own()) }
	}
	router, err := NewRouter(RouterConfig{Profiles: sn.libProfiles(), Assignments: sn.assign, Meter: meter, Factory: factory, Calls: &s.calls, Now: s.cfg.Clock})
	if err != nil {
		return fmt.Errorf("saved settings: %w", err)
	}
	s.meter, s.router = meter, router
	s.snap.Store(sn)
	return nil
}

// Degraded is empty when the saved settings were loaded. Otherwise it says why they were not (no secret in it), and the service has
// no profiles and refuses every change.
func (s *Service) Degraded() string { return s.degraded }

func (s *Service) errDegraded() error {
	return apierr.New(http.StatusConflict, "ai_unavailable", "The saved AI settings could not be loaded, so nothing can be changed until that is fixed. The box log says why.")
}

func (s *Service) load(ctx context.Context) (*snapshot, error) {
	q := s.cfg.DB.Reader()
	sn := &snapshot{cfg: DefaultSettings(), assign: Assignments{Jobs: make(map[Job]Slot, len(Jobs()))}}

	var tests map[string]LastTest
	rows, err := q.QueryContext(ctx, `SELECT key, value FROM ai_setting WHERE key IN ('config', 'assign', 'profile_tests')`)
	if err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("settings: %w", err)
		}
		switch key {
		case "config":
			if err := json.Unmarshal([]byte(value), &sn.cfg); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("settings config: %w", err)
			}
		case "assign":
			var v struct {
				InternalOnly bool `json:"internal_only"`
			}
			if err := json.Unmarshal([]byte(value), &v); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("settings assign: %w", err)
			}
			sn.assign.InternalOnly = v.InternalOnly
		case "profile_tests":
			// what only a row shows: a value that cannot be read leaves every profile "not tested", it does not stop the module
			if json.Unmarshal([]byte(value), &tests) != nil {
				tests = nil
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("settings: %w", err)
	}
	_ = rows.Close()
	if err := sn.cfg.validate(); err != nil {
		return nil, err
	}

	prof, err := q.QueryContext(ctx, `SELECT id, name, kind, api_style, base_url, model, secret_id, key_last4, location, own_limit FROM ai_profile ORDER BY rowid`)
	if err != nil {
		return nil, fmt.Errorf("profiles: %w", err)
	}
	type raw struct {
		p        Profile
		secretID sql.NullString
		last4    sql.NullString
		limit    sql.NullInt64
	}
	var raws []raw
	for prof.Next() {
		var r raw
		var style, loc string
		if err := prof.Scan(&r.p.ID, &r.p.Name, &r.p.Kind, &style, &r.p.BaseURL, &r.p.Model, &r.secretID, &r.last4, &loc, &r.limit); err != nil {
			_ = prof.Close()
			return nil, fmt.Errorf("profiles: %w", err)
		}
		r.p.APIStyle, r.p.Location, r.p.MonthlyBudget = provider.APIStyle(style), Location(loc), int(r.limit.Int64) // NULL: no own limit
		raws = append(raws, r)
	}
	if err := prof.Err(); err != nil {
		_ = prof.Close()
		return nil, fmt.Errorf("profiles: %w", err)
	}
	_ = prof.Close()
	for _, r := range raws {
		st := stored{Profile: r.p}
		if t, ok := tests[r.p.ID]; ok {
			st.lastTest = &t
		}
		if r.secretID.Valid {
			key, err := s.cfg.Secrets.Open(ctx, q, r.secretID.String, secretPurpose)
			if secrets.IsWrongKey(err) {
				// #847: sealed under another master key. The profile loads without it (listed, never called) instead of the whole module
				// starting degraded, so it can still be edited with the key typed again, or deleted.
				st.KeyLost, st.secretID, st.lostLast4 = true, r.secretID.String, r.last4.String
				s.cfg.Log.WarnContext(ctx, "ai: the saved API key of a profile cannot be opened with this box's master key (restored without the decryption key, or the key file was made again); the profile is not used until its key is entered again", "profile", r.p.ID)
				sn.profiles = append(sn.profiles, st)
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("profile %s: key: %w", r.p.ID, err)
			}
			st.APIKey, st.secretID = provider.NewSecret(string(key)), r.secretID.String
		}
		sn.profiles = append(sn.profiles, st)
	}

	asg, err := q.QueryContext(ctx, `SELECT job, primary_profile_id, fallback_profile_id FROM ai_assignment`)
	if err != nil {
		return nil, fmt.Errorf("assignments: %w", err)
	}
	defer func() { _ = asg.Close() }()
	for asg.Next() {
		var job string
		var pri, fb sql.NullString
		if err := asg.Scan(&job, &pri, &fb); err != nil {
			return nil, fmt.Errorf("assignments: %w", err)
		}
		sn.assign.Jobs[Job(job)] = Slot{Primary: pri.String, Fallback: fb.String}
	}
	if err := asg.Err(); err != nil {
		return nil, fmt.Errorf("assignments: %w", err)
	}
	return sn, nil
}

// apply hands a committed snapshot to the router and publishes it. The state was checked before it was written, so SetConfig
// cannot refuse it; if it does anyway the box keeps the previous router state, logs, and the caller reports an internal error.
func (s *Service) apply(ctx context.Context, next *snapshot) error {
	if err := s.router.SetConfig(next.libProfiles(), next.assign); err != nil {
		s.cfg.Log.ErrorContext(ctx, "ai: a saved state was refused by the router", "error", err)
		return fmt.Errorf("ai: apply settings: %w", err)
	}
	s.snap.Store(next)
	s.settingsChanged()
	return nil
}

// OnSettingsChanged sets what runs after the AI settings changed (the budget, the research share or mode, the automatic reading, a
// profile or the job routing): the binary resumes the research worker of findings with it, so a raised budget goes on at once.
func (s *Service) OnSettingsChanged(fn func()) { s.settingsHook.Store(&fn) }

func (s *Service) settingsChanged() {
	if fn := s.settingsHook.Load(); fn != nil && *fn != nil {
		(*fn)()
	}
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func upsertSetting(ctx context.Context, tx *sql.Tx, key string, v any, now time.Time, who string) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("ai: encode setting %s: %w", key, err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ai_setting (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		key, string(raw), store.FormatTS(now), who)
	if err != nil {
		return fmt.Errorf("ai: save setting %s: %w", key, err)
	}
	return nil
}

func (s *Service) auditTx(ctx context.Context, tx *sql.Tx, who, action, target, detail string) error {
	return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: who, Action: action, Target: target, Detail: detail})
}

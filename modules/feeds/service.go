package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/orgtime"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
)

// secretPurpose is the core/secrets purpose of a feed credential (DATA_MODEL 5.4).
const secretPurpose = "feeds_source.secret"

// ModuleGate says whether a module is on; modreg.Registry satisfies it.
type ModuleGate interface {
	Enabled(id string) bool
}

// Publisher puts a module event on the bus: *events.Bus satisfies it, so wiring passes the real bus; nil drops events.
type Publisher interface {
	Publish(ctx context.Context, evs ...events.Event) error
}

// Event names and payloads (CONTRACT "Events"). Consumers: inventory, scan, notify.
const (
	EventNewKEV        = "feeds.vuln.new_kev"
	EventVulnUpdated   = "feeds.vuln.updated"
	EventSyncBaseline  = "feeds.sync.baseline"
	EventRangesUpdated = "feeds.ranges.updated"
)

// RangesUpdatedEvent is published after a pull of the NVD affected versions (nvd-kev) changed the entries of
// some CVEs: findings must match the devices again. First is true when the table was empty before (the first fill:
// like the baseline, nothing it causes is news).
type RangesUpdatedEvent struct {
	CVEs  []string `json:"cves"`
	First bool     `json:"first"`
	// Catalogue: the pull also changed the ranges of a CVE on no exploited list (NVD's or a CVE record's): CVEs names none of them,
	// and findings' match pass, the one reader of those CVEs, runs again. CVEs may be empty then.
	Catalogue bool `json:"catalogue,omitempty"`
}

// SyncBaselineEvent is published once, instead of one NewKEVEvent per CVE, when the first pull of the CISA list
// fills an empty database. Subscribers recompute everything once; notify sends nothing for it.
type SyncBaselineEvent struct {
	Source string `json:"source"` // "cisa-kev"
	Count  int    `json:"count"`  // CVEs the pull added
}

// NewKEVEvent is published once for each CVE the box has never seen before (POST-1).
type NewKEVEvent struct {
	CVE         string `json:"cve"`
	Vendor      string `json:"vendor"`
	Product     string `json:"product"`
	HasTemplate bool   `json:"has_template"`
	DateAdded   string `json:"date_added"`
}

// VulnUpdatedEvent lists CVEs whose stored data changed (vendor, product, dates, ransomware flag, template).
type VulnUpdatedEvent struct {
	CVEs []string `json:"cves"`
}

// Deps is what the module needs from the rest of the box.
type Deps struct {
	DB      *store.DB
	Secrets *secrets.Store
	Audit   *audit.Log
	Modules ModuleGate
	Log     *slog.Logger
	// Inventory is optional: nil, or the inventory module being off, means INV-10 (you_have null).
	Inventory Inventory
	// Events is optional (nil drops events).
	Events Publisher
	// Fetcher does every pull; the zero value works (guarded client). Set Version for the User-Agent.
	Fetcher Fetcher
	// KEVPrimary and KEVFallback are the two addresses of the CISA list; empty means the built-in CISA address and
	// KEVMirrorURL. Tests point them at fake servers. The fallback applies only while the feed still uses KEVPrimary.
	KEVPrimary, KEVFallback string
	// Clock is time.Now when nil; tests inject a fake.
	Clock func() time.Time
	// Zone is the organization's time zone the times of alerts are written in (orgtime); nil: UTC.
	Zone orgtime.Source
	// Pins lists the CVEs an open finding references: the catalogue keeps them whatever their age (the retention rule). nil: none.
	// They are only kept, never asked of a source by id.
	Pins func(ctx context.Context) ([]string, error)
	// Reach says what the last pass of the match over every device read (the CVEs of its match set, the products the devices run and
	// whether a product is one): the catalogue keeps, for a week after a pass counted it, an older CVE of those products, and reads the
	// CVE Program's and NVD's whole lists once to load them (the old tier, oldtier.go). ok is false until a pass counted every device
	// since the box started. nil: no old tier (tests, a box without findings).
	Reach func(ctx context.Context) (Reach, bool, error)
	// Attacked lists the CVEs this box's intrusion alerts named since a time, with their first and latest alert (the ids module's
	// alerts, through wiring): the reporting window keeps such a CVE for 12 months after its latest alert (SignalAttackedHere). nil:
	// none (no intrusion detection).
	Attacked func(ctx context.Context, since time.Time) ([]AttackSeen, error)
	// DataDir is where the module keeps work files (the CVE Program's daily archive while it downloads); "": the system's
	// temporary folder.
	DataDir string
	// Alert sends a notice to the admins through notify (the CISA list cannot be updated, critical; it is up to date again, and the
	// notices of the other sources, kevwatch.go and sourcewatch.go: not critical). id names the alert; notify does not dedupe such notices once sent, so the watch records an alert before it queues it.
	// ErrAlertOff (notify off) makes the watch try again later. nil: no alerts (tests, a box without notify).
	Alert func(ctx context.Context, id, title, text string, critical bool) error
	// Schedules saves a source's schedule when it is created (core/schedule Service.EnsureTx). nil: sources have none, so only the
	// first pull and the retries after a failure pull them (tests).
	Schedules SchedulePort
	// Wake starts the named pull job of the module now (JobPull, JobPullHeavy), as core/jobs Scheduler.Wake does: nothing when the job
	// is running already, which then picks the request up at its next turn (lanes.go). nil: the jobs run on their timers only, and a
	// CISA list load pulls the NVD and CVE records of its new entries itself (tests).
	Wake func(job string)
	// VerifyRelease checks a detached minisign signature over a statement the module built from a file it downloaded, with the release
	// keys or the feed key pinned in the build (wiring: internal/release's VerifyFeedContent): the OpenJDK facts (lines_openjdk.go) are read only after it
	// accepts their signature. nil: such a source is refused (tests that do not read it).
	VerifyRelease func(msg, sig []byte) error
	// OpenCVEs are the CVEs of the box's open findings (wiring: findings.OpenCVEs): a scheduled pull holds a release of a project
	// feed that would take away what an abnormal share of them stand on (guard.go). nil: no release is held (tests).
	OpenCVEs func(ctx context.Context) (map[string]bool, error)
	// OlderLoaded is told after a load of older CVEs from the CVE pack stored something for products OlderFor or ReachMoved named (and
	// again when NVD's changes since the pack changed them): the devices are matched again. nil: nobody is told (tests).
	OlderLoaded func(ctx context.Context)
}

// Service is the module: the pull logic, the jobs and the data the handlers read. Build it with NewService,
// call Seed once after the migrations, then hand FeedHandlers(s) to the composite handler and Jobs() to the scheduler.
type Service struct {
	Deps
	st *Store

	heldTold sync.Map // the held project feed releases already told to the administrators (guard.go), by notice id
	mu       sync.Mutex
	locks    map[string]*feedGate // one pull at a time per feed; entries live while a pull holds or waits

	reqMu    sync.Mutex
	requests map[string]pullRequest // the pulls asked for (Fetch all, a CISA list load), by feed (lanes.go)

	seedMu sync.Mutex
	seeded bool

	refused sync.Map // the sources whose last failed pull in this run was an answer of the source (netback.go)

	unknownLogged atomic.Bool // the "waiting for the box's addresses" debug line is written once

	afterChunk func(chunk int) // tests: runs after each chunk of an indicator list has committed

	needMu     sync.Mutex // guards needSeen and needAt: which distributions the devices run, as readiness last read them
	needSeen   map[string]bool
	needAt     time.Time
	storedMu   sync.Mutex // guards stored: how many CVEs of nvd-recent's window are in, once storedOK (recentHave)
	stored     int
	storedOK   bool
	idleMu     sync.Mutex
	distroIdle map[string]bool // The distribution feeds the last check found no device for

	started         time.Time    // when this service was built: the start of the box, for the old tier's fallback (pruneReachOf)
	oldTierFallback atomic.Bool  // the last prune ran the plain rule because no pass counted every device (said in nvd-recent's note)
	oldTierAsked    atomic.Int64 // when askOldTier last asked for the pull that starts a fill of the old tier (unix ns; 0: never)

	pack     packGate  // the CVE pack: whether the pulls wait for it, and the loads of older CVEs asked for (cvepack_load.go, cvepack_older.go)
	packSeam *packSeam // tests: the pack's address and the feed addresses it stands for (nil: the real ones)

	nvdMu    sync.Mutex
	nvdAsked map[string]time.Time // when each CVE was last asked of NVD by id (fetchMissing)
	nvd      *nvdRun              // the NVD pull running now, or paused to go on later; nil when none
	recent   *recentProgress      // where an unfinished nvd-recent pull stands, for its progress line; nil when none
	// recentAt is when a paused nvd-recent pull goes on: the retry time NVD's busy answer set (review r2 #6 of #802); zero when it goes
	// on at the next check.
	recentAt time.Time
	// nvd429At is when NVD last answered 429 to a request of this box; historyBacklog says the last pull of nvd-fix-history left CVEs
	// waiting (both under nvdMu).
	nvd429At       time.Time
	historyBacklog bool

	held heldCache // what each feed of heldNotes holds, counted when its row is read

	identity identityGate // the identity index's rebuild a pull asked for (identityAfterPull)

	advMu sync.Mutex
	adv   map[string]*advisoryMemory // per vendor feed: what the box read of each advisory (readAdvisories)
	// oracle is what the box read of each document of Oracle's CSAF feed (buildOracleLines), under advMu.
	oracle *oracleMemory
	// vexList is Red Hat's list of VEX documents as the last good pull of redhat-vex read it (vexListingOf), under advMu.
	vexList *vexListing
	// osvGo is what the box read at the last good pull of the Go advisories (buildOSVLines), under advMu.
	osvGo *osvMemory

	nvdGateMu   sync.Mutex
	nvdNext     time.Time // the earliest time the next NVD request of a feed may start (nvdSlot, review r1 #5)
	nvdBookedAt time.Time // the clock reading the last slot was booked at: a later reading before it is a clock stepped back

	wait             func(ctx context.Context, d time.Duration) error // tests: replaces the real waits of the NVD pull
	free             func(dir string) (int64, bool)                   // tests: replaces the free disk space the CVE records download checks
	afterMirrorBatch func(next int)                                   // tests: runs after each batch of NVD's copy has committed
	afterPackWrite   func(took time.Duration)                         // tests: runs after each transaction of a load from the CVE pack
	afterPackBatch   func(next int)                                   // tests: runs after each batch of the CVE pack has committed
	mirror           *mirrorSeam                                      // tests: the addresses of NVD's copy on GitHub (nil: the real ones)
	claimSeed        map[string][]claimDoc                            // tests: replaces the release's seed of exploitation claims (nil: the release's)
}

// NewService checks the dependencies.
func NewService(d Deps) (*Service, error) {
	switch {
	case d.DB == nil || d.Secrets == nil || d.Audit == nil || d.Modules == nil || d.Log == nil:
		return nil, errors.New("feeds: DB, Secrets, Audit, Modules and Log are required")
	}
	if d.Clock == nil {
		d.Clock = time.Now
	}
	st := NewStore(d.DB)
	st.zone = d.Zone
	return &Service{Deps: d, st: st, locks: map[string]*feedGate{}, started: d.Clock()}, nil
}

// Store gives other modules the read methods (VulnByCVE, VulnsByProductKey, HasTemplate, IOCLookup, KevPairs).
func (s *Service) Store() *Store { return s.st }

// Seed merges the built-in feeds into the database. Call it after the migrations, every start.
func (s *Service) Seed(ctx context.Context) error {
	if err := s.st.SeedBuiltins(ctx, s.Clock()); err != nil {
		return err
	}
	if s.Schedules == nil {
		return nil
	}
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error { // a source without a schedule gets its default; one a person set is left alone
		for _, b := range BuiltinSources() {
			if err := s.ensureSchedule(ctx, tx, b.ID, b.IntervalHours, corerun.System); err != nil {
				return err
			}
		}
		return nil
	})
}

// pinned is the CVEs an open finding references (Deps.Pins): the catalogue keeps them whatever their age.
func (s *Service) pinned(ctx context.Context) ([]string, error) {
	if s.Pins == nil {
		return nil, nil
	}
	got, err := s.Pins(ctx)
	if err != nil {
		return nil, fmt.Errorf("feeds: the CVEs open findings reference: %w", err)
	}
	return got, nil
}

// maintain applies the retention rules (Store.maintain, pruneCatalogue). A failure to learn the pinned CVEs skips the catalogue's
// pruning this time: nothing is ever dropped from under an open finding.
func (s *Service) maintain(ctx context.Context, now time.Time) error {
	if err := s.st.maintain(ctx, now); err != nil {
		return err
	}
	if err := s.noteAlerts(ctx, now); err != nil { // before the prune: an alert keeps its CVE in the window, so no note, no prune
		return fmt.Errorf("feeds: note the CVEs of the intrusion alerts: %w", err)
	}
	pinned, err := s.pinned(ctx)
	if err != nil {
		return err
	}
	return s.prune(ctx, now, pinned)
}

// prune is the retention rule with the old tier: Deps.Reach says which older CVEs a pass counted.
func (s *Service) prune(ctx context.Context, now time.Time, pinned []string) error {
	if wait, err := s.packPruneWaits(ctx, now); err != nil || wait {
		return err
	}
	reach, err := s.pruneReachOf(ctx, now)
	if err != nil {
		return err
	}
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error { return pruneCatalogueTier(ctx, tx, now, pinned, reach) })
}

func (s *Service) now() time.Time { return s.Clock().UTC() }

// inventoryOn is INV-10: the inventory is used only when it exists and its module is on.
func (s *Service) inventoryOn() bool { return s.Inventory != nil && s.Modules.Enabled("inventory") }

func (s *Service) publish(ctx context.Context, name string, payload any) {
	if s.Events == nil {
		return
	}
	if err := s.Events.Publish(ctx, events.Event{Name: name, Data: payload}); err != nil {
		s.Log.WarnContext(ctx, "publishing an event failed", "event", name, "error", err)
	}
}

// feedGate is the pull of one feed: done is open while a pull runs (closed when it ends, so the callers that joined
// it go on); refs counts the pulls holding or waiting for it, so the entry can be dropped when the last one is done.
type feedGate struct {
	done chan struct{}
	refs int
}

// lockFeed takes the pull lock of a feed. When another pull of the feed holds it, the caller joins that pull: it
// waits for it to end (or for ctx) and gets joined true without the lock, so a second "Fetch now" or a job tick
// during a pull never starts a second pull (two NVD pulls 0.3 s apart got HTTP 503). The returned func
// releases the lock.
func (s *Service) lockFeed(ctx context.Context, id string) (release func(), joined bool, err error) {
	s.mu.Lock()
	g := s.locks[id]
	if g == nil {
		g = &feedGate{}
		s.locks[id] = g
	}
	g.refs++
	drop := func() { // under s.mu
		if g.refs--; g.refs == 0 {
			delete(s.locks, id)
		}
	}
	if g.done == nil {
		g.done = make(chan struct{})
		s.mu.Unlock()
		return func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			close(g.done)
			g.done = nil
			drop()
		}, false, nil
	}
	done := g.done
	s.mu.Unlock()
	select {
	case <-done:
		joined = true
	case <-ctx.Done():
		err = ctx.Err()
	}
	s.mu.Lock()
	drop()
	s.mu.Unlock()
	return nil, joined, err
}

// busy reports whether a pull of the feed is running now.
func (s *Service) busy(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.locks[id]
	return g != nil && g.done != nil
}

// ready seeds the built-in feeds the first time a request or a pull needs them (once, with the caller context), so
// start-up needs no context of its own. Seed stays callable directly (tests, tools).
func (s *Service) ready(ctx context.Context) error {
	s.seedMu.Lock()
	defer s.seedMu.Unlock()
	if s.seeded {
		return nil
	}
	if err := s.Seed(ctx); err != nil {
		return err
	}
	s.learnWindowsReleases(ctx) // The last good list; a helper table never stops the feeds (review r1 L2)
	s.askListingParse(ctx)
	s.askLineEnds(ctx)
	s.seeded = true
	return nil
}

func (s *Service) sources(ctx context.Context) ([]sourceRow, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	return s.st.sources(ctx)
}

// declareDevice asks the inventory for the manual device of "I have it" (S-FEED-2, INV-14) inside tx and records the
// device's id on the answer, once (the "I have this" scope is that device's only).
func (s *Service) declareDevice(ctx context.Context, tx *sql.Tx, actor, key string, v VulnRow) error {
	d := ManualDevice{Kind: KindOf(key), Vendor: v.Vendor, Product: v.Product, Display: DisplayOf(v.Vendor, v.Product), Key: key}
	id, err := s.Inventory.AddManualDevice(ctx, tx, actor, d)
	if err != nil {
		return fmt.Errorf("feeds: add manual device: %w", err)
	}
	if id == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE feeds_weekly_answer SET device_id = ? WHERE key = ? AND device_id IS NULL`, id, key); err != nil {
		return fmt.Errorf("feeds: record the declared device: %w", err)
	}
	return nil
}

// HaveWindow is how far before the answered entry "I have this" reaches back: the 7 days of "This week" on Home, so the
// other entries of that product the same week also become findings.
const HaveWindow = 7 * 24 * time.Hour

// reconcileDevices adds the "I have it" devices that were answered while the inventory was off, once it is on
// (INV-14). Called by every pull tick. A product no longer in the CISA list waits.
func (s *Service) reconcileDevices(ctx context.Context) error {
	if !s.inventoryOn() {
		return nil
	}
	keys, err := s.st.pendingDevices(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		vs, err := s.st.VulnsByProductKey(ctx, k)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(vs, func(v VulnRow) bool { return v.SourceID == "cisa-kev" })
		if i < 0 {
			continue
		}
		v := vs[i]
		err = writeDB(ctx, s.DB, func(tx *sql.Tx) error { // the inventory announces a declared device in this transaction
			var added int
			if err := tx.QueryRowContext(ctx, `SELECT device_added FROM feeds_weekly_answer WHERE key = ? AND answer = 'have'`, k).Scan(&added); err != nil || added != 0 {
				return nil // changed meanwhile
			}
			if err := s.declareDevice(ctx, tx, "system", k, v); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_weekly_answer SET device_added = 1 WHERE key = ?`, k); err != nil {
				return fmt.Errorf("feeds: mark device added: %w", err)
			}
			return s.Audit.Append(ctx, tx, audit.Entry{User: "system", Action: "feeds.weekly_device", Target: DisplayOf(v.Vendor, v.Product), Detail: "added after the inventory became available"})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// failLevel is the level of a failure the caller goes on after: an error, but only debug once ctx has ended (shutdown, the module
// turned off), where the failure is just the cancel reaching a read or a write.
func failLevel(ctx context.Context) slog.Level {
	if ctx.Err() != nil {
		return slog.LevelDebug
	}
	return slog.LevelError
}

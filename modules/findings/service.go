package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/lifecycle"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// ServiceConfig is what NewService needs; Publisher and Clock may be nil.
type ServiceConfig struct {
	DB        *store.DB
	Audit     *audit.Log
	Publisher Publisher // nil: no events
	Inventory Inventory
	Feeds     Feeds
	Log       *slog.Logger
	Clock     func() time.Time // nil: time.Now
	// Backlog marks the context of work whose findings are backlog, not news: Reconcile writes findings of KEV entries
	// older than RecentKEV under it, and the events written under the mark carry it in the event log (backlog is silent for notify).
	// nil: nothing is marked. The binary supplies core/events' WithBaseline.
	Backlog func(ctx context.Context) context.Context
	Zone    orgtime.Source // the organization's time zone, the days of instants the API sends are in it (orgtime); nil: UTC
	// Wake starts the match pass now (the job's wake-up); nil: a person cannot ask for a pass (RequestRematch).
	Wake func()
	// Identify has the inventory identify every device's software again (its forced catalogue pass), as actor, before a pass a
	// person asked for matches every device in full (runPass). nil: that pass only matches.
	Identify func(ctx context.Context, actor string) error
	// HaveSince maps the id of each device "I have this" on Home declared (feeds, S-FEED-2) to the product the customer
	// answered and the CISA date from which that version-less product is matched on that device (INV-11). Only
	// that one device is scoped, never the same product on other devices. nil: no such scope.
	HaveSince func(ctx context.Context) (map[string]Have, error)
	// Applied reports which of the findings have a mitigation item a person marked applied (mitigation's log): such a
	// finding counts as decided when a merge must keep one of two findings of a CVE. It reads through tx, the merge's own
	// transaction, so a merge sees what the same write changed before it. nil: none has.
	Applied func(ctx context.Context, tx *sql.Tx, findingIDs []string) (map[string]bool, error)
	// Lifecycle holds the other modules' parts of a device merge (core/lifecycle): when a merge folds two findings of one line into one,
	// their FindingFolded moves the rows they keep by finding id (mitigation, response) before the folded finding is deleted. nil: none.
	Lifecycle *lifecycle.Hooks
	// SafeCheck says whether a safe vulnerability check exists for a CVE: the binary answers from the template pack the scan
	// itself plans with (scan Pack.ForCVE), never the nuclei-templates feed flag, which is off on an offline box and lists
	// templates the pack does not ship. The Feeds port's KevInfo.HasTemplate is the same answer. nil: Vuln.HasTemplate as given.
	SafeCheck func(cve string) bool
	// Reached receives what a pass that counted every device read (Reach): feeds keeps, for the devices' software, the older CVEs it
	// names (feeds old tier). nil: nobody reads it.
	Reached func(Reach)
	// OlderLoading says a fill of the older CVEs of the devices' software is owed or under way (feeds Service.OldTierLoading), for the
	// coverage. nil: never.
	OlderLoading func(ctx context.Context) bool
	// OlderAwaited says whether the older CVEs of the products r names are on their way to the catalogue (feeds Service.OlderFor), and
	// starts their load when they are missing; false when they are in or cannot be brought now. It answers at once, and says true for a few
	// minutes at most. A device no match has read yet waits for them (olderwait.go); OlderLoaded is to be called when they are in. nil:
	// nothing is waited for.
	OlderAwaited func(ctx context.Context, r Reach) (bool, error)
	// Urgency is what the urgency pass rates findings with (UrgencySources); a nil Facts: the pass does not run.
	Urgency UrgencySources
	// Checker reads a possible CVE's references and asks the AI (possiblecheck.go); nil: no check of possible findings (the AI module
	// is off).
	Checker PossibleChecker
	// Identifier gives the AI's identification of software lines nothing else identifies its catalogue and its door to the AI
	// (aiidentity.go); nil: no identification (the AI module is off).
	Identifier Identifier
	// Makers proposes who made a package no catalogue names, from its package metadata (feeds' identity index, metaidentity.go); nil:
	// no identity from package metadata.
	Makers Makers
	// EventHead reads the event log's last event (core/events Bus.Head) and MatchPast says whether the findings.match reader is past an
	// event (Bus.Past): the outcome of a person's write (outcome.go) tells by them whether a device was matched past the write. nil: not
	// known (a match records no event, the reader never skips a device, and a pending outcome ends when its matches do).
	EventHead func(ctx context.Context) (int64, error)
	MatchPast func(seq int64) bool
	// OthersChanged says whether a device's software changed since a time by anyone but actor (a sensor, an agent, another person:
	// inventory's software history): the outcome of actor's write then says it includes other changes. nil: never.
	OthersChanged func(ctx context.Context, devices []string, since time.Time, actor string) (bool, error)
	// PendingFor says whether the event log holds events that ask a match of one of the devices that the findings.match reader has not
	// handled yet: a person's write then made, its outcome includes their change too (other_changes). nil: none known.
	PendingFor func(ctx context.Context, devices []string) (bool, error)
	// BaselineFor names the devices of devices for which the findings.match reader still has an event under the old-news mark
	// (events.WithBaseline, a first catalogue load): a person's write does not match them in the request, so their backlog stays old
	// news; the reader matches them under the mark and the outcome is pending. nil: none.
	BaselineFor func(ctx context.Context, devices []string) ([]string, error)
	// DataReady says the vulnerability data has loaded once (feeds' ExploitedListLoaded): before that a device that was never matched
	// waits for the data (check state waiting_data). nil: always ready.
	DataReady func(ctx context.Context) (bool, error)
	// DataLoad is DataReady with the sources it waits for (waiting) or stopped waiting for (gaveUp): a device waiting for data names them,
	// and a device checked without one names it (DeviceCheck.MissingData). Wins over DataReady when set.
	DataLoad func(ctx context.Context) (waiting, gaveUp []string, err error)
	// StartGate returns when matching may start after a start: the stored software lines are identified under this build's catalogue
	// (inventory's CatalogueSettled; immediately when the catalogue did not change). The match pass asks it before it matches, and the
	// match reader before it reads. An error (the wait ran out) is logged and the match goes on. nil: no wait.
	StartGate func(ctx context.Context) error
	// WaitingSince says, for each of the devices that the findings.match reader still has an event to match, when that event was
	// written (the device's check state is then checking, late after CheckLateAfter). nil: no device waits.
	WaitingSince func(ctx context.Context, devices []string) (map[string]time.Time, error)
	// Life is the service's life (the server's): every match, cut loose from its caller, still ends with it, so a stop does not wait for
	// a match a person's write left running. nil: never ends.
	Life context.Context
}

// Have is the scope of one device declared by "I have this" (INV-11): its software of KEV key Key that has no version
// matches only the CISA entries added on or after Since.
type Have struct {
	Key   string
	Since time.Time
}

// Service owns fnd_finding, fnd_finding_event and fnd_question. Every change of a finding goes through Transition and runs in one
// transaction with its events and its core_audit row (SYS-3); bus events go out after the commit.
type Service struct {
	// rematched counts the writes whose device read differently inside the write than when its match was computed (the match was
	// computed again): a measure that a device read twice compares equal, so the hourly pass stays on its fast path.
	rematched atomic.Int64
	cfg       ServiceConfig
	now       func() time.Time
	gen       atomic.Uint64                         // counts committed writes: GET /findings/overview computes a new answer when it moves (overview.go)
	pub       atomic.Pointer[publicHolder]          // External exposure's public issues (FindingHandlers.SetPublic, WithPublic); nil: none
	onChange  atomic.Pointer[func(context.Context)] // asks the overview for a new answer after each write (changed); nil until Home is served
	display   displayKept                           // each device's part of the derivations the display reads share (displaykept.go)
	stamps    stamps                                // each device's match stamp of its last full match (matchstamp.go)
	covers    covers                                // each device's decision coverage of its last full match, and the last pass's sum (coverage.go)
	// auditPairs: each device the pass counts is also checked for related pairs without a state (deviceCover.unanswered). Set by the
	// package's tests and the measurement build only: the check reads every pair a second time.
	auditPairs bool
	older      windowOut // the CVEs outside the reporting window the matches read: never researched (researchqueue.go)
	// gateShadow: the pass keeps the closing gate's report in memory (gateshadow.go, ShadowGate). Off by default.
	gateShadow atomic.Bool
	check      checkState          // the one check of possible findings at a time (possiblecheck.go)
	news       atomic.Bool         // feed news a reader could not hand on arrived: the job runs the pass once more (NoteNews)
	dataWatch  atomic.Bool         // a match held for the first data load watches for its end (datawait.go)
	heldLoad   atomic.Bool         // a match was held for the first data load and no pass counted every device since (firstLoadMark)
	olderWait  olderWait           // the new devices that wait for the older CVEs of their software (olderwait.go)
	lastPass   atomic.Int64        // how long the last match pass took, in ns (the estimate of a queued request)
	passes     atomic.Int64        // match passes ended since the service started (a device still unmatched after two is late)
	pass       passState           // the one match pass at a time, and a person's request for one (rematch.go)
	idCache    identityCache       // fnd_identity as the match reads it (aiidentity.go)
	ident      identityState       // the one identification run at a time (aiidentity.go)
	first      firstState          // the one first-match run at a time (firstmatch.go)
	passed     passedOver          // the devices to match again for a product chosen while they were matched (aiidentity.go)
	aiLines    aiLines             // the lines the identification or the first-match check asks the AI about now (aiidentity.go)
	community  communityState      // the shared research feed core received, and the one pass that applies it (community.go)
	sharedIDs  sharedIdentityState // the signed identity feed's identifications, in memory only (community_identity.go)
	matches    matchLedger         // each device's match lock, the matches a person's write waits for, each device's last match (outcome.go)
	matchWait  time.Duration       // how long Settle waits for its matches; 0: MatchWait (tests set less)
	// waitDone, when set, ends Settle's wait instead of matchWait's timer (tests end it on a state, not a clock)
	waitDone func() <-chan time.Time
}

// NewService returns the service. DB, Audit, Inventory, Feeds and Log are required.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.DB == nil || cfg.Audit == nil || cfg.Inventory == nil || cfg.Feeds == nil || cfg.Log == nil {
		return nil, fmt.Errorf("findings: creating service: DB, Audit, Inventory, Feeds and Log are required")
	}
	now := cfg.Clock
	if now == nil {
		now = time.Now
	}
	svc := &Service{cfg: cfg, now: now}
	svc.cfg.Inventory = aiInventory{Inventory: cfg.Inventory, s: svc} // every match reads the AI's identifications (aiidentity.go)
	svc.watchParts()
	return svc, nil
}

// life is ServiceConfig.Life, or a context that never ends.
func (s *Service) life() context.Context {
	if s.cfg.Life == nil {
		return context.Background()
	}
	return s.cfg.Life
}

// eventWriteTimeout bounds how long a handler of an incoming event (OnMatchChanged) waits for the one writer and writes, each write
// on its own (write). The bus gives a handler 5 s, but a long write elsewhere (the first KEV pull) holds the writer longer, and an
// event that failed at "store: begin: context deadline exceeded" is not delivered again. So these handlers run cut loose from the
// bus's deadline. Reading the device and the catalogue and computing the match are not the writer's wait: a large device on a small
// box takes longer than this, and a deadline counted from the start of the match failed it at every match. They are bounded by
// eventRunTimeout only (a caller that really goes away, on shutdown, is still cut there).
const (
	eventWriteTimeout = time.Minute
	eventRunTimeout   = 10 * time.Minute
)

// writeBoundKey marks a context whose writes are each bounded by eventWriteTimeout (write).
type writeBoundKey struct{}

func eventContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(store.Detach(ctx), eventRunTimeout)
	return context.WithValue(ctx, writeBoundKey{}, true), cancel
}

type event struct {
	name    string
	payload any
}

// write runs fn in a write transaction and writes the events fn emitted in the same transaction (core/events): they go out exactly
// when the change commits, whatever happens to the process after. Under the backlog mark (events.WithBaseline) they carry it.
func (s *Service) write(ctx context.Context, fn func(tx *sql.Tx, now time.Time, emit func(name string, payload any)) error) error {
	var events []event
	wctx := ctx
	if ctx.Value(writeBoundKey{}) != nil { // an event's handler: this write waits for the writer and runs within eventWriteTimeout
		var cancel context.CancelFunc
		wctx, cancel = context.WithTimeout(ctx, eventWriteTimeout)
		defer cancel()
	}
	err := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		events = events[:0]
		defer keepStatements(tx)()
		if err := fn(tx, s.now().UTC().Truncate(time.Millisecond), func(name string, payload any) { events = append(events, event{name, payload}) }); err != nil {
			return err
		}
		if s.cfg.Publisher == nil {
			return nil
		}
		for _, e := range events {
			if err := s.cfg.Publisher.AddTx(wctx, tx, e.name, e.payload); err != nil {
				return fmt.Errorf("findings: announce %s: %w", e.name, err)
			}
		}
		return nil
	})
	if err != nil {
		if werr := wctx.Err(); werr != nil && !errors.Is(err, werr) {
			// the deadline ended the transaction mid-way: its statements then fail as "closed"; say what ended it
			return fmt.Errorf("%w (%w)", werr, err)
		}
		return err
	}
	s.changed(ctx)
	return nil
}

// changed counts a committed change of the findings (Service.gen) and asks the overview for a new answer, if Home was served.
func (s *Service) changed(ctx context.Context) {
	s.gen.Add(1)
	if f := s.onChange.Load(); f != nil {
		(*f)(ctx)
	}
}

// step runs one trigger on one finding inside tx: Transition, the row and its events, an audit row for what a person or Vedette
// decided, and the bus events of the older read model. isNew says f has no row yet.
func (s *Service) step(ctx context.Context, tx *sql.Tx, f Finding, isNew bool, t Trigger, emit func(string, any)) (Finding, []Event, error) {
	g, evs, err := apply(ctx, tx, f, isNew, t)
	if err != nil || len(evs) == 0 {
		return g, evs, err
	}
	for _, e := range evs {
		user, action, detail := auditOf(g, e)
		if action == "" {
			continue
		}
		if err := s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: action, Target: g.ID, Detail: detail}); err != nil {
			return f, nil, err
		}
	}
	for _, e := range evs { // a check of a person's mitigation: told once, the finding stays mitigated
		if e.Kind == EvMitigationNotSeen || e.Kind == EvReviewDue {
			emit(EventMitigationCheck, mitigationCheckOf(g, e))
		}
	}
	if isNew {
		return g, evs, nil // the caller announces a new finding (CreatedEvent)
	}
	if e, ok := legacyEvent(f, g, evs); ok && Announced(g) && !raised(f, g) { // a rise: one notice, the caller's
		emit(EventStatusChanged, e)
	}
	return g, evs, nil
}

// auditOf is the audit row of one event: who, what a person did, and what Vedette decided by itself about the handling. "" for the
// rest (urgency, fix, detection edges: the finding's own history holds them). The row is the event's actor's, except a reopening that
// a person's version entry caused (they set the version back): that row is the person's and names them, as the handled row of their
// version change is theirs.
func auditOf(f Finding, e Event) (user, action, detail string) {
	action, detail = auditAction(f, e)
	user = e.Actor
	if e.Kind == EvReopened && e.Detail.By != "" {
		user, detail = e.Detail.By, detail+": the version was set back by "+e.Detail.By
	}
	return user, action, detail
}

// auditAction is the audit line of a finding's event: its action and a detail in words. The audit page and its CSV export show the
// detail as written, so every stored code (resolution, way, reason, basis) is said in words here, never as its code.
func auditAction(f Finding, e Event) (action, detail string) {
	d := e.Detail
	switch e.Kind {
	case EvCreated:
		detail = f.CVE + ": found, " + auditBasisWords(f.Basis)
		if d.Note != "" { // why it opened now: a newer reading replaced a person's version of the line (INV-6d)
			detail += ": " + d.Note
		}
		return "findings.created", detail
	case EvHandled:
		detail = f.CVE + ": " + resolutionWords(d.Resolution)
		if d.AcceptedUntil != "" {
			detail += " until " + d.AcceptedUntil
		}
		if w := viaWords(d); w != "" {
			detail += " (" + w + ")"
		}
		if d.Note != "" {
			detail += ": " + d.Note
		}
		return "findings.status", detail
	case EvReopened:
		detail = f.CVE + ": reopened (" + whyWords(d.Why) + ")"
		if d.Note != "" {
			detail += ": " + d.Note
		}
		return "findings.status", detail
	case EvAcceptanceExpire:
		return "findings.status", f.CVE + ": risk acceptance by " + d.From + " until " + d.AcceptedUntil + " expired"
	case EvMitigationNotSeen:
		return "findings.mitigation_not_seen", f.CVE + ": marked mitigated, but " + d.Note + " (" + d.ReadingAt + "); it stays mitigated"
	case EvReviewDue:
		return "findings.mitigation_review_due", f.CVE + ": the mitigation by " + d.From + " is due for review (" + d.AcceptedUntil + "); it stays mitigated"
	case EvConfirmed:
		if e.Actor != SystemUser {
			return "findings.confirm", f.CVE + ": confirmed by " + e.Actor + ": " + d.Note
		}
	case EvUnconfirmed:
		if e.Actor != SystemUser {
			return "findings.unconfirm", f.CVE + ": confirmation undone by " + e.Actor
		}
	}
	return "", ""
}

// codeWords says an unknown code (an open vocabulary may grow) as words: "some_new_way" → "some new way".
func codeWords(code string) string { return strings.ReplaceAll(code, "_", " ") }

// auditBasisWords says what a new finding rests on, for its audit line.
func auditBasisWords(b DetectionBasis) string {
	switch b {
	case DetectScan:
		return "a safe check confirmed it"
	case DetectDeviceVersion:
		return "from the version the device reports"
	case DetectPackage:
		return "from the distribution package release"
	case DetectBannerVersion:
		return "from a version in a network banner"
	case DetectStatement:
		return "from a version a person entered"
	case DetectPerson:
		return "a person said it is affected"
	}
	return "from " + codeWords(string(b))
}

func resolutionWords(r Resolution) string {
	switch r {
	case ResolutionPatched:
		return "patched"
	case ResolutionMitigated:
		return "mitigated"
	case ResolutionAccepted:
		return "risk accepted"
	case ResolutionFalsePositive:
		return "a false positive"
	case ResolutionNotRelevant:
		return "not relevant"
	}
	return codeWords(string(r))
}

// viaWords says how a finding was handled; "" when a person marked it (the audit line's user names them).
func viaWords(d EventDetail) string {
	switch d.Via {
	case ViaPerson, "":
		return ""
	case ViaVersionMoved:
		if d.FromVersion != "" {
			return "the version moved from " + d.FromVersion + " to " + d.ToVersion
		}
		return "the version moved past the affected ones"
	case ViaSoftwareRemoved:
		return "the software is gone from the device"
	case ViaDistroFixed:
		return "the distribution says the installed package is fixed"
	case ViaScanClear:
		return "a safe check came back clear"
	case ViaDataCorrected:
		return "Vedette corrected its match; nothing changed on the device"
	case ViaOutsideWindow:
		return "the CVE is outside the reporting window: older than 12 months and not exploited in the wild; nothing changed on the device"
	case ViaSharedWithdrawn:
		return "the shared research that alone found it was corrected or removed; the CVE is undecided again on this line"
	case ViaNotInstalled:
		return "a person said the software is not installed"
	}
	return codeWords(string(d.Via))
}

func whyWords(why string) string {
	switch why {
	case WhyStillDetected:
		return "a newer reading still shows the affected version"
	case WhyDetectedAgain:
		return "found again after Vedette had closed it"
	case WhyAcceptanceExpired:
		return "the accepted risk reached its last day"
	case WhyPerson:
		return "a person reopened it"
	case WhyUndecided:
		return "undecided: a question about it is open"
	}
	return codeWords(why)
}

func questionWords(k QuestionKind) string {
	switch k {
	case QuestionVersionNeeded:
		return "which version the software runs"
	case QuestionPlatform:
		return "which platform the device runs"
	case QuestionPackageRelease:
		return "which package release is installed"
	case QuestionNotComparable:
		return "its version cannot be compared with the affected versions"
	case QuestionNoRangeData:
		return "the CVE names the product but gives no versions that decide this one"
	case QuestionOlderLine:
		return "the vendor names fixes only for newer releases than the device's"
	case QuestionNothingToCheck:
		return "Vedette knows no software or firmware the device runs"
	}
	return codeWords(string(k))
}

// questionAuditDetail is the detail of the audit line of a question: which CVE on which device, what happened to it, and the question.
func questionAuditDetail(x Question, what string) string {
	detail := "on " + x.AssetID + ": " + what + " (the question: " + questionWords(x.Kind) + ")"
	if x.CVE != "" {
		detail = x.CVE + " " + detail
	}
	return detail
}

// Get returns one finding in the older read model, or an error wrapping ErrNotFound.
func (s *Service) Get(ctx context.Context, id string) (Record, error) {
	f, err := loadFinding(ctx, s.cfg.DB.Reader(), id)
	if err != nil {
		return Record{}, err
	}
	recs, err := s.records(ctx, s.cfg.DB.Reader(), []Finding{f}, "f.id = ?", id)
	if err != nil {
		return Record{}, err
	}
	return recs[0], nil
}

// errNoDevice is the error of a read that names no device: there is no read of every finding of the box with its history.
var errNoDevice = errors.New("findings: a read of findings names a device")

// List returns the findings of one device, newest first, in the older read model.
func (s *Service) List(ctx context.Context, assetID string) ([]Record, error) {
	if assetID == "" {
		return nil, errNoDevice
	}
	q := s.cfg.DB.Reader()
	fs, err := findingsOf(ctx, q, assetID)
	if err != nil {
		return nil, err
	}
	return s.records(ctx, q, fs, "f.asset_id = ?1", assetID)
}

// Finding returns one finding, or an error wrapping ErrNotFound.
func (s *Service) Finding(ctx context.Context, id string) (Finding, error) {
	return loadFinding(ctx, s.cfg.DB.Reader(), id)
}

// Findings returns the findings of one device, newest first.
func (s *Service) Findings(ctx context.Context, assetID string) ([]Finding, error) {
	if assetID == "" {
		return nil, errNoDevice
	}
	return findingsOf(ctx, s.cfg.DB.Reader(), assetID)
}

// Events returns the history of one finding, oldest first.
func (s *Service) Events(ctx context.Context, id string) ([]Event, error) {
	m, err := eventsOf(ctx, s.cfg.DB.Reader(), "f.id = ?", id)
	return m[id], err
}

// Questions returns the questions of one device, or of every device when assetID is "".
func (s *Service) Questions(ctx context.Context, assetID string) ([]Question, error) {
	return questionsOf(ctx, s.cfg.DB.Reader(), assetID)
}

// records projects findings into the older read model, with their events (selected by where on fnd_finding f) and the CVSS band.
func (s *Service) records(ctx context.Context, q querier, fs []Finding, where string, args ...any) ([]Record, error) {
	if len(fs) == 0 {
		return nil, nil
	}
	evs, err := eventsOf(ctx, q, where, args...)
	if err != nil {
		return nil, err
	}
	cves := make([]string, 0, len(fs))
	for _, f := range fs {
		cves = append(cves, f.CVE)
	}
	slices.Sort(cves)
	scores, err := s.cfg.Feeds.CVSS(ctx, slices.Compact(cves))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading the CVSS scores", "error", err)
		scores = nil
	}
	out := make([]Record, len(fs))
	for i, f := range fs {
		var band Severity
		if c, ok := scores[f.CVE]; ok {
			band = bandOf(c)
		}
		out[i] = record(f, evs[f.ID], band)
	}
	return out, nil
}

// ignoredDevices is the set of devices a person ignored: their findings stay as they are, and every reader of open findings leaves
// them out (an attribute of the device, never a change of its findings).
func (s *Service) ignoredDevices(ctx context.Context) (map[string]bool, error) {
	ids, err := s.cfg.Inventory.IgnoredIDs(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the ignored devices: %w", err)
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// CountByAsset returns how many findings each device has, every state included: the number inventory shows as findings_count, which
// is also what deleting the device deletes (DeviceDeleted). One grouped read; a device with none is absent.
func (s *Service) CountByAsset(ctx context.Context) (map[string]int, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT asset_id, count(*) FROM fnd_finding GROUP BY asset_id`)
	if err != nil {
		return nil, fmt.Errorf("findings: count by asset: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("findings: count by asset: %w", err)
		}
		out[id] = n
	}
	return out, rows.Err()
}

// UpsertResult says what one match write did.
type UpsertResult struct {
	Created []string // ids of the findings created
	Touched int      // findings detected again (open or handled)
	// Closed counts the findings Vedette handled because the data no longer detects them (patched or corrected).
	Closed int
	// Reopened counts the findings that opened again (detected again after Vedette closed them, or still detected after a person
	// marked them patched).
	Reopened int
	// Questions counts the questions the device has after the write.
	Questions int
}

// OnMatchChanged matches a device again: it reads the device and the exploited list and matches them (PRE-1), under the device's lock
// (outcome.go: one match of a device at a time). An unknown device is ErrUnknownAsset. The findings.match reader matches through
// MatchForEvents, a person's write through Settle.
func (s *Service) OnMatchChanged(ctx context.Context, assetID string) (UpsertResult, error) {
	return s.matchLogged(ctx, assetID, matchCause{name: causeFindings})
}

// matchDevice is one match of a device (OnMatchChanged), its caller holding the device's lock and ctx cut loose (eventContext).
// read says what the write does when the device reads differently inside it (rereadMode).
func (s *Service) matchDevice(ctx context.Context, assetID string, read rereadMode) (res UpsertResult, err error) {
	defer s.wakeResearch() // a new possible CVE, or a changed record, is researched now
	ctx, ph := withPhases(ctx)
	defer func() {
		if t := ph.total(); t >= slowMatch || err != nil && !errors.Is(err, ErrUnknownAsset) && !errors.Is(err, errDeviceMoved) {
			s.cfg.Log.WarnContext(ctx, "findings: a device's match was slow or failed", "device", assetID, "ms", t.Milliseconds(), "steps", ph.String(),
				"error", fmt.Sprint(err))
		}
	}()
	a, ok, err := s.cfg.Inventory.MatchInput(ctx, assetID)
	if err != nil {
		return UpsertResult{}, fmt.Errorf("findings: reading the device to match: %w", err)
	}
	if !ok {
		s.olderWait.done(assetID)
		return UpsertResult{}, fmt.Errorf("findings: matching device %q: %w", assetID, ErrUnknownAsset)
	}
	if s.holdForData(ctx) { // the first data load has not ended: nothing is written; the pass matches the device once it has (datawait.go)
		return UpsertResult{}, nil
	}
	ctx = s.firstLoadMark(ctx) // a match between the load's end and the first complete pass: the load's findings are old news
	ph.mark("device")
	pinned, err := s.pinnedCVEs(ctx, assetID)
	if err != nil {
		return UpsertResult{}, err
	}
	scope := NewMatchScope([]Asset{a}, pinned)
	if s.holdForOlder(ctx, assetID, scope) { // a new device whose older CVEs are on their way: nothing is written; matched once they are in
		return UpsertResult{}, nil
	}
	defer s.olderWait.done(assetID)
	win, err := s.matchSet(ctx, scope, assetID)
	if err != nil {
		return UpsertResult{}, fmt.Errorf("findings: reading the catalogue: %w", err)
	}
	ph.mark("catalogue")
	s.older.note(win.vulns, false)
	dev := win.set().forDevice(a)
	a.winList, a.windowLines = dev, win.hold.linesOf(a.ID)
	ph.mark("entries")
	res, err = s.upsert(ctx, a, dev, cveSet(win.vulns), nil, read)
	if err != nil {
		return res, err
	}
	// The device's findings are rated at once: one this write created enters its layer as news (a new finding is recent).
	if _, err := s.RateUrgency(ctx, assetID); err != nil {
		return res, err
	}
	ph.mark("urgency")
	return res, nil
}

// UpsertFromMatch matches the device's software against vulns and writes the result through Transition (applyMatch): a detected
// (CVE, software line) is created or detected again, a finding of a CVE of vulns that is no longer detected goes away the way the
// data says (patched with credit, or corrected), and the device's questions are rewritten.
func (s *Service) UpsertFromMatch(ctx context.Context, a Asset, vulns []Vuln) (UpsertResult, error) {
	return s.upsert(ctx, a, vulns, cveSet(vulns), nil, readOnce)
}

// upsert is UpsertFromMatch. whole, when not nil, is the match of the whole exploited list, whose questions the device's become
// instead of the ones this vulns list gives: Reconcile writes the backlog and the recent entries in two writes, each of which
// replaces them.
func (s *Service) upsert(ctx context.Context, a Asset, vulns []Vuln, judged map[string]bool, whole *MatchResult, reread rereadMode) (UpsertResult, error) {
	return s.upsertPart(ctx, a, vulns, judged, whole, reread, nil)
}

// rereadMode says whether a write reads the device again inside itself, and what it does when the device changed since its match was
// computed (a report or a person's edit arrived meanwhile).
type rereadMode uint8

const (
	readOnce      rereadMode = iota // the device given is matched as it is
	rereadRetry                     // changed: nothing is written, errDeviceMoved; the caller reads the device and matches it again, the writer free meanwhile
	rereadInWrite                   // changed: matched again inside the write, which holds the box's one writer that long (the last resort: it always ends)
)

// errDeviceMoved: the device changed while its match was computed, so nothing was written (rereadRetry).
var errDeviceMoved = errors.New("the device changed while it was matched")

// partMatch is the device's readings of the whole list (devMatch) and the entries of it a write compares (vulns of upsertPart).
type partMatch struct {
	dm    *devMatch
	idx   []int
	whole bool // vulns are all of dm's entries (idx is not set)
	// Set by the write: wrote (it ran: the device was neither ignored nor gone), changed (the device read differently inside it, so
	// its match was computed again for the newer reading) and rows (the device's findings and questions as the write left them).
	wrote, changed bool
	rows           deviceRows
}

// match is MatchAsset(a, vulns, have, now) for the part, from the readings already made (the part's vulns are dm's entries idx and
// the device is dm's).
func (p *partMatch) match(have map[string]bool) MatchResult {
	idx := p.idx
	if idx == nil && !p.whole {
		idx = []int{} // an empty part matches nothing (result reads nil as the whole list)
	}
	return p.dm.result(idx, have)
}

// upsertPart is upsert; pre, when not nil, holds the readings the device's match of vulns is assembled from instead of matching again
// (the match pass reads every entry once for its two writes and its questions). reread says what becomes of a device that changed
// since it was matched.
func (s *Service) upsertPart(ctx context.Context, a Asset, vulns []Vuln, judged map[string]bool, whole *MatchResult, reread rereadMode, pre *partMatch) (UpsertResult, error) {
	var since map[string]Have
	if s.cfg.HaveSince != nil {
		var err error
		if since, err = s.cfg.HaveSince(ctx); err != nil {
			return UpsertResult{}, fmt.Errorf("findings: reading the products answered on Home: %w", err)
		}
	}
	haveOf := func(fs []Finding) map[string]bool {
		out := make(map[string]bool, len(fs))
		for _, f := range fs {
			out[f.CVE] = true
		}
		return out
	}
	// The match is computed before the write, against the findings the device has now, so the writer is held only for the writing;
	// a finding created meanwhile (a safe check) or moved to another line makes the write assemble it again from the same readings.
	ph := phasesOf(ctx)
	before, err := findingsOf(ctx, s.cfg.DB.Reader(), a.ID)
	if err != nil {
		return UpsertResult{}, err
	}
	haveBefore := haveOf(before)
	readings := pre
	if readings == nil {
		readings = &partMatch{dm: newDevMatch(a, vulns, s.now()), whole: true}
	}
	matched := readings.match(haveBefore)
	ph.mark("match")
	var res UpsertResult
	named := false // the products chosen for its lines moved meanwhile, and the match stands for the older ones (sameReading)
	err = s.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		ph.mark("writer_wait")
		defer ph.mark("write")
		res, named = UpsertResult{}, false
		// A match read before a person ignored the device writes nothing; asked inside the write.
		if ig, err := s.cfg.Inventory.IsIgnored(ctx, a.ID); err != nil {
			return fmt.Errorf("findings: reading whether the device is ignored: %w", err)
		} else if ig {
			return nil
		}
		// The device as the inventory holds it now: no inventory write can commit while this write runs, so a reading that arrived
		// after the match was computed (a device that reported its update meanwhile) is matched here, never overwritten by an older one.
		changed := false
		if reread != readOnce {
			fresh, ok, err := s.cfg.Inventory.MatchInput(ctx, a.ID)
			if err != nil {
				return fmt.Errorf("findings: reading the device: %w", err)
			}
			if !ok {
				return nil // deleted (or ignored) since the match was computed
			}
			fresh.winList, fresh.windowLines = a.winList, a.windowLines
			// who rejected a product and whether a shared identification is gone say how a finding closes, not what matches: as they are now
			a.rejectedBy, a.sharedGone = fresh.rejectedBy, fresh.sharedGone
			var same bool
			same, named = sameReading(a, fresh, before)
			if changed = !same; changed && reread == rereadRetry {
				return errDeviceMoved // before anything is written
			}
			if changed {
				a = fresh // its entries stay the ones read for the older reading: a product it did not run waits for the next pass
			}
		}
		// findings on a line inventory gave to another device go with it, before the device's findings are read (followline.go)
		if err := s.followLines(ctx, tx, a); err != nil {
			return err
		}
		// findings on a source part go to the line that stands for it, folded with its own, before the device's findings are read
		// (sourceparts.go): every step that follows reads one finding per flaw of the source package
		if err := s.foldSourceParts(ctx, tx, a); err != nil {
			return err
		}
		existing, err := findingsOf(ctx, tx, a.ID)
		if err != nil {
			return err
		}
		have := haveOf(existing)
		switch {
		case changed:
			matched = MatchAsset(a, vulns, have, now)
		case !maps.Equal(have, haveBefore):
			matched = readings.match(have)
		}
		if changed {
			s.rematched.Add(1)
			s.cfg.Log.InfoContext(ctx, "findings: a device kept changing while it was matched; it was matched inside the write", "device", a.ID)
			// the entries were chosen for the older reading: only the CVEs this write compares are judged (a CVE another device
			// brought into the set never closes a finding this reading may make), and the questions are those of the whole match
			mine := cveSet(vulns)
			judged = maps.Clone(judged)
			maps.DeleteFunc(judged, func(c string, _ bool) bool { return !mine[c] })
			if whole != nil {
				w := MatchAsset(a, a.winList, nil, now)
				whole = &w
			}
		}
		m := haveScope(a, vulns, matched, since, have, now)
		qm := m
		if whole != nil {
			qm = *whole
		}
		// when the device was matched before this match: a person's value a newer reading replaced since is news to it (replacedNote)
		before, err := lastChecked(ctx, tx, a.ID)
		if err != nil {
			return err
		}
		a.checkedBefore = before
		// every match path ends here: the device was checked now, with what the whole match of it could read (a pass writes the device in two
		// parts, each with the whole match's reading)
		if err := noteChecked(ctx, tx, a, qm, now); err != nil {
			return err
		}
		// the shadow of a pass's match; not of one computed again for a newer reading (MatchAsset records none)
		r, err := s.applyMatch(ctx, tx, a, vulns, judged, m, qm, existing, now, emit, pre != nil && pre.dm.report && !changed)
		res = r
		if err != nil || pre == nil {
			return err
		}
		rows, err := readDeviceRows(ctx, tx, a.ID)
		pre.wrote, pre.changed, pre.rows = err == nil, changed, rows
		return err
	})
	if err != nil {
		return UpsertResult{}, err
	}
	if reread != readOnce {
		s.passOver(a.ID, named)
	}
	return res, nil
}

// sameReading says the match of a, a device as it was read before, stands for fresh, the device as it reads now: nothing of it differs
// but the products chosen for its lines (named: some do). A run of the identification stores a few names every few seconds, and a device
// with hundreds of programs takes longer than that to match: it was matched again for every answer, at last inside the write. The match
// is right for what it read, as one that ended a moment earlier would be, and the device is matched again for its new products (passOver).
// Two things are a change of the device: a product a person said the line is not (their word counts at once: the match would open a
// finding on it), and, on a line with a finding of fs (the device's) that rests on a chosen product, a product chosen meanwhile (it may
// be what holds the finding, which would close and open again).
func sameReading(a, fresh Asset, fs []Finding) (same, named bool) {
	if len(a.Software) == len(fresh.Software) {
		fresh.Software = slices.Clone(fresh.Software)
		for i := range fresh.Software {
			was, now := a.Software[i].AIProduct, fresh.Software[i].AIProduct
			if was != nil && was.meta != "" || now != nil && now.meta != "" || reflect.DeepEqual(was, now) {
				continue // what the package's own metadata names, or nothing new
			}
			if was != nil && fresh.rejectedBy[nameKey{was.Publisher, was.Name}][productid.NormKey(was.Vendor, was.Product)] != "" {
				continue
			}
			if now != nil && slices.ContainsFunc(fs, func(f Finding) bool {
				return f.SoftwareID == fresh.Software[i].ID && f.Evidence != nil && f.Evidence.Identity != nil && weakMethod(f.Evidence.Identity.Method)
			}) {
				continue
			}
			fresh.Software[i].AIProduct, named = was, true
		}
	}
	same = reflect.DeepEqual(fresh, a)
	return same, same && named
}

// haveScope drops the matches that "I have this" on Home does not cover (INV-11). On the one device "I have this"
// declared, a software row with no version and the answered KEV key is matched only against CISA entries added on or
// after the scope's date: older entries are not the customer's to handle unless they type the version, and then the
// version decides. Every other device, and every other row of that device, is matched as usual. An entry with no known
// date is kept. The matcher itself is unchanged; this is the customer's own scope.
//
// The matcher gives a version-less row no finding per CVE (only the "add the version" item). "I have this" is the
// customer asking to be alerted about this product without a version, so on the declared device the entries of the
// answered key from the scope's date on (or with no date) become product findings (medium) again; the older ones stay
// in the item only.
func haveScope(a Asset, vulns []Vuln, m MatchResult, since map[string]Have, have map[string]bool, now time.Time) MatchResult {
	h, ok := since[a.ID]
	if !ok {
		return m
	}
	key := productid.NormalizeKey(h.Key)
	scoped := map[string]Software{} // software rows under the scope
	for _, sw := range a.Software {
		if strings.TrimSpace(sw.Version) != "" {
			continue
		}
		for _, k := range sw.KevKeys {
			if productid.NormalizeKey(k) == key {
				scoped[sw.ID] = sw
			}
		}
	}
	if len(scoped) == 0 {
		return m
	}
	byCVE := make(map[string]Vuln, len(vulns))
	for _, v := range vulns {
		byCVE[v.CVE] = v
	}
	inScope := func(sw, cve string) bool {
		_, ok := scoped[sw]
		d := byCVE[cve].DateAdded
		return ok && (d.IsZero() || !d.Before(h.Since))
	}
	keep := func(ms []Match) []Match {
		out := ms[:0:0]
		for _, x := range ms {
			if _, ok := scoped[x.SoftwareID]; ok && !inScope(x.SoftwareID, x.CVE) {
				continue
			}
			out = append(out, x)
		}
		return out
	}
	out := m // every other part of the match as it is (the pairs a rule ruled out among them: a person's answer to one holds)
	out.New, out.Existing, out.NameOnly = keep(m.New), keep(m.Existing), nil
	taken := map[string]bool{}
	for _, x := range append(append([]Match{}, out.New...), out.Existing...) {
		taken[x.CVE] = true
	}
	// A scoped version-less row whose CVE no version could decide is name-only; the customer asked to be
	// told about it, so it is listed like the "add the version" ones below, and not closed
	var asked []VersionNeeded
	for _, x := range m.NameOnly {
		if _, ok := scoped[x.SoftwareID]; ok && inScope(x.SoftwareID, x.CVE) && !taken[x.CVE] {
			asked = append(asked, VersionNeeded{SoftwareID: x.SoftwareID, CVEs: []string{x.CVE}})
			continue
		}
		out.NameOnly = append(out.NameOnly, x)
	}
	for _, x := range slices.Concat(m.Aged, out.NameOnly) { // dropped on another row of the same product; not re-added here (#803)
		taken[x.CVE] = true
	}
	name := clean(a.Name)
	for _, n := range slices.Concat(m.NeedVersion, asked) {
		for _, cve := range n.CVEs {
			if taken[cve] || !inScope(n.SoftwareID, cve) {
				continue
			}
			taken[cve] = true
			sw := clean(scoped[n.SoftwareID].Display)
			x := Match{CVE: cve, SoftwareID: n.SoftwareID, SoftwareDisplay: sw, Basis: BasisProduct, Confidence: ConfProduct, Severity: SeverityMedium,
				Evidence: Evidence{CheckedAt: now, Summary: fmt.Sprintf("%s runs %s, version not given. You asked on Home to be told about this product, so this new exploited entry is listed; add the version to check it.", name, sw)}}
			if have[cve] {
				out.Existing = append(out.Existing, x)
			} else {
				out.New = append(out.New, x)
			}
		}
	}
	return out
}

// ConfirmFromScan records a positive safe check for a CVE on a device (PRE-2). The check is about the software line the CVE is on
// (scanLine: the line the matcher reads the entry on, when the device has one): that line's finding is detected with basis scan,
// verified scan, at the version the line reads now; a finding on no line takes the line; a device with no such line gets a finding on
// no line. The scan's evidence is checked and truncated like any untrusted reply. It returns the finding in the older read model.
func (s *Service) ConfirmFromScan(ctx context.Context, assetID, cve string, ev Evidence) (Record, error) {
	if !ValidCVE(cve) {
		return Record{}, fmt.Errorf("findings: confirming from scan: %w", ErrInvalidCVE)
	}
	if ev.Template == "" || len(ev.Template) > maxTemplate || !isText(ev.Template, ev.Summary, ev.Request, ev.Response) {
		return Record{}, fmt.Errorf("findings: confirming from scan: %w", ErrInvalidEvidence)
	}
	ev.Summary, ev.Request, ev.Response = truncate(ev.Summary), truncate(ev.Request), truncate(ev.Response)
	line, version, productKey, err := s.scanLine(ctx, assetID, cve)
	if err != nil {
		return Record{}, err
	}
	urgency := UrgencyUpdate
	if kev, err := s.cfg.Feeds.KevInfo(ctx, []string{cve}); err != nil {
		return Record{}, fmt.Errorf("findings: reading the exploited lists: %w", err)
	} else if _, ok := kev[cve]; ok {
		urgency = UrgencyExploited
	}
	var id string
	err = s.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		// A scan that started before a person ignored the device confirms nothing on it
		if ig, err := s.cfg.Inventory.IsIgnored(ctx, assetID); err != nil {
			return fmt.Errorf("findings: reading whether the device is ignored: %w", err)
		} else if ig {
			return nil
		}
		if ev.CheckedAt.IsZero() {
			ev.CheckedAt = now
		}
		fs, err := queryFindings(ctx, tx, `asset_id = ? AND cve = ?`, assetID, cve)
		if err != nil {
			return err
		}
		var onLine, noLine *Finding
		for i := range fs {
			switch fs[i].SoftwareID {
			case line:
				onLine = &fs[i]
			case "":
				noLine = &fs[i]
			}
		}
		var f Finding
		isNew := false
		switch {
		case onLine != nil && noLine != nil && line != "":
			if f, err = s.absorbNoLine(ctx, tx, *noLine, *onLine); err != nil {
				return err
			}
		case onLine != nil:
			f = *onLine
		case noLine != nil:
			f = *noLine // it takes the line, when there is one (TrDetected)
		case line == "" && len(fs) > 0:
			f = fs[0] // the matcher names no line for the CVE: the finding the device has
		default:
			known, err := s.cfg.Inventory.Assets(ctx, []string{assetID})
			if err != nil {
				return fmt.Errorf("findings: reading the device: %w", err)
			}
			if _, ok := known[assetID]; !ok {
				return fmt.Errorf("findings: confirming from scan on device %q: %w", assetID, ErrUnknownAsset)
			}
			f, isNew = Finding{ID: store.NewID("f"), AssetID: assetID, CVE: cve}, true
		}
		e := ev
		d := Detection{SoftwareID: line, Basis: DetectScan, Verified: VerifiedScan, RangeOrigin: RangeScan, MatchedVersion: version,
			Evidence: &e, ReadAt: ev.CheckedAt, Urgency: urgency}
		if !isNew {
			d.RangeOrigin = f.RangeOrigin
			if s.rates() {
				d.Urgency = 0 // the urgency pass that follows rates and tells a rise
			}
		} else {
			d.ProductKey = productKey
		}
		g, _, err := s.step(ctx, tx, f, isNew, Trigger{Kind: TrDetected, At: now, Detection: d}, emit)
		if err != nil {
			return err
		}
		switch {
		case isNew && Announced(g):
			emit(EventCreated, CreatedEvent{FindingID: g.ID, AssetID: g.AssetID, CVE: g.CVE, Severity: SeverityHigh, Basis: BasisScan})
		case !isNew && raised(f, g): // its CVE joined an exploited list since it was made: one alert of the rise
			emit(EventUrgencyRaised, raisedEvent(f, g, SeverityHigh))
		}
		id = g.ID
		return nil
	})
	if err != nil {
		return Record{}, err
	}
	if id == "" {
		return Record{}, nil
	}
	if _, err := s.RateUrgency(ctx, assetID); err != nil { // the check is saved: its record is the answer; the hourly pass rates it
		s.cfg.Log.WarnContext(ctx, "findings: rating urgency after a safe check failed", "device", assetID, "error", err)
	}
	return s.Get(ctx, id)
}

// scanLine is the software line of the device a safe check of the CVE is about: the line the matcher reads the entry on (a match,
// a proof, or a row it could not decide), with the version it matches on now (the package release when the line has one) and its
// product. "" when the device has none, or the entry is not on the exploited list.
func (s *Service) scanLine(ctx context.Context, assetID, cve string) (line, version, product string, err error) {
	a, m, ok, err := s.matchOne(ctx, assetID, cve)
	if err != nil || !ok {
		return "", "", "", err
	}
	var ids []string
	for _, x := range slices.Concat(m.New, m.Existing) {
		ids = append(ids, x.SoftwareID)
		for _, l := range x.Lines {
			ids = append(ids, l.SoftwareID)
		}
	}
	for _, x := range slices.Concat(m.NotAffected, m.NameOnly, m.Aged, m.Unlisted, m.Asked) {
		ids = append(ids, x.SoftwareID)
	}
	for _, n := range m.NeedVersion {
		ids = append(ids, n.SoftwareID)
	}
	lines := deviceLines(a)
	for _, id := range ids {
		if l, ok := lines[storedLine(id)]; ok && storedLine(id) != "" {
			v := l.reading.Version
			if l.reading.Pkg != "" {
				v = l.reading.Pkg
			}
			return l.sw.ID, v, productKey(l.sw), nil
		}
	}
	return "", "", "", nil
}

// matchOne matches the device against one entry of the exploited list, as if the device had a finding of it (so a proof names its
// line too); a Windows build's month is read from the whole list. ok is false when the device is gone or ignored, or the entry is
// not on the list.
func (s *Service) matchOne(ctx context.Context, assetID, cve string) (Asset, MatchResult, bool, error) {
	a, ok, err := s.cfg.Inventory.MatchInput(ctx, assetID)
	if err != nil {
		return Asset{}, MatchResult{}, false, fmt.Errorf("findings: reading the device: %w", err)
	}
	if !ok {
		return Asset{}, MatchResult{}, false, nil
	}
	win, err := s.matchSet(ctx, NewMatchScope([]Asset{a}, []string{cve}), assetID)
	if err != nil {
		return Asset{}, MatchResult{}, false, fmt.Errorf("findings: reading the catalogue: %w", err)
	}
	dev := win.set().forDevice(a)
	a.windowLines = win.hold.linesOf(a.ID)
	i := slices.IndexFunc(dev, func(v Vuln) bool { return v.CVE == cve })
	if i < 0 {
		return Asset{}, MatchResult{}, false, nil
	}
	a.winList = dev
	return a, MatchAsset(a, dev[i:i+1], map[string]bool{cve: true}, s.now()), true, nil
}

// Handle marks findings of one device handled by a person, with one note (POST /findings/handle): all of ids must be findings of one
// device (else ErrManyDevices). A finding that already has this handling is skipped. One event and one audit row per finding, all
// or nothing.
func (s *Service) Handle(ctx context.Context, ids []string, res Resolution, note string, until time.Time, user string) (handled, skipped int, err error) {
	r, err := s.handle(ctx, ids, res, note, until, user, handleOpts{})
	return r.handled, r.skipped, err
}

// HandleConfirmed is Handle after the person saw what still contradicts their "patched" (ErrStillReported) and keeps it.
func (s *Service) HandleConfirmed(ctx context.Context, ids []string, res Resolution, note string, until time.Time, user string) (handled, skipped int, err error) {
	r, err := s.handle(ctx, ids, res, note, until, user, handleOpts{confirm: true})
	return r.handled, r.skipped, err
}

// handleOpts are how a handle request is written (POST /findings/handle): confirm keeps "patched" against a reading
// (ErrStillReported); notExploited (exclude_exploited, a bulk offer made before the person saw what is exploited now) leaves out a
// finding that is exploited or under attack here (Finding.Exploited) when the request is written, counted in exploited and skipped:
// a person decides each one on its own. ports (portsGiven: the request names them, [] for none) are, on a mitigation, the TCP ports
// the measure closes, each an open port of one of the findings' lines (MitigationPorts; else ErrBadPorts): each finding keeps those of
// its own line; not given, every open port of each line (markTrigger).
type handleOpts struct {
	confirm, notExploited bool
	ports                 []int
	portsGiven            bool
}

// handleResult is what a handle request did: handled, skipped (already so, or left out as exploited: exploited), and on a mitigation
// the ports the handled findings are checked on, lowest first (empty: none, any network sighting counts; nil for another resolution).
type handleResult struct {
	handled, skipped, exploited int
	ports                       []int
}

// stillReported says the latest match still detects f on a version reading: the version the device (or a banner, or a person's entry)
// reports now is inside the affected range. A person's "patched" on it contradicts that evidence (contract M-3): it is said once with
// the evidence, and kept only when the person confirms it (the next reading that still shows the version opens it again).
func stillReported(f Finding) bool {
	if !f.Open() || !f.Detected || f.held() != "" || f.SoftwareID == "" || f.MatchedVersion == "" { // held: the data no longer detects it
		return false
	}
	switch f.Basis {
	case DetectDeviceVersion, DetectPackage, DetectBannerVersion, DetectStatement:
		return true
	}
	return false
}

// stillReportedError names the reading that still shows the affected version, for one finding or several.
func stillReportedError(fs []Finding) error {
	f := fs[0]
	what := "The latest reading"
	if r := f.Evidence; r != nil && r.Read != nil {
		switch src := r.Read.Source; {
		case src == SourceAgent || src == "osquery" || src == "wazuh" || src == "box":
			what = "The device's agent"
		case src == SourceSNMP:
			what = "The device's SNMP answer"
		case src == "manual":
			what = "The version entered for it"
		case f.Basis == DetectDeviceVersion:
			what = "The device's own announcement"
		case src != "":
			what = "The latest " + src + " reading"
		}
		if !r.Read.At.IsZero() {
			what += " (" + orgtime.CalendarDay(r.Read.At) + ")"
		}
	}
	if len(fs) == 1 {
		return &APIError{"still_reported", 409, fmt.Sprintf("%s still shows %s, inside the affected versions of %s. Mark it patched anyway if the device was updated after that: it opens again if the next reading still shows %s.",
			what, f.MatchedVersion, f.CVE, f.MatchedVersion)}
	}
	return &APIError{"still_reported", 409, fmt.Sprintf("%d of the selected findings are still reported by the device (%s shows %s): %s. Mark them patched anyway if the device was updated after that: they open again if the next reading still shows that version.",
		len(fs), what, f.MatchedVersion, shortCVEList(fs, stillListMax))}
}

// stillListMax is how many CVEs one still_reported answer names before "and N more".
const stillListMax = 5

// shortCVEList names the CVEs of fs, each once, in their order: at most n, then "and N more".
func shortCVEList(fs []Finding, n int) string {
	var cves []string
	for _, f := range fs {
		if !slices.Contains(cves, f.CVE) {
			cves = append(cves, f.CVE)
		}
	}
	if len(cves) <= n {
		return strings.Join(cves, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(cves[:n], ", "), len(cves)-n)
}

func (s *Service) handle(ctx context.Context, ids []string, res Resolution, note string, until time.Time, user string, o handleOpts) (out handleResult, err error) {
	if err := ValidUser(user); err != nil {
		return handleResult{}, err
	}
	uniq := uniqueIDs(ids)
	if len(uniq) == 0 || len(uniq) > MaxBulk {
		return handleResult{}, ErrTooMany
	}
	if o.portsGiven && res != ResolutionMitigated {
		return handleResult{}, ErrPortsNotMitig
	}
	var dev Asset // a mitigation's device, for the ports its lines answer on (one device per request: ErrManyDevices)
	devRead := false
	if res == ResolutionMitigated {
		if f, err := loadFinding(ctx, s.rd(ctx), uniq[0]); err == nil {
			dev, devRead = s.deviceForMark(ctx, f.AssetID)
		}
	}
	err = s.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		handled, skipped, exploited := 0, 0, 0
		var open, watched []int // the lines' open ports (to check the chosen ones against), and the ports the handled ones keep
		device := ""
		var still []Finding
		for _, id := range uniq {
			f, err := loadFinding(ctx, tx, id)
			if err != nil {
				return err
			}
			if device != "" && f.AssetID != device {
				return ErrManyDevices
			}
			device = f.AssetID
			if o.notExploited && f.Open() && f.Exploited() { // rated exploited or under attack since the offer: decided on its own
				exploited++
				skipped++
				continue
			}
			if res == ResolutionPatched && !o.confirm && stillReported(f) {
				still = append(still, f) // said after every other check of the request, and nothing is written
			}
			t := markTrigger(Trigger{Kind: TrHandle, At: now, Actor: user, Resolution: res, Note: note, Until: until}, f, dev, devRead)
			if o.portsGiven && t.PortsRead { // the person chose the ports the measure closes: this line keeps the ones it answers on
				open = append(open, t.Ports...)
				t.Ports = slices.DeleteFunc(slices.Clone(t.Ports), func(p int) bool { return !slices.Contains(o.ports, p) })
				t.PortsChosen = true
			}
			_, evs, err := s.step(ctx, tx, f, false, t, emit)
			if err != nil {
				return err
			}
			if len(evs) == 0 {
				skipped++
				continue
			}
			handled++
			watched = append(watched, t.Ports...)
		}
		if len(still) > 0 {
			return stillReportedError(still) // the write rolls back
		}
		if o.portsGiven && devRead && slices.ContainsFunc(o.ports, func(p int) bool { return !slices.Contains(open, p) }) {
			return ErrBadPorts // a port none of the lines answers on: the check would never see it (the write rolls back)
		}
		out = handleResult{handled: handled, skipped: skipped, exploited: exploited}
		if res == ResolutionMitigated {
			slices.Sort(watched)
			out.ports = append([]int{}, slices.Compact(watched)...)
		}
		return nil
	})
	if err != nil {
		return handleResult{}, err
	}
	if out.handled > 0 {
		s.wakeResearch() // a handled finding is no anchor: the possible CVEs it covered are researched now (deferred.go)
	}
	return out, nil
}

// LinePort is an open TCP port the software line of some of the findings asked about was read on over the network
// (POST /findings/mitigation-ports): the software read on it, how many of the findings have their line on it, its newest reading.
type LinePort struct {
	Port     int
	Software string
	Findings int
	SeenAt   time.Time
	Marked   bool // PortChoice.Remark: the mark of one of the findings watches it
}

// PortChoice is what the Close dialog's Mitigated offers (POST /findings/mitigation-ports): Read is false when the device could not
// be read now (a mark then takes no port); Remark, every finding is already marked mitigated and its mark names its ports, so marking
// it again offers the person's last choice (LinePort.Marked) and a port not marked is new since.
type PortChoice struct {
	Read, Remark bool
	Ports        []LinePort
}

// MitigationPorts are the open TCP ports the software lines of findings ids (one device, else ErrManyDevices) were read on over the
// network, lowest first: what the Close dialog's Mitigated offers as the ports the measure closes (handle's ports).
func (s *Service) MitigationPorts(ctx context.Context, ids []string) (PortChoice, error) {
	uniq := uniqueIDs(ids)
	if len(uniq) == 0 || len(uniq) > MaxBulk {
		return PortChoice{}, ErrTooMany
	}
	q := s.rd(ctx)
	var fs []Finding
	for _, id := range uniq {
		f, err := loadFinding(ctx, q, id)
		if err != nil {
			return PortChoice{}, err
		}
		if len(fs) > 0 && f.AssetID != fs[0].AssetID {
			return PortChoice{}, ErrManyDevices
		}
		fs = append(fs, f)
	}
	a, ok := s.deviceForMark(ctx, fs[0].AssetID)
	if !ok {
		return PortChoice{Ports: []LinePort{}}, nil
	}
	remark := !slices.ContainsFunc(fs, func(f Finding) bool {
		return f.State != StateHandled || f.Resolution != ResolutionMitigated || f.MitigationPorts == nil
	})
	byPort := map[int]*LinePort{}
	for _, f := range fs {
		mine := map[int]bool{}
		for _, sw := range a.Software {
			if f.SoftwareID == "" || sw.ID != f.SoftwareID {
				continue
			}
			for _, p := range sw.LinePorts {
				lp := byPort[p.Port]
				if lp == nil {
					lp = &LinePort{Port: p.Port, Software: softwareName(sw.Display, sw.Version)}
					byPort[p.Port] = lp
				}
				if p.SeenAt.After(lp.SeenAt) {
					lp.SeenAt = p.SeenAt
				}
				if !mine[p.Port] {
					mine[p.Port], lp.Findings = true, lp.Findings+1
				}
				lp.Marked = lp.Marked || remark && slices.Contains(portsOfMark(f), p.Port)
			}
		}
	}
	ports := make([]LinePort, 0, len(byPort))
	for _, lp := range byPort {
		ports = append(ports, *lp)
	}
	slices.SortFunc(ports, func(x, y LinePort) int { return x.Port - y.Port })
	return PortChoice{Read: true, Remark: remark, Ports: ports}, nil
}

// Reopen opens a handled finding again on a person's word (their handling was a mistake).
func (s *Service) Reopen(ctx context.Context, id, note, user string) (Finding, error) {
	return s.personStep(ctx, id, Trigger{Kind: TrReopen, Actor: user, Note: note})
}

// Verify confirms a finding that is not confirmed yet on a person's word; the note says what makes them sure. No bus event: a
// person's own click sends no notice and starts no response.
func (s *Service) Verify(ctx context.Context, id, note, user string) (Finding, error) {
	return s.personStep(ctx, id, Trigger{Kind: TrVerify, Actor: user, Note: note})
}

// Unverify takes back a person's own confirmation.
func (s *Service) Unverify(ctx context.Context, id, user string) (Finding, error) {
	return s.personStep(ctx, id, Trigger{Kind: TrUnverify, Actor: user})
}

// personStep runs a person's trigger on one finding in a write of its own.
func (s *Service) personStep(ctx context.Context, id string, t Trigger) (Finding, error) {
	if err := ValidUser(t.Actor); err != nil {
		return Finding{}, err
	}
	var out Finding
	err := s.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		f, err := loadFinding(ctx, tx, id)
		if err != nil {
			return err
		}
		t.At = now
		quiet := func(string, any) {}
		if t.Kind == TrReopen {
			quiet = emit
			if !f.Detected {
				if t.Via, t.FromVersion, t.ToVersion, err = lastGone(ctx, tx, f); err != nil {
					return err
				}
			}
			if t.Answered, err = answeredClose(ctx, tx, f); err != nil {
				return err
			}
		}
		out, _, err = s.step(ctx, tx, f, false, t, quiet)
		if err != nil || !t.Answered {
			return err
		}
		return s.takeBackAnswer(ctx, tx, f, t.Actor) // the reopen says the answer that closed it was wrong: its question is asked again
	})
	return out, err
}

// lastGone is how the data last said finding f went away: Vedette's own close when it closed it, else the newest no_longer_detected
// event (the data moved on while a person's handling held). "" when neither says.
func lastGone(ctx context.Context, q querier, f Finding) (Via, string, string, error) {
	if f.State == StateHandled && f.Via != ViaPerson {
		return f.Via, f.FromVersion, f.ToVersion, nil
	}
	evs, err := eventsOf(ctx, q, `f.id = ?`, f.ID)
	if err != nil {
		return "", "", "", err
	}
	for _, e := range slices.Backward(evs[f.ID]) {
		if e.Kind == EvNoLongerDetected && e.Detail.Why == WhyMitigationSilence {
			continue // a mitigation's own silence on the network: not how the flaw went away
		}
		if e.Kind == EvNoLongerDetected || e.Kind == EvHandled && e.Actor == SystemUser {
			return e.Detail.Via, e.Detail.FromVersion, e.Detail.ToVersion, nil
		}
	}
	return "", "", "", nil
}

// MaxBulk is how many findings one handle request may touch: a filtered list of a few hundred findings fits, and the one write
// transaction stays short.
const MaxBulk = 500

// ErrTooMany is a bulk change that names more than MaxBulk findings, or none (the API's 400 invalid).
var ErrTooMany = &APIError{"invalid", 400, fmt.Sprintf("Select between 1 and %d findings.", MaxBulk)}

// ErrManyDevices is a handle request whose findings are on more than one device: handling always applies to one device.
var ErrManyDevices = &APIError{"many_devices", 400, "Handle the findings of one device at a time."}

func uniqueIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

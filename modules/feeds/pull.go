package feeds

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/cvereadings"
	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/feedguard"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/winrel"
)

// Pull schedule.
const (
	// PullEvery is how often the pull job looks for feeds that are due. Each feed keeps its own interval and
	// back-off (State); this only bounds how late a due pull can start, so INV-9 (interval + 60 min) holds.
	PullEvery = 5 * time.Minute
	// pullBudget bounds one whole pull (an EPSS pull makes up to dozens of requests).
	pullBudget = 10 * time.Minute
)

// ErrFeedDisabled is returned by Fetch for a feed that is turned off (INV-8, FORBID-3).
var ErrFeedDisabled = errors.New("feeds: the feed is turned off")

// Jobs returns the module's jobs for the scheduler: the two pull jobs (lanes.go) and the CVE pack's (cvepack_load.go). The scheduler runs them only while the module is on.
func (s *Service) Jobs() []jobs.Job {
	return []jobs.Job{
		{Module: "feeds", Name: JobPull, Every: PullEvery, Run: s.RunPull, Limit: 6 * time.Hour}, // the first load over a slow line
		{Module: "feeds", Name: JobPullHeavy, Every: PullEvery, Run: s.RunPullHeavy, Limit: 24 * time.Hour},
		{Module: "feeds", Name: JobPack, Every: PullEvery, Run: s.RunPack, Limit: 6 * time.Hour},
	}
}

// RunPull is one run of the light lane (lanes.go): every enabled feed outside the heavy lane that is due (INV-8, INV-9: dueNow) is
// pulled in turn, the CISA list first. A failed pull is recorded on the feed and never fails the job; only a cancelled context or a
// database failure does.
func (s *Service) RunPull(ctx context.Context) error { return s.runLane(ctx, false) }

// RunPullHeavy is one run of the heavy lane (lanes.go): the NVD and CVE record pulls, in heavyRank order.
func (s *Service) RunPullHeavy(ctx context.Context) error { return s.runLane(ctx, true) }

// runLane pulls the lane's due feeds one after another, choosing the next one after each pull (nextPull), so a feed someone asks for
// meanwhile goes next and each decision reads the feed's row and the clock when its turn comes.
func (s *Service) runLane(ctx context.Context, heavy bool) error {
	run := newLaneRun()
	for {
		if err := s.runTurns(ctx, heavy, run); err != nil {
			return err
		}
		// a request that came while the lane did its closing work (Wake does nothing while a job runs) goes now, not 5 minutes later
		if _, more, err := s.nextPull(ctx, heavy, run); err != nil || !more {
			return err
		}
	}
}

// runTurns pulls the lane's due feeds one after another, then does the lane's closing work.
func (s *Service) runTurns(ctx context.Context, heavy bool, run *laneRun) error {
	var kevPulled *sourceRow
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !heavy {
			s.countOwed(ctx, false)
		}
		c, ok, err := s.nextPull(ctx, heavy, run)
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		if !c.after.IsZero() { // a waited-for feed whose pull ended at once: spaced, still before the others
			run.quick++
			if err := s.sleep(ctx, c.after.Sub(s.now())); err != nil {
				return err
			}
		}
		r := c.row
		started := s.now()
		run.done[c.key] = laneTurn{start: started, end: started}
		pctx := ctx
		if c.turn.urgentOnly { // only the records of the new entries, by ID: no download holds the list's alerts back
			pctx = context.WithValue(ctx, urgentOnlyKey{}, true)
		}
		row, err := s.pull(pctx, r.ID, "") // pull brings the NVD and CVE records after a CISA list load
		run.done[c.key] = laneTurn{start: started, end: s.now()}
		if r.ID == kevFeedID && err == nil {
			kevPulled = &row // Only the job's own checks count toward the run of both-failed checks
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrFeedDisabled) || errors.Is(err, ErrNotFound) { // changed since the list was read
			continue
		}
		if err != nil { // a database failure: the feed's own error state could not be written either
			s.Log.ErrorContext(ctx, "pulling a feed failed", "feed", r.ID, "error", err)
			continue
		}
	}
	if heavy { // the catalogue's pruning runs where the catalogue is written, never beside one of its pulls
		if err := s.maintain(ctx, s.now()); err != nil && ctx.Err() == nil { // a stop in the middle of it is a shutdown, not a failure
			s.Log.ErrorContext(ctx, "pruning feed data failed", "error", err)
		}
		return nil
	}
	if err := s.watchKEV(ctx, kevPulled); err != nil && ctx.Err() == nil { // After the pulls, so a box that was off pulls before it judges
		s.Log.ErrorContext(ctx, "the stale watch of the CISA list failed", "error", err)
	}
	if err := s.watchSources(ctx); err != nil && ctx.Err() == nil {
		s.Log.ErrorContext(ctx, "the stale watch of the sources failed", "error", err)
	}
	if err := s.reconcileDevices(ctx); err != nil && ctx.Err() == nil {
		s.Log.ErrorContext(ctx, "adding the devices of \"I have it\" failed", "error", err)
	}
	s.countOwed(ctx, true)
	return nil
}

// Fetch pulls one feed now (PRE-1: the feed is on; its address passes INV-2 inside the fetcher). A failed pull is
// recorded on the feed (status error) and is not an error here; ErrFeedDisabled and ErrNotFound are.
func (s *Service) Fetch(ctx context.Context, feedID string) error {
	_, err := s.pull(ctx, feedID, "")
	return err
}

// pullPlan is what a pull learned and has to write in one transaction (INV-3: nothing is written for a rejected pull).
type pullPlan struct {
	out outcome

	vulns        []Vuln
	replaceVulns bool
	hasVulns     bool

	templates    []Template
	hasTemplates bool

	nvd    []NVDRecord // nvd-kev: the records of the exploited-list selector, written into the catalogue
	hasNVD bool

	// kevRanges are the exploited-list CVEs whose ranges a pull of nvd-recent or cve-org changed (they write as they go), kevRangesFirst
	// whether none of them had an answer before the pull.
	kevRanges      []string
	kevRangesFirst bool
	// catalogueRanges: those pulls changed the ranges of a CVE on no exploited list (RangesUpdatedEvent.Catalogue).
	catalogueRanges bool

	iocs    []iocInput
	hasIOCs bool

	distro     []DistroFix     // the distribution feeds (distroFeeds): the feed's rows, replaced whole
	distroKEV  map[string]bool // the CISA list's CVEs: only their changed rows are news for findings
	distroKeep []string        // the packages and releases the rows were kept for (distroKeep); nil: redhat-vex, kept by no package
	hasDistro  bool
	vexMem     *vexMemory  // redhat-vex: what the box read of each document, written with the rows
	vexList    *vexListing // redhat-vex: the list the pull read, kept in memory once the rows are written
	// redhat-vex: the pull is part of the first load (no pull read every due document yet): its changed rows rematch as a baseline,
	// as the first pull's do, so the load's later parts send no alert either
	vexFirstLoad bool
	// distroListed is what the whole file lists for each release (DistroResult.Listed), stored with distroContentAt; nil for a feed
	// whose file states no rows of a release (feeds_distro_listed keeps what it had)
	distroListed    map[string]cveset.Set
	distroContentAt time.Time

	epssAll    []EPSSAllScore // epss-all: every CVE's score, written in chunks (applyEPSSAll)
	hasEPSSAll bool
	epssDay    string // epss-all: FIRST's day of the scores (YYYY-MM-DD), "" when the file does not say

	winRel    []winrel.Release // windows-releases: the releases Microsoft's pages list, replaced whole
	winRelUpd []winrel.Update  // windows-releases: the monthly updates of the pages read, replaced per release
	hasWinRel bool

	lines     []lineStatement   // nodejs-security-wg: what the line source states, replaced whole (applyLines)
	guard     *feedguard.Ledger // a project feed's hold ledger to store with what it gives (guard.go); nil: none
	factsHash string            // a project feed: the hash of the file and signature downloaded (factsHash)
	hasLines  bool
	// cve-readings: the file, applied as differences (applyReadings)
	readings    cvereadings.Readings
	hasReadings bool
	support     []lineSupport // endoflife-date: the line support of the catalogue's products, replaced whole (applySupport)
	releases    []releaseLine // endoflife-date: the release lines of every product it names by CPE, replaced whole (applyReleaseLines)
	hasSupport  bool

	history    []historyRead // nvd-fix-history: the change histories read, each CVE's rows replaced (applyFixHistory)
	hasHistory bool

	cnas       []cnaRow    // cve-cna-list: the CVE Program's CNAs, replaced whole (applyCNAList)
	cnaDomains []cnaDomain // and the identity index's contact rows of those that may be a vendor (applyIdentityContacts)
	hasCNAs    bool

	signals    []publicSignal // metasploit, exploit-db, poc-in-github: the index's CVEs, replaced whole (applyPublicSignals)
	hasSignals bool

	vendor    vendorRead // msrc, cisco-psirt, fortinet-psirt: the vendor's exploitation claims (applyVendorClaims)
	hasVendor bool
	lineMem   *oracleMemory   // oracle-cpu-csaf: what the box read of each document, kept once the statements are written
	vendorMem *advisoryMemory // cisco-psirt, fortinet-psirt: what the box read of each advisory, kept once the claims are written
}

func (s *Service) get(ctx context.Context, req Request) (*Response, error) {
	ctx, cancel := context.WithTimeout(ctx, DefaultFetchTimeout)
	defer cancel()
	return s.Fetcher.Fetch(ctx, req)
}

func (s *Service) authFor(ctx context.Context, src sourceRow) (Auth, error) {
	a := Auth{Type: src.Auth}
	if src.Auth == AuthNone || src.Auth == "" {
		return a, nil
	}
	if src.HeaderName != nil {
		a.HeaderName = *src.HeaderName
	}
	if src.Username != nil {
		a.Username = *src.Username
	}
	if src.SecretID == nil {
		return Auth{}, fail(ErrInvalidAuth, "The feed has no secret saved. Edit the feed and enter it again.")
	}
	plain, err := s.Secrets.Open(ctx, s.DB.Reader(), *src.SecretID, secretPurpose)
	if err != nil {
		s.Log.Log(ctx, failLevel(ctx), "opening a feed secret failed", "feed", src.ID, "error", err)
		return Auth{}, fail(ErrInvalidAuth, "The saved secret could not be read. Edit the feed and enter it again.")
	}
	sec, err := NewSecret(string(plain))
	if err != nil {
		return Auth{}, err
	}
	a.Secret = sec
	return a, nil
}

// userError is the sentence stored on a feed after a failed pull and shown in Settings -> Feeds: what
// went wrong, without addresses (they may carry a token) or internals.
func userError(err error, rawURL string) string {
	host := ""
	if u, perr := url.Parse(rawURL); perr == nil {
		host = u.Hostname()
	}
	var (
		fe  *Error
		se  *StatusError
		dns *net.DNSError
	)
	if e := outproxy.Reason(err); e != nil {
		return e.Msg
	}
	switch {
	case errors.As(err, &fe):
		return fe.Detail
	case errors.As(err, &se):
		return fmt.Sprintf("The source answered HTTP %d.", se.Code)
	case errors.Is(err, ErrBoxAddrsUnknown):
		return "Vedette does not know its own addresses yet, so it did not connect. It will try again at the next pull."
	case errors.Is(err, ErrOwnAddress):
		return ownText
	case errors.Is(err, ErrBlockedAddress):
		return blockedText
	case errors.Is(err, context.DeadlineExceeded):
		return "The source did not answer in time."
	case errors.As(err, &dns):
		return fmt.Sprintf("Could not resolve %s. Check the address.", host)
	}
	return fmt.Sprintf("Could not reach %s.", host)
}

// accepted turns a parse with no accepted row into an error, so a pull never replaces data with nothing.
func accepted(st Stats) error {
	if st.Accepted > 0 {
		return nil
	}
	if st.Rejected > 0 && len(st.Reasons) > 0 {
		return fail(ErrBadSample, "All %s rows were rejected: %s.", grouped(st.Rejected), mostOften(st.Reasons[0]))
	}
	return fail(ErrBadSample, "The feed returned no records.")
}

// note is the status line of an ok pull that dropped rows: the counts as the GUI writes numbers (fmtNumber,
// en-GB), the most common reason with one row of it as a sample (mostOften, INV-3) and why that is fine.
func note(st Stats) string {
	if st.Rejected == 0 {
		return ""
	}
	m := fmt.Sprintf("%s of %s rows were rejected.", grouped(st.Rejected), grouped(st.Accepted+st.Rejected))
	if len(st.Reasons) > 0 {
		m += fmt.Sprintf(" Most often: %s.", mostOften(st.Reasons[0]))
	}
	return m + " A few bad lines in a public list are normal; they are skipped."
}

// mostOften is a reason for the status line: its first row with the value shown (quoteVal: at most 40 UTF-16 units,
// unprintable runes as spaces, quoted), so the admin sees what was rejected; the masked template when
// there is no example ("other").
func mostOften(r Reason) string {
	if r.Example != "" {
		return r.Example
	}
	return r.Reason
}

// grouped writes n with a comma every three digits (185987 -> "185,987").
func grouped(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// build runs one pull of src against the network and the parsers and returns what to write. An error is the
// failure of the pull (its text goes through userError).
func (s *Service) build(ctx context.Context, src sourceRow) (pullPlan, error) {
	var p pullPlan
	dec, builtin := DecoderParser, Source{}
	if src.Builtin {
		b, ok := BuiltinByID(src.ID)
		if !ok {
			return p, fail(ErrBadConfig, "This built-in feed is no longer part of Vedette.")
		}
		dec, builtin = b.Decoder, b
	}
	switch dec {
	case DecoderNVD:
		return s.buildNVD(ctx, src, p)
	case DecoderCVEOrg:
		return s.buildCVERecords(ctx, src, p)
	case DecoderVulnCheck:
		return s.buildVulnCheck(ctx, src, p)
	case DecoderUbuntuOSV, DecoderUbuntuVEX, DecoderDebianTracker, DecoderAlpineOSV, DecoderRedHatOSV, DecoderAlmaOSV:
		return s.buildDistro(ctx, src, p, dec)
	case DecoderRedHatVEX:
		return s.buildRedHatVEX(ctx, src, p)
	case DecoderEPSSAll:
		return s.buildEPSSAll(ctx, src, p)
	case DecoderNVDRecent:
		return s.buildRecent(ctx, src, p)
	case DecoderWinRel:
		return s.buildWinRel(ctx, src, p)
	case DecoderCNAList:
		return s.buildCNAList(ctx, src, p)
	case DecoderNVDHistory:
		return s.buildFixHistory(ctx, src, p)
	case DecoderReadings:
		return s.buildReadings(ctx, src, p)
	case DecoderNodeLines, DecoderEOL, DecoderOracleCSAF, DecoderOSVGo, DecoderDotnet, DecoderAnnouncements, DecoderOpenJDK, DecoderBulletins, DecoderAdvisories:
		return s.buildLines(ctx, src, p, dec)
	case DecoderMetasploit, DecoderExploitDB, DecoderPoCGitHub:
		return s.buildPublicExploit(ctx, src, p, dec)
	case DecoderMSRC:
		return s.buildMSRC(ctx, src, p)
	case DecoderCisco:
		return s.buildCisco(ctx, src, p)
	case DecoderFortinet:
		return s.buildFortinet(ctx, src, p)
	case DecoderChrome, DecoderAndroid, DecoderRapid7, DecoderGTI:
		return s.buildTextClaims(ctx, src, p, dec)
	}
	auth, err := s.authFor(ctx, src)
	if err != nil {
		return p, err
	}
	if src.ID == kevFeedID && src.URL == s.kevPrimary() { // Both copies of the CISA list, every check
		return s.buildKEVBoth(ctx, src, p)
	}
	// Conditional only after a good pull: a list pulled every hour stays cheap with a 304.
	req := Request{URL: src.URL, Auth: auth}
	if src.Status == "ok" {
		req.ETag, req.LastModified = orEmpty(src.ETag), orEmpty(src.LastModified)
	}
	resp, err := s.get(ctx, req)
	if err != nil {
		return p, err
	}
	if resp.NotModified {
		p.out = outcome{OK: true, NotModified: true, ETag: req.ETag, LastModif: req.LastModified}
		return p, nil
	}
	p.out = outcome{OK: true, Bytes: len(resp.Body), ETag: resp.ETag, LastModif: resp.LastModified}
	switch dec {
	case DecoderKEV:
		cat, err := ParseKEV(resp.Body)
		if err != nil {
			return p, err
		}
		if err := accepted(cat.Stats); err != nil {
			return p, err
		}
		p.vulns, p.hasVulns = cat.Vulns, true
		p.out.fill(cat.Stats, cat.Accepted)
		p.out.CatalogVersion, p.out.CatalogReleased = cat.Version, cat.ReleasedAt
	case DecoderNuclei:
		n, err := ParseNucleiCVEs(resp.Body)
		if err != nil {
			return p, err
		}
		if err := accepted(n.Stats); err != nil {
			return p, err
		}
		// a cut or substituted index must not take the public-exploit signal from the CVEs it no longer names: the retention rule would
		// then drop thousands of older CVEs, which come back only slowly once the index is whole again. The yardstick is the last good
		// pull from this address (feeds_source.records: cleared by a new address or by turning the feed off and on), and an index at or
		// above nucleiFloor is always taken.
		if n, held := len(n.Templates), src.Records; held != nil && *held >= nucleiShrinkFloor && 2*n < *held && n < nucleiFloor {
			return p, fail(ErrBadSample, "The nuclei index lists %s CVEs, fewer than half of the %s of the last good index; Vedette kept the templates it had. To take this index anyway, turn the feed off and on again.", grouped(n), grouped(*held))
		}
		p.templates, p.hasTemplates = n.Templates, true
		p.out.fill(n.Stats, len(n.Templates))
	case DecoderSpamhausDROP: // networks, stored as indicators of type ip ("192.0.2.0/24"); a cut or unreadable list keeps the old one
		l, err := ParseSpamhausDROP(resp.Body, builtin.rowLimit())
		if err != nil {
			return p, err
		}
		p.iocs = make([]iocInput, 0, len(l.Prefixes))
		for _, v := range l.Prefixes {
			p.iocs = append(p.iocs, iocInput{Kind: "ip", Value: v})
		}
		p.hasIOCs = true
		p.out.fill(l.Stats, l.Accepted)
	default: // DecoderParser: the built-in IOC lists and every custom feed
		var res Result
		if src.Builtin {
			res, err = ParseSource(ctx, builtin, resp.Body)
		} else {
			res, err = ParseFeed(ctx, resp.Body, src.Kind, *src.Parser)
		}
		if err != nil {
			return p, err
		}
		st := res.Stats
		var vulns []Vuln
		if src.Kind == KindVulnerabilities {
			var long int
			if vulns, long = vulnsOf(res.Records); long > 0 { // fail-closed: such a row is rejected with its reason
				st.Accepted -= long
				st.Rejected += long
				st.Reasons = append(slices.Clone(st.Reasons), Reason{Reason: "vendor or product: longer than 200 characters", Count: long})
			}
		}
		if err := accepted(st); err != nil {
			return p, err
		}
		p.out.fill(st, st.Accepted)
		if src.Kind == KindVulnerabilities {
			p.vulns, p.hasVulns, p.replaceVulns = vulns, true, true
		} else {
			p.iocs, p.hasIOCs = iocsOf(res.Records), true
		}
	}
	return p, nil
}

func (o *outcome) fill(st Stats, records int) {
	o.Accepted, o.Rejected, o.Reasons, o.Records, o.Note = st.Accepted, st.Rejected, st.Reasons, records, note(st)
}

// vulnsOf maps the records of a custom vulnerability feed (fields cve, vendor, product, date, description, link).
// A feed that gives no vendor or product is filed under "Unknown"; a vendor or product over 200 characters (or a
// key over 500) is not stored and is counted in tooLong, so the key CHECKs can never fail.
func vulnsOf(recs []Record) (out []Vuln, tooLong int) {
	out = make([]Vuln, 0, len(recs))
	for _, r := range recs {
		v := Vuln{CVE: str(r["cve"]), Vendor: str(r["vendor"]), Product: str(r["product"]), Description: str(r["description"]), DateAdded: str(r["date"]), Links: []string{}}
		if utf8.RuneCountInString(v.Vendor) > maxVendorProduct || utf8.RuneCountInString(v.Product) > maxVendorProduct || utf8.RuneCountInString(v.Key()) > maxProductKey {
			tooLong++
			continue
		}
		if v.Vendor == "" {
			v.Vendor = "Unknown"
		}
		if v.Product == "" {
			v.Product = "Unknown"
		}
		v.Name = v.CVE
		if l := str(r["link"]); l != "" {
			v.Links = append(v.Links, l)
		}
		out = append(out, v)
	}
	return out, tooLong
}

func iocsOf(recs []Record) []iocInput {
	out := make([]iocInput, 0, len(recs))
	for _, r := range recs {
		in := iocInput{Kind: str(r["kind"]), Value: str(r["indicator"]), FirstSeen: str(r["first_seen"])}
		if c, ok := r["confidence"].(float64); ok {
			in.Confidence = &c
		}
		out = append(out, in)
	}
	return out
}

// errStoreFailed is the sentence stored on a feed when its result could not be written (a database problem).
const errStoreFailed = "The result could not be stored. Check the disk space and the box logs."

// pullOne runs one pull of one feed under the feed's lock and writes its result in one transaction (with a core_audit
// row when a person started it: actor is their email). It returns the feed as stored afterwards (not as shown: live) and how many CVEs
// of the CISA list were new. A pull whose feed was edited, turned off or deleted while it ran writes nothing (the
// row is re-read inside the transaction and its rev compared): deleted is ErrNotFound, the others return the feed
// as it is. A failed pull is recorded on the feed; if even that fails to store, a second short transaction records
// the failure. Only a context error, ErrNotFound, ErrFeedDisabled or a database that cannot record anything is an error.
func (s *Service) pullOne(ctx context.Context, id, actor string) (sourceRow, int, []events.Event, error) {
	defer s.clearRequest(id, s.now(), urgentOnly(ctx)) // whatever this pull does, a request made before it started is answered (lanes.go)
	if err := s.ready(ctx); err != nil {
		return sourceRow{}, 0, nil, err
	}
	release, joined, err := s.lockFeed(ctx, id)
	if err != nil {
		return sourceRow{}, 0, nil, err
	}
	if joined { // another pull of this feed ran while this one waited: its result is the answer, not a second pull
		row, err := s.st.source(ctx, id)
		return row, 0, nil, err
	}
	defer release()
	src, err := s.st.source(ctx, id)
	if err != nil {
		return sourceRow{}, 0, nil, err
	}
	if !src.Enabled {
		return sourceRow{}, 0, nil, ErrFeedDisabled
	}
	if s.packHeld(ctx, id) { // a new box's CVE pack is loading: the feed goes on from its data once it is in (RunPack wakes the lanes)
		return src, 0, nil, nil
	}
	if at, floor := src.fetchFloor(); floor && s.now().Before(at) {
		return src, 0, nil, &TooSoonError{Name: src.Name, Hours: builtinMinHours(src.ID), At: at, Zone: orgtime.At(ctx, s.Zone)}
	}
	started := s.now()
	bctx, cancel := context.WithTimeout(ctx, pullBudget)
	p, perr := s.build(bctx, src)
	cancel()
	if perr != nil && ctx.Err() != nil {
		return sourceRow{}, 0, nil, ctx.Err() // cancelled (module turned off, shutdown): not a failure of the feed
	}
	if errors.Is(perr, ErrBoxAddrsUnknown) { // Not a failure of the feed: nothing is recorded, no back-off, the feed stays due
		if s.unknownLogged.CompareAndSwap(false, true) {
			s.Log.DebugContext(ctx, "feed pull waits: the box's own addresses are not known yet", "feed", src.ID)
		}
		return src, 0, nil, nil
	}
	if errors.Is(perr, errNVDPaused) { // The pages so far are kept and the pull goes on later; nothing is written
		return src, 0, nil, nil
	}
	if errors.Is(perr, errDistroWaits) || errors.Is(perr, errDistroNoDevice) { // No CISA list yet; no device needs it. Nothing to keep; the feed stays due
		return src, 0, nil, nil
	}
	if perr == nil && p.hasLines && p.out.OK { // a project feed's release that would close too much (guard.go)
		p.guard, perr = s.heldRelease(ctx, src, actor, p.out.CatalogVersion, p.factsHash, p.lines)
	}
	if perr == nil && p.hasReadings {
		p.guard, perr = s.heldReadingsRelease(ctx, src, actor, p.out.CatalogVersion, p.factsHash, p.readings)
	}
	s.noteAnswer(src.ID, perr)
	if perr != nil {
		s.Log.WarnContext(ctx, "feed pull failed", "feed", src.ID, "name", src.Name, "error", perr) // the name too: an admin knows the feed by it
		p = pullPlan{out: outcome{Err: userError(perr, src.URL), Copies: p.out.Copies}}             // what each copy of the CISA list said is kept
	}
	p.out.Started, p.out.Finished = started, s.now()

	var (
		fresh         []VulnRow
		changed       []string
		stale         bool
		baseline      bool // the CISA list filled an empty table: one baseline event, not one per CVE
		rangesChanged []string
		rangesFirst   bool
		catalogue     bool // ranges of a CVE on no exploited list changed
	)
	pinned, err := s.pinned(ctx) // the catalogue keeps them, whatever an NVD pull brings
	if err != nil {
		return sourceRow{}, 0, nil, err
	}
	afterPack := s.firstAfterPack(ctx, src)
	// the outcome row and the audit entry, in the pull's last transaction; the note is the pull's own (what the feed holds is
	// counted when the row is read: heldNow)
	finish := func(tx *sql.Tx, out outcome) error {
		if err := recordOutcome(ctx, tx, src.ID, out); err != nil {
			return err
		}
		if actor == "" {
			return nil
		}
		detail := fmt.Sprintf("%d records", out.Records)
		if !out.OK {
			detail = out.Err
		}
		return s.Audit.Append(ctx, tx, audit.Entry{User: actor, Action: "feeds.fetch", Target: src.Name, Detail: detail})
	}
	write := func(p pullPlan) error {
		fresh, changed, stale, baseline, rangesChanged, rangesFirst, catalogue = nil, nil, false, false, nil, false, false
		if p.hasIOCs { // a long list: chunks, not one transaction that holds the writer (applyIOCs)
			var err error
			_, _, stale, err = applyIOCs(ctx, s.DB, p.out.Finished, src, p.iocs, s.afterChunk, func(tx *sql.Tx, _, _ int) error { return finish(tx, p.out) })
			return err
		}
		if p.hasEPSSAll { // 400,000 rows: chunks too (applyEPSSAll)
			var err error
			stale, err = applyEPSSAll(ctx, s.DB, p.out.Finished, src, p.epssAll, p.epssDay, func(tx *sql.Tx) error { return finish(tx, p.out) })
			return err
		}
		return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
			cur, err := sourceTx(ctx, tx, src.ID)
			if err != nil {
				return err // ErrNotFound: deleted meanwhile
			}
			if cur.Rev != src.Rev || !cur.Enabled { // edited or switched off meanwhile: this result is about old settings
				stale = true
				return nil
			}
			switch {
			case p.hasVulns:
				var updated []string
				if isKEVSource(src.ID) {
					var have int
					if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM feeds_kev WHERE source_id = ?`, src.ID).Scan(&have); err != nil {
						return fmt.Errorf("feeds: count KEV rows: %w", err)
					}
					baseline = have == 0
					if src.ID == vulnCheckFeedID { // first fill = the first good pull since the key was saved, not "no rows" (they can all be CISA's now)
						baseline = cur.LastSuccess == nil
					}
				}
				if fresh, updated, err = applyVulns(ctx, tx, p.out.Finished, src.ID, p.vulns, p.replaceVulns); err != nil {
					return err
				}
				// the entries this pull announces as new (below, after the commit and after the pulls the list brings next) are
				// recorded with it: a stop before the events go out leaves the record for the subscribers' catch-up (NewKEVSince)
				if isKEVSource(src.ID) && !baseline {
					if err := markAnnounced(ctx, tx, listOf(src.ID), fresh, p.out.Finished); err != nil {
						return err
					}
				}
				changed = append(changed, updated...)
			case p.hasTemplates:
				if changed, err = applyTemplates(ctx, tx, p.out.Finished, p.templates); err != nil {
					return err
				}
			case p.hasNVD:
				before, err := kevNVDCountTx(ctx, tx)
				if err != nil {
					return err
				}
				rangesFirst = before == 0 || afterPack
				ret, err := retentionOf(ctx, tx, p.out.Finished, pinned)
				if err != nil {
					return err
				}
				if afterPack { // the pack's records of the same CVEs, before these replace them
					if err := packCompareKEV(ctx, tx, p.nvd, p.out.Finished); err != nil {
						return err
					}
				}
				w, err := writeNVDRecords(ctx, tx, p.nvd, ret, p.out.Finished)
				if err != nil {
					return err
				}
				rangesChanged, catalogue = w.KEVChanged, w.Catalogue
				if p.out.Records, err = kevNVDCountTx(ctx, tx); err != nil { // the exploited CVEs NVD answered for, not only this (incremental) pull's
					return err
				}
			case p.hasDistro:
				if rangesChanged, rangesFirst, err = applyDistro(ctx, tx, src.ID, p.distro); err != nil {
					return err
				}
				rangesFirst = rangesFirst || p.vexFirstLoad
				// the devices of the exploited-list CVEs are rematched now; a changed row of another CVE (the catalogue's last 12 months)
				// runs findings' match pass, its one reader, now instead of at its next hour (Catalogue)
				catalogue = slices.ContainsFunc(rangesChanged, func(c string) bool { return !p.distroKEV[c] })
				rangesChanged = slices.DeleteFunc(rangesChanged, func(c string) bool { return !p.distroKEV[c] })
				var kept any // the packages the rows were kept for, with the rows (distroBehind)
				if p.distroKeep != nil {
					b, err := json.Marshal(p.distroKeep)
					if err != nil {
						return fmt.Errorf("feeds: distro packages: %w", err)
					}
					kept = string(b)
				}
				if _, err = tx.ExecContext(ctx, `UPDATE feeds_source SET distro_packages = ? WHERE id = ?`, kept, src.ID); err != nil {
					return fmt.Errorf("feeds: distro print: %w", err)
				}
				if p.vexMem != nil { // what was read of each document, with the rows it gave
					if err := saveVEXMemory(ctx, tx, *p.vexMem, p.out.Finished); err != nil {
						return err
					}
				}
				if p.distroListed != nil {
					if err := writeDistroListed(ctx, tx, src.ID, distroOfFeed[src.ID], p.distroListed, p.distroContentAt); err != nil {
						return err
					}
				}
			case p.hasSignals:
				if err := applyPublicSignals(ctx, tx, p.out.Finished, src.ID, p.signals); err != nil {
					return err
				}
			case p.hasVendor:
				if p.out.Records, err = applyVendorClaims(ctx, tx, p.out.Finished, prevGood(src), src.ID, p.vendor); err != nil {
					return err
				}
			case p.hasLines: // findings matches the CVEs whose line statements changed
				if rangesChanged, err = applyLines(ctx, tx, p.out.Finished, src.ID, p.lines); err != nil {
					return err
				}
				if p.guard != nil { // the hold's ledger, with the statements it judged
					if err := s.saveGuardLedger(ctx, tx, src.ID, *p.guard, p.out.Finished); err != nil {
						return err
					}
				}
				rangesFirst, catalogue = cur.LastSuccess == nil, len(rangesChanged) > 0 // most are CVEs on no exploited list
			case p.hasReadings: // findings matches the CVEs whose reading changed
				ids, err := applyReadings(ctx, tx, p.readings)
				if err != nil {
					return err
				}
				if rangesChanged, catalogue, err = readingsChanged(ctx, tx, ids); err != nil {
					return err
				}
				if p.guard != nil {
					if err := s.saveGuardLedger(ctx, tx, src.ID, *p.guard, p.out.Finished); err != nil {
						return err
					}
				}
				rangesFirst = cur.LastSuccess == nil
			case p.hasSupport: // a line's support decides what a line a source does not list means: every device is matched again
				if catalogue, err = applySupport(ctx, tx, src.ID, p.support); err != nil {
					return err
				}
				var released bool // the first release days of the products named by CPE: findings' closing gate reads them
				if released, err = applyReleaseLines(ctx, tx, src.ID, p.releases); err != nil {
					return err
				}
				catalogue = catalogue || released
			case p.hasHistory: // the days NVD first stated the fixes date the fix bounds findings' closing gate reads
				if catalogue, err = applyFixHistory(ctx, tx, p.history); err != nil {
					return err
				}
				if p.out.Records, err = historyHeldTx(ctx, tx); err != nil {
					return err
				}
			case p.hasCNAs: // which CNA is a vendor's own decides how record rows are read (trustRow): findings matches every CVE again
				if catalogue, err = applyCNAList(ctx, tx, src.ID, p.cnas); err != nil {
					return err
				}
				if err := applyIdentityContacts(ctx, tx, p.cnaDomains); err != nil {
					return err
				}
			case p.hasWinRel: // findings matches the Windows entries again when the releases changed
				if rangesChanged, rangesFirst, err = applyWinRel(ctx, tx, p.winRel, p.winRelUpd); err != nil {
					return err
				}
			case len(p.kevRanges) > 0 || p.catalogueRanges: // nvd-recent and cve-org stored as they went: the exploited-list CVEs whose
				// ranges changed are news (ranges of CVEs read for the first time are backlog; a new CISA entry still alerts by its own
				// new_kev event), and so is a change of a catalogue CVE's ranges (Catalogue)
				rangesChanged, rangesFirst, catalogue = p.kevRanges, p.kevRangesFirst, p.catalogueRanges
			}
			return finish(tx, p.out)
		})
	}
	err = write(p)
	switch {
	case errors.Is(err, ErrNotFound):
		return sourceRow{}, 0, nil, ErrNotFound
	case err != nil && ctx.Err() != nil:
		return sourceRow{}, 0, nil, ctx.Err()
	case err != nil:
		// The data could not be stored: leave a trace on the feed (error text, back-off) in a small transaction
		// that touches nothing else, so Settings shows it and the job does not hit the source on every tick.
		s.Log.ErrorContext(ctx, "storing a pull failed", "feed", src.ID, "error", err)
		s.refused.Store(src.ID, true) // the source answered: the full back-off, not another download within half an hour
		p = pullPlan{out: outcome{Err: errStoreFailed, Started: started, Finished: s.now()}}
		if err2 := write(p); err2 != nil {
			return sourceRow{}, 0, nil, fmt.Errorf("feeds: recording the failure of a pull: %w", errors.Join(err, err2))
		}
	}
	if p.hasWinRel && p.out.OK && !stale { // every good pull, before the event: findings reads the new releases (review r1 L1 of #951)
		s.learnWindowsReleases(ctx)
	}
	if p.vendorMem != nil && p.out.OK && !stale {
		s.keepAdvisories(src.ID, p.vendorMem)
	}
	if p.lineMem != nil && p.out.OK && !stale {
		s.keepOracle(p.lineMem)
	}
	if p.vexList != nil && p.out.OK && !stale {
		s.keepVEXListing(p.vexList)
	}
	// the identity index follows what it is derived from: the CNA list's domains and organizations, the CVE records' rows (rebuilt
	// once the pull's events are out: identityAfterPull)
	if p.out.OK && !stale && (p.hasCNAs || src.ID == cveOrgFeedID && (catalogue || len(rangesChanged) > 0)) {
		s.identityWanted(src.ID, p.hasCNAs)
	}
	row, rerr := s.st.source(ctx, id)
	if stale || rerr != nil {
		return row, 0, nil, rerr
	}

	var evs []events.Event
	emit := func(name string, data any) { evs = append(evs, events.Event{Name: name, Data: data}) }
	kev := 0
	if isKEVSource(src.ID) { // only the CISA list and VulnCheck KEV make KEV events; a custom feed's CVEs are not KEV entries
		kev = len(fresh)
		if baseline {
			if kev > 0 {
				emit(EventSyncBaseline, SyncBaselineEvent{Source: src.ID, Count: kev})
			}
		} else {
			for _, v := range fresh {
				emit(EventNewKEV, NewKEVEvent{CVE: v.CVE, Vendor: v.Vendor, Product: v.Product, HasTemplate: v.HasTemplate, DateAdded: v.DateAdded})
			}
		}
	}
	if len(changed) > 0 && (isKEVSource(src.ID) || p.hasTemplates) {
		emit(EventVulnUpdated, VulnUpdatedEvent{CVEs: changed})
	}
	if len(rangesChanged) > 0 || catalogue {
		slices.Sort(rangesChanged)
		emit(EventRangesUpdated, RangesUpdatedEvent{CVEs: rangesChanged, First: rangesFirst && len(rangesChanged) > 0, Catalogue: catalogue})
	}
	return row, kev, evs, nil
}

// pull is pullOne plus the rule that every load of the CISA list brings the NVD records and the CVE records of its new
// entries with it, whoever started it (the job or "Fetch now"): new CVEs get their versions now, not in a day. A feed
// that is off is left alone; NVD failing is its own feed's status, not the list's. (Every CVE's EPSS score is already on
// the box: epss-all holds them all.)
//
// The events of the CISA list (new_kev, baseline, updated) go out only after those pulls: the devices are matched
// once, against the new entry's NVD versions, so a ransomware CVE inside the range alerts as critical at once, and a
// device outside every range gets no alert at all. The events of the other pulls follow those of the list. The list's rows
// are committed before those pulls, so a stop in between loses the events but never the news: every new_kev entry is
// recorded in the list's transaction (markAnnounced) for scan's catch-up, and findings' reconcile matches the devices
// again (and announces a recent entry) at its next run, which a start runs at once.
func (s *Service) pull(ctx context.Context, id, actor string) (sourceRow, error) {
	row, fresh, evs, err := s.pullOne(ctx, id, actor)
	if err == nil && isKEVSource(id) && row.Status == "ok" {
		deps := []string{nvdFeedID, cveOrgFeedID} // CVE.org after NVD: only what NVD left without ranges
		if id == vulnCheckFeedID {
			deps = []string{cveOrgFeedID} // VulnCheck's entries get the CNA's ranges at once; NVD's selector answers for the CISA list only
		}
		if s.Wake != nil && hasEvent(evs, EventSyncBaseline) {
			// The list's first load (INV-36: one baseline event, no alert per CVE) pulls nothing more here: on a new box the NVD records
			// of every entry take minutes, which would hold back every other feed of the light lane. The heavy lane pulls them next,
			// NVD first (heavyRank). A pull of them already running answers for the list.
			for _, dep := range deps {
				if e, err := s.st.source(ctx, dep); err == nil && e.Enabled && !s.busy(dep) {
					s.request(dep, dep == cveOrgFeedID)
				}
			}
			s.Wake(JobPullHeavy)
			deps = nil
		}
		for _, dep := range deps {
			if s.busy(dep) {
				// The heavy lane (or a person's "Fetch now") is pulling it, and that pull may have read the records before this load
				// committed its new entries: wait for it to end, then ask again, so the list's events still follow their versions.
				if err := s.waitPull(ctx, dep); err != nil {
					break
				}
			}
			e, err := s.st.source(ctx, dep)
			if err != nil || !e.Enabled || (fresh == 0 && e.Records != nil && *e.Records > 0) {
				continue
			}
			// a paused NVD pull keeps the wait NVD asked for (busy, Retry-After): the list does not make it ask sooner (review LOW)
			if at, paused := s.nvdResumeAt(); dep == nvdFeedID && paused && s.now().Before(at) {
				continue
			}
			dctx := ctx
			if dep == cveOrgFeedID { // only the records of the new entries, by ID: no download holds the list's alerts back
				dctx = context.WithValue(ctx, urgentOnlyKey{}, true)
			}
			_, _, more, err := s.pullOne(dctx, dep, "")
			evs = append(evs, more...)
			if err != nil && ctx.Err() != nil {
				break
			}
		}
	}
	for _, e := range evs {
		s.publish(ctx, e.Name, e.Data)
	}
	s.identityAfterPull(ctx)
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return row, err
}

// isTimeout is a pull that got no answer in time.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// unreached says how the box failed to get to the server at all, as words that follow its name ("cisa.gov refused the connection");
// "" for any other failure.
func unreached(err error) string {
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns):
		return "did not resolve on this box"
	case errors.Is(err, ErrBlockedAddress), errors.Is(err, ErrBoxAddrsUnknown):
		return "resolved to an address Vedette does not connect to"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused the connection"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.ErrUnexpectedEOF):
		return "cut the connection"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "could not be reached from this box"
	}
	var cv *tls.CertificateVerificationError
	var rh tls.RecordHeaderError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	if errors.As(err, &cv) || errors.As(err, &rh) || errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) {
		return "failed the secure connection (TLS certificate or handshake)"
	}
	return ""
}

func (s *Service) kevPrimary() string {
	if s.KEVPrimary != "" {
		return s.KEVPrimary
	}
	b, _ := BuiltinByID("cisa-kev")
	return b.URL
}

func (s *Service) kevFallback() string {
	if s.KEVFallback != "" {
		return s.KEVFallback
	}
	return KEVMirrorURL
}

func orEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/feedguard"
	"github.com/knt048/vedette/core/namemap"
	"github.com/knt048/vedette/core/netguard"
	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
	"github.com/knt048/vedette/internal/release"
)

// The box side of the shared research feed (PRIVACY.md flow 17, S-CORE-4). Two daily runs, both about products, never about the box:
//
//   - share: at most once a day, the claims findings may share (findings.SharedReadings: what a public page the box's research read
//     states about a product, with a checked quote that names every bound; only from a reading at least 72 hours old that no person's
//     "no" stands for, so a person can look at it first) go to the relay (relayOf: the address an administrator set,
//     else the one built into this version, DefaultRelayURL), as one vedette.research.v2 submission (communityfeed: each fact once,
//     sorted) under a random contributor id that rotates on the first of each month. No relay address at all: nothing is sent. Off
//     under Privacy: nothing is sent. A network error, a 5xx or a 429 is tried again the next day; claims the relay rejects are dropped.
//     One audit row per submission, with its counts only.
//   - feed: the signed feed (research.json and its minisign signature, release assets of the feed repository) is downloaded, its
//     signature checked with the release keys over communityfeed.FeedStatement, and handed to findings, which reads the due lines it
//     covers. An older feed than the one seen is refused. Off under Privacy: findings holds no feed.

// DefaultFeedBase is where the signed feed is downloaded from (PRIVACY.md flow 17): <base>/research.json and <base>/research.json.minisig.
const DefaultFeedBase = "https://github.com/KNT048/vedette-feed/releases/latest/download"

// DefaultRelayURL is the relay built into this version (PRIVACY.md flow 17): where a box whose sharing switch is on sends while no
// administrator has set another address. "" ships none, and then nothing is sent. It must be RelayURL's canonical form (a test checks).
const DefaultRelayURL = "https://vedette-feed-relay.vedette-feed.workers.dev"

// unreleasedVersion is the version of a build made from source without one (cmd/vedette's default). Such a build never sends to
// DefaultRelayURL: it often runs on a copy of a real box's database, contributor id and switch included, and would send that box's
// research again, or under an id the box no longer uses, as a second box. It still sends to an address an administrator set.
const unreleasedVersion = "0.0.0-dev"

// keyCommunity is the core_setting key of the feed's state: the contributor id, what was sent, the last submission and the last feed.
const keyCommunity = "core_community"

// When the runs look again: the share run sends at most once per shareEvery.
const (
	shareEvery       = 24 * time.Hour
	CommunityTick    = time.Hour     // the share job's period: it sends only when shareEvery has passed
	CommunityFeedRun = 6 * time.Hour // the feed job's period
	relayTimeout     = 30 * time.Second
)

// The statuses of the last submission.
const (
	SubmitSent    = "sent"    // the relay accepted the submission (202)
	SubmitRetry   = "retry"   // a network error, a 5xx or a 429: the same claims go again the next day
	SubmitRefused = "refused" // the relay refused the submission as a whole (400): its claims are dropped
	SubmitFailed  = "failed"  // another answer (a wrong address): tried again the next day
	// SubmitNotTaken: the relay has no identity route (404; an administrator's relay of an older release): nothing is said about it on
	// the research side, and the identifications are offered again the next day.
	SubmitNotTaken = "not_taken"
)

// CommunitySource is findings' side (cmd/vedette wires findings.Service): the readings it may share and the feed it applies.
type CommunitySource interface {
	// SharedReadings: after since, in the order of their marks, with the mark of each and the mark of the last reading looked at.
	SharedReadings(ctx context.Context, since communityfeed.Mark, limit int) ([]communityfeed.Claim, []communityfeed.Mark, communityfeed.Mark, error)
	SetCommunityFeed(ctx context.Context, version string, claims []communityfeed.FeedClaim) int
	ApplyCommunity(ctx context.Context) (int, error)
	// SharedIdentities: the software identifications findings may share (communityfeed.Identity), after since, in the order of their
	// marks, with the mark of each and the mark of the last one looked at.
	SharedIdentities(ctx context.Context, since communityfeed.Mark, limit int) ([]communityfeed.Identity, []communityfeed.Mark, communityfeed.Mark, error)
	// SetIdentityFeed hands findings the signed identity feed's items ("" and nil: none, the feed is off); it returns how many apply.
	SetIdentityFeed(ctx context.Context, version string, items []communityfeed.FeedIdentity) int
	// CommunityClosing and IdentityClosing count, before a new feed is applied, what it would close on this box (closing) out of
	// what stands on the applied feed now (standing): CVEs with an open finding for the research feed, program names on a device
	// with an open finding for the identity feed. A feed that would close an abnormal share at once is held (core/feedguard).
	// closing names what would close (CVEs, or "publisher\x00name"), so the closes of the releases of a week add up (feedguard.Ledger).
	CommunityClosing(ctx context.Context, claims []communityfeed.FeedClaim) (closing []string, standing int, err error)
	IdentityClosing(ctx context.Context, items []communityfeed.FeedIdentity) (closing []string, standing int, err error)
	// SetNameMap hands findings the program names the project's feed run placed (core/namemap; nil: none, the feed is off), and
	// NamesClosing counts what a new file would close, as IdentityClosing does.
	SetNameMap(ctx context.Context, version string, entries []namemap.Entry) int
	NamesClosing(ctx context.Context, entries []namemap.Entry) (closing []string, standing int, err error)
	// StuckNames are the program names the box cannot place, as they may leave it (communityfeed.StuckName); core sends each once
	// (community_stuck.go). ready false: the box cannot say yet, and nothing is to be concluded from the list.
	StuckNames(ctx context.Context) (names []communityfeed.StuckName, ready bool, err error)
}

// communityState is the JSON of keyCommunity.
type communityState struct {
	Contributor string             `json:"contributor,omitempty"`
	Month       string             `json:"month,omitempty"`
	SentUpTo    time.Time          `json:"sent_up_to,omitzero"`    // an older box's start of the readings (a time alone): read as SentMark
	SentMark    communityfeed.Mark `json:"sent_mark,omitzero"`     // the mark of the last reading already sent or dropped
	LastAttempt time.Time          `json:"last_attempt,omitzero"`  // the last submission, whatever its answer
	Last        *submitRecord      `json:"last,omitempty"`         // the last submission's outcome
	Feed        *feedRecord        `json:"feed,omitempty"`         // the last feed download
	FeedVersion string             `json:"feed_version,omitempty"` // the newest feed version applied: an older one is refused
	// The identifications' half, apart from the research's: its own mark, attempt, outcome and feed (a relay without the identity
	// route never touches the research's outcome).
	IdentityMark    communityfeed.Mark `json:"identity_mark,omitzero"`
	IdentityAttempt time.Time          `json:"identity_attempt,omitzero"`
	IdentityLast    *submitRecord      `json:"identity_last,omitempty"`
	IdentityFeed    *feedRecord        `json:"identity_feed,omitempty"`
	IdentityVersion string             `json:"identity_version,omitempty"`
	// The placed program names (names.json), received like the identifications, under their own hold.
	NamesFeed    *feedRecord      `json:"names_feed,omitempty"`
	NamesVersion string           `json:"names_version,omitempty"`
	NamesGuard   feedguard.Ledger `json:"names_guard,omitzero"`
	// The names the box cannot place (community_stuck.go): the last daily look, and the last submission.
	StuckAttempt time.Time     `json:"stuck_attempt,omitzero"`
	StuckLast    *submitRecord `json:"stuck_last,omitempty"`
	// The hold on each feed (core/feedguard): the hash of the content applied, and what the releases applied in the last week closed.
	ResearchGuard feedguard.Ledger `json:"research_guard,omitzero"`
	IdentityGuard feedguard.Ledger `json:"identity_guard,omitzero"`
	// AcceptHeld: an administrator switched receiving off (forgetFeedGuards): the next download applies whatever it brings, once.
	AcceptHeld bool `json:"accept_held,omitempty"`
}

// keyIdentityApplied is the core_setting key of the identity feed applied (its file as downloaded, or null): handed to findings again
// after a start, so a release is always judged against what is applied, never against nothing.
const (
	keyIdentityApplied = "core_community_identity"
	keyNamesApplied    = "core_community_names" // the applied names.json, as keyIdentityApplied
)

type submitRecord struct {
	At       time.Time `json:"at"`
	Status   string    `json:"status"`
	Items    int       `json:"items"`
	Accepted int       `json:"accepted"`
	Rejected int       `json:"rejected"`
	Message  string    `json:"message,omitempty"`
	code     int       // the relay's HTTP status; not stored
}

type feedRecord struct {
	At      time.Time `json:"at"`
	Version string    `json:"version,omitempty"`
	Items   int       `json:"items"`
	Matched int       `json:"matched"` // claims about a CVE this box has a possible question of
	Error   string    `json:"error,omitempty"`
}

// CommunityConfig builds a Community.
type CommunityConfig struct {
	DB      *store.DB
	Audit   *audit.Log
	Log     *slog.Logger
	Clock   func() time.Time
	Version string // the running release: box_version of a submission
	Source  CommunitySource
	Proxy   *outproxy.Router // the box's proxy (nil: none), for the two clients below when they are nil
	// RelayClient posts submissions; nil: a client that reaches only public addresses on port 443, no redirect.
	RelayClient *http.Client
	// FeedClient downloads the feed; nil: the release download client (github.com and its asset hosts only).
	FeedClient *http.Client
	FeedBase   string // DefaultFeedBase, or a test server
	Trust      func() (release.Trust, error)
	Rand       io.Reader // crypto/rand when nil
	// Alert sends a notice to the administrators (notify's system notice path): a feed release held because it would close too many
	// open findings at once. nil: the Privacy page and the log say it only.
	Alert func(ctx context.Context, id, title, text string) error
}

// Community runs the two halves.
type Community struct {
	c          CommunityConfig
	builtIn    string     // DefaultRelayURL, "" in an unreleased build; tests set another
	mu         sync.Mutex // one run at a time touches keyCommunity
	idRestored bool       // the applied identity feed was handed to findings since the start (restoreIdentity)
	// namesRestored: the same of the placed program names (restoreNames)
	namesRestored bool
	namesKey      string // communityfeed.NamesPublicKey; tests set another, or none ("": no name is sent)
}

// NewCommunity checks the config.
func NewCommunity(c CommunityConfig) (*Community, error) {
	if c.DB == nil || c.Audit == nil || c.Log == nil || c.Source == nil {
		return nil, errors.New("core: CommunityConfig needs DB, Audit, Log and Source")
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.RelayClient == nil {
		c.RelayClient = relayClient(c.Proxy)
	}
	if c.FeedClient == nil {
		c.FeedClient = newReleaseClient(c.Proxy)
	}
	if c.FeedBase == "" {
		c.FeedBase = DefaultFeedBase
	}
	if c.Trust == nil {
		c.Trust = release.Embedded
	}
	if c.Rand == nil {
		c.Rand = rand.Reader
	}
	m := &Community{c: c, builtIn: DefaultRelayURL, namesKey: communityfeed.NamesPublicKey}
	if c.Version == unreleasedVersion {
		m.builtIn = ""
	}
	return m, nil
}

// errRelayAddress: the relay's name resolved to an address that is not public, or a port other than 443.
var errRelayAddress = errors.New("the relay address is not a public address on port 443")

// relayDial refuses every address but a public one on port 443, at the connection itself (every address a name resolves to).
func relayDial(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return errRelayAddress
	}
	a := ap.Addr().Unmap()
	if ap.Port() != 443 || !communityfeed.PublicAddr(a) || netguard.Always(a) || netguard.Metadata(a) {
		return errRelayAddress
	}
	for _, f := range netguard.Forms(a) {
		if !communityfeed.PublicAddr(f) || netguard.Always(f) {
			return errRelayAddress
		}
	}
	return nil
}

// relayTrust: the built-in relay is a site written in the product, an administrator's relay is a typed address.
func relayTrust(host string) outproxy.Trust {
	if DefaultRelayURL != "" && host == strings.TrimPrefix(DefaultRelayURL, "https://") {
		return outproxy.Written
	}
	return outproxy.Typed
}

func relayClient(via *outproxy.Router) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: relayDial}
	return &http.Client{
		Timeout: relayTimeout,
		Transport: via.Wrap(&http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second, ForceAttemptHTTP2: true}, relayTrust),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // a redirect is an answer, never followed
	}
}

// CodeRelayURL is the 400 of a relay address that is not a public https address (API_CONVENTIONS 3.3).
const CodeRelayURL = "invalid_relay_url"

// RelayURL is an administrator's relay address as stored: https, a public DNS name (no IP literal, no local name), port 443, no user,
// query or fragment, no trailing slash; "" clears it. ok false: not such an address.
func RelayURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || len(raw) > 300 {
		return "", false
	}
	if _, ok := communityfeed.PublicURL(raw); !ok {
		return "", false
	}
	if p := u.Port(); p != "" && p != "443" {
		return "", false
	}
	return "https://" + strings.ToLower(u.Hostname()) + strings.TrimRight(u.EscapedPath(), "/"), true
}

// relayOf is where the share run sends: the address an administrator set, when there is one, else builtIn (DefaultRelayURL);
// isBuiltIn says which. "": nothing is sent (no address at all, or a stored one RelayURL refuses: never the built-in one instead).
func relayOf(p privacySetting, builtIn string) (relay string, isBuiltIn bool) {
	if strings.TrimSpace(p.CommunityRelay) != "" {
		relay, _ = RelayURL(p.CommunityRelay)
		return relay, false
	}
	relay, _ = RelayURL(builtIn)
	return relay, true
}

func (m *Community) privacy(ctx context.Context) (privacySetting, error) {
	var p privacySetting
	return p, loadSettingJSON(ctx, m.c.DB, keyPrivacy, &p)
}

func loadSettingJSON(ctx context.Context, db *store.DB, key string, into any) error {
	raw, err := coredb.New(db.Reader()).GetSetting(ctx, key)
	if isNoRows(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("core: read setting %s: %w", key, err)
	}
	if err := json.Unmarshal([]byte(raw), into); err != nil {
		return fmt.Errorf("core: setting %s is not valid: %w", key, err)
	}
	return nil
}

func (m *Community) state(ctx context.Context) (communityState, error) {
	var s communityState
	return s, loadSettingJSON(ctx, m.c.DB, keyCommunity, &s)
}

// save writes the state, and the audit row of a submission when there is one, in one transaction.
func (m *Community) save(ctx context.Context, s communityState, entry *audit.Entry) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return m.c.DB.Write(ctx, func(tx *sql.Tx) error {
		if entry != nil {
			if err := m.c.Audit.Append(ctx, tx, *entry); err != nil {
				return err
			}
		}
		return coredb.New(tx).UpsertSetting(ctx, coredb.UpsertSettingParams{Key: keyCommunity, Value: string(b), UpdatedAt: store.FormatTS(m.c.Clock()), UpdatedBy: "system"})
	})
}

// CommunitySharing says the share run sends: the Privacy switch is on and there is a relay address (relayOf, with the built-in one). The
// research asks for the product's claims on every release train only then (cmd/vedette's research door); false when the setting
// cannot be read.
func CommunitySharing(ctx context.Context, db *store.DB) bool {
	var p privacySetting
	if db == nil || loadSettingJSON(ctx, db, keyPrivacy, &p) != nil {
		return false
	}
	relay, _ := relayOf(p, DefaultRelayURL)
	return p.communityShare() && relay != ""
}

// Share is one run of the share job: it sends when sharing is on, there is a relay address (relayOf) and a day has passed since the
// last submission.
func (m *Community) Share(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.privacy(ctx)
	if err != nil {
		return err
	}
	relay, _ := relayOf(p, m.builtIn)
	if !p.communityShare() || relay == "" {
		return nil
	}
	s, err := m.state(ctx)
	if err != nil {
		return err
	}
	now := m.c.Clock()
	researchDue := s.LastAttempt.IsZero() || now.Sub(s.LastAttempt) >= shareEvery
	identityDue := s.IdentityAttempt.IsZero() || now.Sub(s.IdentityAttempt) >= shareEvery
	stuckDue := m.namesKey != "" && (s.StuckAttempt.IsZero() || now.Sub(s.StuckAttempt) >= shareEvery)
	if stuckDue { // apart from the other two: no contributor id goes with the names
		if err := m.shareStuck(ctx, &s, relay, now); err != nil {
			return err
		}
	}
	if !researchDue && !identityDue {
		return nil
	}
	if month := communityfeed.Month(now); s.Month != month || !communityfeed.ValidContributor(s.Contributor) {
		id, err := communityfeed.NewContributor(m.c.Rand)
		if err != nil {
			return err
		}
		s.Contributor, s.Month = id, month
	}
	if identityDue {
		if err := m.shareIdentities(ctx, &s, relay, now); err != nil {
			return err
		}
	}
	if !researchDue {
		return nil
	}
	if s.SentMark.At.IsZero() && !s.SentUpTo.IsZero() {
		s.SentMark = communityfeed.Mark{At: s.SentUpTo, Key: "\U0010FFFF"} // every reading of that time was looked at
	}
	s.SentUpTo = time.Time{}
	claims, claimMarks, lastClaim, err := m.c.Source.SharedReadings(ctx, s.SentMark, communityfeed.MaxClaims)
	if err != nil {
		return err
	}
	body, sent, _, err := communityfeed.Encode(s.Contributor, m.c.Version, claims)
	if err != nil {
		return err
	}
	// where the readings start next: past what was sent (or refused as a whole), never past one cut for the body's size
	sentMark := upTo(s.SentMark, lastClaim, claimMarks, len(sent), func(i int) bool {
		return communityfeed.Sendable(claims[i]) // Encode's own rule
	})
	if len(sent) == 0 { // nothing that qualifies: what was looked at is not looked at again
		if sentMark == s.SentMark {
			return nil
		}
		s.SentMark = sentMark
		return m.save(ctx, s, nil)
	}
	rec := m.post(ctx, relay+"/v1/submit", body, len(sent))
	rec.At, rec.Items = now, len(sent)
	s.LastAttempt, s.Last = now, &rec
	if rec.Status == SubmitSent || rec.Status == SubmitRefused { // sent, or refused as a whole: never sent again
		s.SentMark = sentMark
	}
	entry := audit.Entry{User: "system", Action: "privacy.community_submit", Target: "shared research",
		Detail: fmt.Sprintf("%s: %d claims, %d accepted, %d rejected", rec.Status, rec.Items, rec.Accepted, rec.Rejected)}
	if err := m.save(ctx, s, &entry); err != nil {
		return err
	}
	if rec.Status != SubmitSent {
		m.c.Log.InfoContext(ctx, "core: the shared research was not accepted by the relay", "status", rec.Status, "message", rec.Message)
	}
	return nil
}

// shareIdentities sends the software identifications findings may share (at most once a day, its own mark and outcome) to the relay's
// identity route, and saves the state.
func (m *Community) shareIdentities(ctx context.Context, s *communityState, relay string, now time.Time) error {
	items, marks, last, err := m.c.Source.SharedIdentities(ctx, s.IdentityMark, communityfeed.MaxIdentities)
	if err != nil {
		return err
	}
	body, sent, _, err := communityfeed.EncodeIdentities(s.Contributor, m.c.Version, items)
	if err != nil {
		return err
	}
	mark := upTo(s.IdentityMark, last, marks, len(sent), func(i int) bool { return items[i].Validate() == nil })
	if len(sent) == 0 { // nothing that qualifies: what was looked at is not looked at again
		if mark == s.IdentityMark {
			return nil
		}
		s.IdentityMark = mark
		return m.save(ctx, *s, nil)
	}
	rec := m.post(ctx, relay+"/v1/submit-identity", body, len(sent))
	if rec.code == http.StatusNotFound {
		rec = submitRecord{Status: SubmitNotTaken, Message: "This relay does not take shared identifications; the box offers them again tomorrow."}
	}
	rec.At, rec.Items = now, len(sent)
	s.IdentityAttempt, s.IdentityLast = now, &rec
	if rec.Status == SubmitSent || rec.Status == SubmitRefused {
		s.IdentityMark = mark
	}
	var entry *audit.Entry
	if rec.Status != SubmitNotTaken {
		entry = &audit.Entry{User: "system", Action: "privacy.community_submit", Target: "shared identifications",
			Detail: fmt.Sprintf("%s: %d identifications, %d accepted, %d rejected", rec.Status, rec.Items, rec.Accepted, rec.Rejected)}
	}
	return m.save(ctx, *s, entry)
}

// upTo is where the readings' start moves once the first n of the valid entries (valid(i); in the order of their marks) are sent: to last,
// the mark of the last entry looked at, when none was cut; else to the mark of the reading right before the one of the first valid entry
// not sent, so that reading goes the next day whole (one reading gives several entries, all under its mark; marks of two readings
// differ, so no reading of the same time is passed over). Never back before cur.
func upTo(cur, last communityfeed.Mark, marks []communityfeed.Mark, n int, valid func(int) bool) communityfeed.Mark {
	first := -1 // the first valid entry not sent
	for i := range marks {
		if !valid(i) {
			continue
		}
		if n == 0 {
			first = i
			break
		}
		n--
	}
	for first > 0 && marks[first-1].Compare(marks[first]) == 0 { // the first entry of that reading
		first--
	}
	next := last
	switch {
	case first == 0:
		next = cur
	case first > 0:
		next = marks[first-1]
	}
	if cur.After(next) {
		return cur
	}
	return next
}

// post sends one submission (n claims) and reads the answer.
func (m *Community) post(ctx context.Context, target string, body []byte, n int) submitRecord {
	ctx, cancel := context.WithTimeout(ctx, relayTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return submitRecord{Status: SubmitFailed, Message: "The relay address cannot be used."}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Vedette")
	resp, err := m.c.RelayClient.Do(req)
	if err != nil {
		msg := "The relay could not be reached; the box tries again tomorrow."
		if errors.Is(err, errRelayAddress) {
			msg = "The relay address does not lead to a public address on port 443; the box tries again tomorrow."
		}
		return submitRecord{Status: SubmitRetry, Message: msg}
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
	switch {
	case resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusOK:
		r, err := communityfeed.ParseResponse(data, n)
		if err != nil {
			return submitRecord{Status: SubmitSent, Accepted: n, Message: "The relay accepted the submission but its answer could not be read."}
		}
		return submitRecord{Status: SubmitSent, Accepted: r.Accepted, Rejected: len(r.Rejected)}
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return submitRecord{Status: SubmitRetry, Message: fmt.Sprintf("The relay answered %d; the box tries again tomorrow.", resp.StatusCode)}
	case resp.StatusCode == http.StatusBadRequest:
		return submitRecord{Status: SubmitRefused, Rejected: n, Message: "The relay refused the submission as not well formed; its claims are dropped."}
	}
	return submitRecord{Status: SubmitFailed, code: resp.StatusCode,
		Message: fmt.Sprintf("The relay answered %d; check its address. The box tries again tomorrow.", resp.StatusCode)}
}

// Feed is one run of the feed job: download, verify, hand to findings, read the lines it covers.
func (m *Community) Feed(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.privacy(ctx)
	if err != nil {
		return err
	}
	if !p.communityFeed() {
		m.c.Source.SetCommunityFeed(ctx, "", nil)
		m.c.Source.SetNameMap(ctx, "", nil) // before the identity feed: findings ends what either gave once that one is loaded
		m.c.Source.SetIdentityFeed(ctx, "", nil)
		return m.receivingOff(ctx)
	}
	s, err := m.state(ctx)
	if err != nil {
		return err
	}
	m.nameMap(ctx, &s) // before the identity feed (findings)
	m.identityFeed(ctx, &s)
	rec := feedRecord{At: m.c.Clock()}
	f, data, err := m.fetchFeed(ctx)
	sha := sha256Hex(data)
	var closing []string
	switch {
	case errors.Is(err, errNoFeed):
		rec.Error = "No shared feed is published yet."
	case err != nil:
		rec.Error = err.Error()
	case communityfeed.NewerVersion(s.FeedVersion, f.Version):
		rec.Error = fmt.Sprintf("The feed offered (%s) is older than the one already applied (%s), so it was refused.", f.Version, s.FeedVersion)
	case m.held(ctx, "research", "The shared research feed "+communityfeed.Clip(f.Version, 40), "CVEs", &s.ResearchGuard, sha,
		f.Version == s.FeedVersion, s.AcceptHeld, func() ([]string, int, error) { return m.c.Source.CommunityClosing(ctx, f.Claims) }, &rec, &closing):
	default:
		rec.Version, rec.Items = f.Version, len(f.Claims)
		rec.Matched = m.c.Source.SetCommunityFeed(ctx, f.Version, f.Claims)
		s.FeedVersion = f.Version
		s.ResearchGuard.Applied(m.c.Clock(), sha, closing)
		s.AcceptHeld = false // the administrator's one acceptance is used
	}
	s.Feed = &rec
	if err := m.save(ctx, s, nil); err != nil {
		return err
	}
	if rec.Error != "" {
		if errors.Is(err, errNoFeed) {
			return nil
		}
		return errors.New(rec.Error)
	}
	if _, err := m.c.Source.ApplyCommunity(ctx); err != nil {
		return fmt.Errorf("core: applying the shared feed: %w", err)
	}
	return nil
}

// nameMap downloads the signed file of placed program names and hands it to findings, as identityFeed does the identity feed; before
// the first one of a box is published nothing is said.
func (m *Community) nameMap(ctx context.Context, s *communityState) {
	m.restoreNames(ctx, s)
	rec := feedRecord{At: m.c.Clock()}
	var f namemap.Map
	var closing []string
	data, version, err := m.fetchSigned(ctx, namemap.File, namemap.Statement)
	if err == nil {
		var left int
		f, left, err = namemap.Parse(data)
		switch {
		case err != nil:
			err = errors.New("the signed file is not well formed, so it was refused")
		case f.KeyVersion != communityfeed.IdentityKeyVersion:
			err = errors.New("the file was made by another cleaning of names than this version runs, so it was not applied")
		case left > 0:
			m.c.Log.InfoContext(ctx, "core: placed program names that are not well formed were skipped", "count", left)
		}
	}
	switch {
	case errors.Is(err, errNoFeed):
		rec.Error = "No placed program names are published yet."
	case err != nil:
		rec.Error = err.Error()
		m.c.Log.InfoContext(ctx, "core: the placed program names were not applied", "error", err)
	case communityfeed.NewerVersion(s.NamesVersion, version):
		rec.Error = fmt.Sprintf("The file offered (%s) is older than the one already applied (%s), so it was refused.", version, s.NamesVersion)
	case m.held(ctx, "names", "The placed program names "+communityfeed.Clip(version, 40), "program names", &s.NamesGuard,
		sha256Hex(data), version == s.NamesVersion, s.AcceptHeld, func() ([]string, int, error) { return m.c.Source.NamesClosing(ctx, f.Names) }, &rec, &closing):
	default:
		if err := m.saveApplied(ctx, keyNamesApplied, data); err != nil {
			rec.Error = "The placed program names could not be stored, so they were not applied; Vedette tries again at the next run."
			m.c.Log.WarnContext(ctx, "core: storing the applied program names failed", "error", err)
			break
		}
		rec.Version, rec.Items = f.Version, len(f.Names)
		rec.Matched = m.c.Source.SetNameMap(ctx, f.Version, f.Names)
		s.NamesVersion = f.Version
		s.NamesGuard.Applied(m.c.Clock(), sha256Hex(data), closing)
	}
	s.NamesFeed = &rec
}

// restoreNames hands findings the placed names applied before, once after a start.
func (m *Community) restoreNames(ctx context.Context, s *communityState) {
	if m.namesRestored {
		return
	}
	m.namesRestored = true
	if s.NamesVersion == "" {
		return
	}
	raw, err := coredb.New(m.c.DB.Reader()).GetSetting(ctx, keyNamesApplied)
	if err != nil || raw == "" || raw == "null" {
		if !isNoRows(err) && err != nil {
			m.c.Log.WarnContext(ctx, "core: reading the applied program names failed", "error", err)
		}
		return
	}
	f, _, err := namemap.Parse([]byte(raw))
	if err != nil || f.KeyVersion != communityfeed.IdentityKeyVersion {
		m.c.Log.WarnContext(ctx, "core: the applied program names do not read", "error", err)
		return
	}
	m.c.Source.SetNameMap(ctx, f.Version, f.Names)
}

// identityFeed downloads the signed identity feed and hands it to findings; its outcome is kept apart from the research feed's (a
// failure here never stops the research feed). An older feed than the one applied is refused and the applied one stays.
func (m *Community) identityFeed(ctx context.Context, s *communityState) {
	m.restoreIdentity(ctx, s)
	rec := feedRecord{At: m.c.Clock()}
	var f communityfeed.IdentityFeed
	var closing []string
	data, version, err := m.fetchSigned(ctx, communityfeed.IdentityFeedFile, communityfeed.IdentityStatement)
	if err == nil {
		var dropped int
		f, dropped, err = communityfeed.ParseIdentityFeed(data)
		if err != nil {
			err = errors.New("the signed feed is not well formed, so it was refused")
		} else if dropped > 0 {
			m.c.Log.InfoContext(ctx, "core: shared identifications that are not well formed were skipped", "count", dropped)
		}
	}
	switch {
	case errors.Is(err, errNoFeed):
		rec.Error = "No shared identifications are published yet."
	case err != nil:
		rec.Error = err.Error()
	case communityfeed.NewerVersion(s.IdentityVersion, version):
		rec.Error = fmt.Sprintf("The feed offered (%s) is older than the one already applied (%s), so it was refused.", version, s.IdentityVersion)
	case m.held(ctx, "identity", "The shared identifications "+communityfeed.Clip(version, 40), "program names", &s.IdentityGuard,
		sha256Hex(data), version == s.IdentityVersion, s.AcceptHeld, func() ([]string, int, error) { return m.c.Source.IdentityClosing(ctx, f.Items) }, &rec, &closing):
	default:
		if err := m.saveIdentityApplied(ctx, data); err != nil { // kept before findings has it: a start hands findings this feed again
			rec.Error = "The shared identifications could not be stored, so they were not applied; Vedette tries again at the next run."
			m.c.Log.WarnContext(ctx, "core: storing the applied identity feed failed", "error", err)
			break
		}
		rec.Version, rec.Items = f.Version, len(f.Items)
		rec.Matched = m.c.Source.SetIdentityFeed(ctx, f.Version, f.Items)
		s.IdentityVersion = f.Version
		s.IdentityGuard.Applied(m.c.Clock(), sha256Hex(data), closing)
	}
	s.IdentityFeed = &rec
}

// held says a release of a shared feed (content hash sha; sameVersion: the version applied) is not applied: it has the version applied
// but other content, or with what the releases applied in the last week took away it would close an abnormal share of the open
// findings (core/feedguard): rec says why, the administrators get one notice per release, and the applied feed stays. The release is
// always judged against the content applied (l), whatever its version; content applied already is not judged again. A count that
// cannot be made holds the release too (the next run counts again). closing is set to what the release takes away, for l.Applied.
// The way to take a held release is to switch receiving off and on under Privacy: with it off nothing stands on the feed and the
// hold forgets the applied content, so the next download applies.
func (m *Community) held(ctx context.Context, kind, what, unit string, l *feedguard.Ledger, sha string, sameVersion, accept bool,
	count func() ([]string, int, error), rec *feedRecord, closing *[]string) bool {
	if l.SHA != "" && l.SHA == sha {
		return false
	}
	c, standing, err := count()
	if accept { // an administrator accepted the held release: applied whatever it closes, its closes still recorded
		*closing = c
		return false
	}
	if err != nil {
		m.c.Log.WarnContext(ctx, "core: counting what a shared feed release would close failed; it is not applied this run", "feed", kind, "error", err)
		rec.Error = what + " was not applied: what it would close could not be counted. Vedette tries again at the next run."
		return true
	}
	*closing = c
	v := l.Judge(m.c.Clock(), sha, sameVersion, c, standing)
	if !v.Hold {
		return false
	}
	const howToTake = "To take it, switch \"Use the shared feed\" off and on again under Settings → Privacy: the next download (within 6 hours) then applies it once, whatever it closes."
	if v.SameVersion {
		rec.Error = feedguard.SameVersionNotice(what, howToTake)
	} else {
		rec.Error = feedguard.Notice(what, v.Closing, v.Standing, unit,
			"switch \"Use the shared feed\" off and on again under Settings → Privacy: the next download (within 6 hours) then applies it once, whatever it closes.")
	}
	m.c.Log.WarnContext(ctx, "core: a shared feed release was held", "feed", kind, "same_version", v.SameVersion, "closing", v.Closing, "standing", v.Standing)
	if m.c.Alert != nil {
		if err := m.c.Alert(ctx, "feed-held-"+kind+"-"+what+"-"+sha[:min(12, len(sha))], "A shared feed release was held", rec.Error); err != nil {
			m.c.Log.InfoContext(ctx, "core: the notice of a held feed release was not sent", "error", err)
		}
	}
	return true
}

// restoreIdentity hands findings the identity feed applied before, once after a start (findings keeps it in memory only), so the next
// release is judged against it. A box that stored none (applied before this was kept) has nothing to hand.
func (m *Community) restoreIdentity(ctx context.Context, s *communityState) {
	if m.idRestored {
		return
	}
	m.idRestored = true
	if s.IdentityVersion == "" {
		return
	}
	raw, err := coredb.New(m.c.DB.Reader()).GetSetting(ctx, keyIdentityApplied)
	if err != nil || raw == "" || raw == "null" {
		if !isNoRows(err) && err != nil {
			m.c.Log.WarnContext(ctx, "core: reading the applied identity feed failed", "error", err)
		}
		return
	}
	f, _, err := communityfeed.ParseIdentityFeed([]byte(raw))
	if err != nil {
		m.c.Log.WarnContext(ctx, "core: the applied identity feed does not read", "error", err)
		return
	}
	m.c.Source.SetIdentityFeed(ctx, f.Version, f.Items)
}

// saveIdentityApplied keeps the identity feed applied (data: its file; nil: none).
func (m *Community) saveIdentityApplied(ctx context.Context, data []byte) error {
	return m.saveApplied(ctx, keyIdentityApplied, data)
}

// saveApplied keeps under key the file applied (nil: none).
func (m *Community) saveApplied(ctx context.Context, key string, data []byte) error {
	v := "null"
	if data != nil {
		v = string(data)
	}
	return m.c.DB.Write(ctx, func(tx *sql.Tx) error {
		return coredb.New(tx).UpsertSetting(ctx, coredb.UpsertSettingParams{Key: key, Value: v, UpdatedAt: store.FormatTS(m.c.Clock()), UpdatedBy: "system"})
	})
}

// receivingOff forgets what the hold knows of the applied feeds once receiving is off (nothing stands on them then), so turning it
// on again takes the next release: the administrator's way to accept a held one.
func (m *Community) receivingOff(ctx context.Context) error {
	s, err := m.state(ctx)
	if err != nil {
		return err
	}
	if s.ResearchGuard.SHA == "" && s.IdentityGuard.SHA == "" && s.NamesGuard.SHA == "" &&
		len(s.ResearchGuard.Closed)+len(s.IdentityGuard.Closed)+len(s.NamesGuard.Closed) == 0 {
		return nil
	}
	s.ResearchGuard, s.IdentityGuard, s.NamesGuard = feedguard.Ledger{}, feedguard.Ledger{}, feedguard.Ledger{}
	if err := errors.Join(m.saveIdentityApplied(ctx, nil), m.saveApplied(ctx, keyNamesApplied, nil)); err != nil {
		return err
	}
	return m.save(ctx, s, nil)
}

// forgetFeedGuards is the administrator's acceptance of a held release, in the transaction that switches receiving off (Privacy): the
// hold forgets the applied content and the week's closes, and the next download applies whatever it brings, once (AcceptHeld), even
// when receiving is switched on again before the feed job runs.
func forgetFeedGuards(ctx context.Context, q *coredb.Queries, at, by string) error {
	var s communityState
	raw, err := q.GetSetting(ctx, keyCommunity)
	if err != nil && !isNoRows(err) {
		return fmt.Errorf("core: read setting %s: %w", keyCommunity, err)
	}
	if err == nil {
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return fmt.Errorf("core: setting %s is not valid: %w", keyCommunity, err)
		}
	}
	s.ResearchGuard, s.IdentityGuard, s.AcceptHeld = feedguard.Ledger{}, feedguard.Ledger{}, true
	s.NamesGuard = feedguard.Ledger{}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return q.UpsertSetting(ctx, coredb.UpsertSettingParams{Key: keyCommunity, Value: string(b), UpdatedAt: at, UpdatedBy: by})
}

func sha256Hex(b []byte) string {
	if b == nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

var errNoFeed = errors.New("no feed published")

// fetchFeed downloads the research feed and its signature and checks the signature before the feed is read as anything but bytes.
func (m *Community) fetchFeed(ctx context.Context) (communityfeed.Feed, []byte, error) {
	data, _, err := m.fetchSigned(ctx, communityfeed.FeedFile, communityfeed.FeedStatement)
	if err != nil {
		return communityfeed.Feed{}, nil, err
	}
	f, dropped, err := communityfeed.ParseFeed(data)
	if err != nil {
		return communityfeed.Feed{}, nil, errors.New("the signed feed is not well formed, so it was refused")
	}
	if dropped > 0 {
		m.c.Log.InfoContext(ctx, "core: shared feed claims that are not well formed were skipped", "count", dropped)
	}
	return f, data, nil
}

// fetchSigned downloads one feed file and its signature and returns its bytes and version only when the signature verifies with the
// release keys over the file's statement (statement: the file's own header, so a signature over one feed never passes for another).
func (m *Community) fetchSigned(ctx context.Context, file string, statement func(string, []byte) ([]byte, error)) ([]byte, string, error) {
	data, err := m.get(ctx, m.c.FeedBase+"/"+file, communityfeed.MaxFeedBytes)
	if err != nil {
		return nil, "", err
	}
	sig, err := m.get(ctx, m.c.FeedBase+"/"+file+".minisig", release.MaxSigBytes)
	if errors.Is(err, errNoFeed) {
		return nil, "", errors.New("the feed has no signature, so it was refused")
	}
	if err != nil {
		return nil, "", err
	}
	var head struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &head) != nil {
		return nil, "", errors.New("the feed is not readable, so it was refused")
	}
	stmt, err := statement(head.Version, data)
	if err != nil {
		return nil, "", errors.New("the feed has no valid version, so it was refused")
	}
	t, err := m.c.Trust()
	if err != nil {
		return nil, "", err
	}
	if err := release.VerifyFeedContent(stmt, sig, t); err != nil {
		return nil, "", errors.New("the feed's signature does not verify with the release or feed keys, so it was refused")
	}
	return data, head.Version, nil
}

func (m *Community) get(ctx context.Context, u string, limit int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Vedette")
	resp, err := m.c.FeedClient.Do(req)
	if err != nil {
		return nil, errors.New("the feed source could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNoFeed
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the feed source answered %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, errors.New("the feed download was cut short")
	}
	if len(data) > limit {
		return nil, errors.New("the feed is larger than the box accepts, so it was refused")
	}
	return data, nil
}

// communityView is the Privacy page's part of the feed: the switches, the relay, the last submission and the last feed.
type communityView struct {
	Share, Feed  bool
	Relay        string // where sharing sends (relayOf); "": nothing is sent
	RelayBuiltIn bool   // Relay is the built-in address: no administrator set one
	Last         *submitRecord
	NextDue      time.Time
	FeedRec      *feedRecord
	IdentityLast *submitRecord // the identifications' last submission (their own run)
	IdentityFeed *feedRecord   // the identity feed's last download
	NamesLast    *submitRecord // the last sealed list of program names (community_stuck.go)
}

func communityViewOf(ctx context.Context, db *store.DB, p privacySetting) (communityView, error) {
	var s communityState
	if err := loadSettingJSON(ctx, db, keyCommunity, &s); err != nil {
		return communityView{}, err
	}
	relay, builtIn := relayOf(p, DefaultRelayURL)
	v := communityView{Share: p.communityShare(), Feed: p.communityFeed(), Relay: relay, RelayBuiltIn: builtIn, Last: s.Last, FeedRec: s.Feed,
		IdentityLast: s.IdentityLast, IdentityFeed: s.IdentityFeed, NamesLast: s.StuckLast}
	if !s.LastAttempt.IsZero() {
		v.NextDue = s.LastAttempt.Add(shareEvery)
	}
	return v, nil
}

// CommunityExample is the submission shown before anything is sent (first-run setup and Privacy): one claim with the shape and the
// fields real ones have, of a well-known public CVE, and a contributor id that is not this box's.
func CommunityExample() communityfeed.Submission {
	return communityfeed.Submission{Schema: communityfeed.Schema, Contributor: "c-abcdefghijklmnopqrstuv", BoxVersion: "0.1.12", Claims: []communityfeed.Claim{{
		Fact: communityfeed.Fact{CVE: "CVE-2014-6278", Product: communityfeed.Product{CPE: "cpe:2.3:a:gnu:bash"}, Scheme: communityfeed.SchemeDotted,
			Status: communityfeed.StatusAffected, Scope: communityfeed.ScopeRange, Introduced: "0", Fixed: "4.3p30"},
		URL: "https://bugzilla.redhat.com/show_bug.cgi?id=1147414", Quote: "This parser bug was corrected upstream in bash 4.3p30.",
		QuoteCheck: communityfeed.QuoteTool, Model: "claude-haiku", ResearchedAt: "2026-11-28", RecordModified: "2026-11-20T08:59:00Z",
	}}}
}

// CommunityIdentityExample is the identity submission shown before anything is sent (Privacy): one software identification with the
// shape and the fields real ones have, of a well-known public product, and a contributor id that is not this box's.
func CommunityIdentityExample() communityfeed.IdentitySubmission {
	return communityfeed.IdentitySubmission{Schema: communityfeed.IdentitySchema, Contributor: "c-abcdefghijklmnopqrstuv", BoxVersion: "0.1.12",
		Items: []communityfeed.Identity{{Kind: communityfeed.KindSoftware, KeyVersion: communityfeed.IdentityKeyVersion, Publisher: "rarlab",
			Name: "winrar", MapsTo: communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "rarlab", Product: "winrar"}, CVE: "CVE-2023-38831",
			Model: "claude-haiku", Made: "2026-11-28"}}}
}

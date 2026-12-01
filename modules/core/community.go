package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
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
	"github.com/knt048/vedette/core/netguard"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
	"github.com/knt048/vedette/internal/release"
)

// The box side of the shared research feed (PRIVACY.md flow 17, S-CORE-4). Two daily runs, both about products, never about the box:
//
//   - share: at most once a day, the research readings findings may share (findings.SharedReadings: product facts with a checked
//     quote) and the questions it could not settle from public evidence (findings.SharedQuestions: a CVE, a product's standard id, a
//     release line and why) go to the relay (relayOf: the address an administrator set, else the one built into this version,
//     DefaultRelayURL), as one vedette.research.v1 submission (communityfeed) under a random contributor id that rotates on the first of
//     each month. No relay address at all: nothing is sent. Off under Privacy: nothing is sent. A network error, a 5xx or a 429 is
//     tried again the next day; items the relay rejects are dropped. One audit row per submission, with its counts only.
//   - feed: the signed feed (research.json and its minisign signature, release assets of the feed repository) is downloaded, its
//     signature checked with the release keys over communityfeed.FeedStatement, and handed to findings, which reads the due lines it
//     covers. An older feed than the one seen is refused. Off under Privacy: findings holds no feed.

// DefaultFeedBase is where the signed feed is downloaded from (PRIVACY.md flow 17): <base>/research.json and <base>/research.json.minisig.
const DefaultFeedBase = "https://github.com/KNT048/vedette-feed/releases/latest/download"

// DefaultRelayURL is the relay built into this version (PRIVACY.md flow 17): where a box whose sharing switch is on sends while no
// administrator has set another address. "" ships none, and then nothing is sent. It must be RelayURL's canonical form (a test checks).
const DefaultRelayURL = "https://vedette-feed-relay.vedette-feed.workers.dev"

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
	SubmitRetry   = "retry"   // a network error, a 5xx or a 429: the same items go again the next day
	SubmitRefused = "refused" // the relay refused the submission as a whole (400): its items are dropped
	SubmitFailed  = "failed"  // another answer (a wrong address): tried again the next day
)

// CommunitySource is findings' side (cmd/vedette wires findings.Service): the readings and questions it may share and the feed it applies.
type CommunitySource interface {
	// SharedReadings and SharedQuestions: after since, in the order of their marks, with the mark of each and the mark of the last
	// entry looked at.
	SharedReadings(ctx context.Context, since communityfeed.Mark, limit int) ([]communityfeed.Item, []communityfeed.Mark, communityfeed.Mark, error)
	SharedQuestions(ctx context.Context, since communityfeed.Mark, limit int) ([]communityfeed.Question, []communityfeed.Mark, communityfeed.Mark, error)
	SetCommunityFeed(ctx context.Context, version string, items []communityfeed.FeedItem) int
	ApplyCommunity(ctx context.Context) (int, error)
}

// communityState is the JSON of keyCommunity.
type communityState struct {
	Contributor string             `json:"contributor,omitempty"`
	Month       string             `json:"month,omitempty"`
	SentUpTo    time.Time          `json:"sent_up_to,omitzero"`    // an older box's start of the readings (a time alone): read as SentMark
	SentMark    communityfeed.Mark `json:"sent_mark,omitzero"`     // the mark of the last reading already sent or dropped
	AskedMark   communityfeed.Mark `json:"asked_mark,omitzero"`    // the mark of the last question already sent or dropped
	LastAttempt time.Time          `json:"last_attempt,omitzero"`  // the last submission, whatever its answer
	Last        *submitRecord      `json:"last,omitempty"`         // the last submission's outcome
	Feed        *feedRecord        `json:"feed,omitempty"`         // the last feed download
	FeedVersion string             `json:"feed_version,omitempty"` // the newest feed version applied: an older one is refused
}

type submitRecord struct {
	At        time.Time `json:"at"`
	Status    string    `json:"status"`
	Items     int       `json:"items"`
	Questions int       `json:"questions"`
	Accepted  int       `json:"accepted"`
	Rejected  int       `json:"rejected"`
	Message   string    `json:"message,omitempty"`
}

type feedRecord struct {
	At      time.Time `json:"at"`
	Version string    `json:"version,omitempty"`
	Items   int       `json:"items"`
	Matched int       `json:"matched"` // items about a CVE this box has a possible question of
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
	// RelayClient posts submissions; nil: a client that reaches only public addresses on port 443, no proxy, no redirect.
	RelayClient *http.Client
	// FeedClient downloads the feed; nil: the release download client (github.com and its asset hosts only).
	FeedClient *http.Client
	FeedBase   string // DefaultFeedBase, or a test server
	Trust      func() (release.Trust, error)
	Rand       io.Reader // crypto/rand when nil
}

// Community runs the two halves.
type Community struct {
	c       CommunityConfig
	builtIn string     // DefaultRelayURL; tests set another
	mu      sync.Mutex // one run at a time touches keyCommunity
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
		c.RelayClient = relayClient()
	}
	if c.FeedClient == nil {
		c.FeedClient = newReleaseClient()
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
	return &Community{c: c, builtIn: DefaultRelayURL}, nil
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

func relayClient() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: relayDial}
	return &http.Client{
		Timeout: relayTimeout,
		Transport: &http.Transport{Proxy: nil, DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second, ForceAttemptHTTP2: true},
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
	if !s.LastAttempt.IsZero() && now.Sub(s.LastAttempt) < shareEvery {
		return nil
	}
	if month := communityfeed.Month(now); s.Month != month || !communityfeed.ValidContributor(s.Contributor) {
		id, err := communityfeed.NewContributor(m.c.Rand)
		if err != nil {
			return err
		}
		s.Contributor, s.Month = id, month
	}
	if s.SentMark.At.IsZero() && !s.SentUpTo.IsZero() {
		s.SentMark = communityfeed.Mark{At: s.SentUpTo, Key: "\U0010FFFF"} // every reading of that time was looked at
	}
	s.SentUpTo = time.Time{}
	items, itemMarks, lastItem, err := m.c.Source.SharedReadings(ctx, s.SentMark, communityfeed.MaxItems)
	if err != nil {
		return err
	}
	questions, askedMarks, lastAsked, err := m.c.Source.SharedQuestions(ctx, s.AskedMark, communityfeed.MaxQuestions)
	if err != nil {
		return err
	}
	body, sent, asked, _, err := communityfeed.Encode(s.Contributor, m.c.Version, items, questions)
	if err != nil {
		return err
	}
	// where each list starts next: past what was sent (or refused as a whole), never past an entry cut for the body's size
	sentMark := upTo(s.SentMark, lastItem, itemMarks, len(sent), func(i int) bool {
		return items[i].Validate() == nil && items[i].QuoteCheck != communityfeed.QuotePerson // Encode's own rule
	})
	askedMark := upTo(s.AskedMark, lastAsked, askedMarks, len(asked), func(i int) bool { return questions[i].Validate() == nil })
	if len(sent) == 0 && len(asked) == 0 { // nothing that qualifies: what was looked at is not looked at again
		if sentMark == s.SentMark && askedMark == s.AskedMark {
			return nil
		}
		s.SentMark, s.AskedMark = sentMark, askedMark
		return m.save(ctx, s, nil)
	}
	rec := m.post(ctx, relay+"/v1/submit", body, len(sent)+len(asked))
	rec.At, rec.Items, rec.Questions = now, len(sent), len(asked)
	s.LastAttempt, s.Last = now, &rec
	if rec.Status == SubmitSent || rec.Status == SubmitRefused { // sent, or refused as a whole: never sent again
		s.SentMark, s.AskedMark = sentMark, askedMark
	}
	entry := audit.Entry{User: "system", Action: "privacy.community_submit", Target: "shared research",
		Detail: fmt.Sprintf("%s: %d items, %d questions, %d accepted, %d rejected", rec.Status, rec.Items, rec.Questions, rec.Accepted, rec.Rejected)}
	if err := m.save(ctx, s, &entry); err != nil {
		return err
	}
	if rec.Status != SubmitSent {
		m.c.Log.InfoContext(ctx, "core: the shared research was not accepted by the relay", "status", rec.Status, "message", rec.Message)
	}
	return nil
}

// upTo is where a list's start moves once the first n of its valid entries (valid(i); in the order of their marks) are sent: to last,
// the mark of the last entry looked at, when none was cut; else to the mark of the entry right before the first valid entry not sent,
// so that one goes the next day (marks are unique: no entry of the same time is passed over). Never back before cur.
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

// post sends one submission (n items and questions) and reads the answer.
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
		return submitRecord{Status: SubmitRefused, Rejected: n, Message: "The relay refused the submission as not well formed; its items are dropped."}
	}
	return submitRecord{Status: SubmitFailed, Message: fmt.Sprintf("The relay answered %d; check its address. The box tries again tomorrow.", resp.StatusCode)}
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
		return nil
	}
	s, err := m.state(ctx)
	if err != nil {
		return err
	}
	rec := feedRecord{At: m.c.Clock()}
	f, err := m.fetchFeed(ctx)
	switch {
	case errors.Is(err, errNoFeed):
		rec.Error = "No shared feed is published yet."
	case err != nil:
		rec.Error = err.Error()
	case communityfeed.NewerVersion(s.FeedVersion, f.Version):
		rec.Error = fmt.Sprintf("The feed offered (%s) is older than the one already applied (%s), so it was refused.", f.Version, s.FeedVersion)
	default:
		rec.Version, rec.Items = f.Version, len(f.Items)
		rec.Matched = m.c.Source.SetCommunityFeed(ctx, f.Version, f.Items)
		s.FeedVersion = f.Version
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

var errNoFeed = errors.New("no feed published")

// fetchFeed downloads the feed and its signature and checks the signature before the feed is read as anything but bytes.
func (m *Community) fetchFeed(ctx context.Context) (communityfeed.Feed, error) {
	data, err := m.get(ctx, m.c.FeedBase+"/"+communityfeed.FeedFile, communityfeed.MaxFeedBytes)
	if err != nil {
		return communityfeed.Feed{}, err
	}
	sig, err := m.get(ctx, m.c.FeedBase+"/"+communityfeed.FeedFile+".minisig", release.MaxSigBytes)
	if errors.Is(err, errNoFeed) {
		return communityfeed.Feed{}, errors.New("the feed has no signature, so it was refused")
	}
	if err != nil {
		return communityfeed.Feed{}, err
	}
	var head struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &head) != nil {
		return communityfeed.Feed{}, errors.New("the feed is not readable, so it was refused")
	}
	stmt, err := communityfeed.FeedStatement(head.Version, data)
	if err != nil {
		return communityfeed.Feed{}, errors.New("the feed has no valid version, so it was refused")
	}
	t, err := m.c.Trust()
	if err != nil {
		return communityfeed.Feed{}, err
	}
	if err := release.VerifyContent(stmt, sig, t); err != nil {
		return communityfeed.Feed{}, errors.New("the feed's signature does not verify with the release keys, so it was refused")
	}
	f, dropped, err := communityfeed.ParseFeed(data)
	if err != nil {
		return communityfeed.Feed{}, errors.New("the signed feed is not well formed, so it was refused")
	}
	if dropped > 0 {
		m.c.Log.InfoContext(ctx, "core: shared feed items that are not well formed were skipped", "count", dropped)
	}
	return f, nil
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
}

func communityViewOf(ctx context.Context, db *store.DB, p privacySetting) (communityView, error) {
	var s communityState
	if err := loadSettingJSON(ctx, db, keyCommunity, &s); err != nil {
		return communityView{}, err
	}
	relay, builtIn := relayOf(p, DefaultRelayURL)
	v := communityView{Share: p.communityShare(), Feed: p.communityFeed(), Relay: relay, RelayBuiltIn: builtIn, Last: s.Last, FeedRec: s.Feed}
	if !s.LastAttempt.IsZero() {
		v.NextDue = s.LastAttempt.Add(shareEvery)
	}
	return v, nil
}

// CommunityExample is the submission shown before anything is sent (first-run setup and Privacy): one item and one question with the
// shape and the fields real ones have, of well-known public CVEs, and a contributor id that is not this box's.
func CommunityExample() communityfeed.Submission {
	return communityfeed.Submission{Schema: communityfeed.Schema, Contributor: "c-abcdefghijklmnopqrstuv", BoxVersion: "0.1.12", Items: []communityfeed.Item{{
		CVE: "CVE-2014-6278", Product: communityfeed.Product{CPE: "cpe:2.3:a:gnu:bash"}, Line: "4.3", Verdict: communityfeed.VerdictFixed,
		Scope: communityfeed.Scope{FixedIn: "4.3p30", Note: "the quoted page states these versions"}, Basis: communityfeed.BasisStated,
		URL: "https://bugzilla.redhat.com/show_bug.cgi?id=1147414", Quote: "This parser bug was corrected upstream in bash 4.3p30.",
		QuoteCheck: communityfeed.QuoteTool, Model: "claude-haiku", ResearchedAt: "2026-11-28", Ranges: []communityfeed.Range{{Introduced: "0", Fixed: "4.3p30"}},
		AppliesTo: communityfeed.AppliesRanges, Reason: communityfeed.ReasonStatedRange, RecordModified: "2026-11-20T08:59:00Z", PageFetched: "2026-11-28",
		LineRule: communityfeed.LineRule, Scheme: communityfeed.SchemeDotted,
	}}, Questions: []communityfeed.Question{{
		CVE: "CVE-2023-4966", Product: communityfeed.Product{CPE: "cpe:2.3:a:citrix:netscaler_application_delivery_controller"}, Line: "13.1",
		LineRule: communityfeed.LineRule, Cause: communityfeed.CausePageUnreadable, RecordModified: "2026-11-21T14:02:00Z", AskedAt: "2026-11-28",
	}}}
}

package logs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/listen"
	"github.com/knt048/vedette/modules/logs/signature"
)

// Publisher puts a module event on the bus: *events.Bus satisfies it, so wiring passes the real bus; nil drops events (the
// anomaly job then does nothing).
type Publisher interface {
	// Relay writes events to the event log of the main database for a change committed in logs.db: the module keeps what it has
	// not relayed and relays it again until it succeeds (at least once).
	Relay(ctx context.Context, evs ...events.Event) error
}

// Config is what NewService needs. Config is the main database (configuration, audit), Volume is logs.db (lines and
// counters): they must be two different databases, each with its own writer. Inventory and Box may be nil (no device
// names, no box address).
type Config struct {
	Config *store.DB
	Volume *store.DB
	// DataDir is the box data directory: the Retention card shows the free space of its filesystem. Empty: not shown.
	DataDir   string
	Audit     *audit.Log
	Inventory Inventory
	Box       Box
	// TrustAnchor returns the PEM certificates a device must trust to trust the box certificate (the box CA, or the chain of an owner's
	// certificate): cmd/vedette's agent-intake trust anchor. Nil, or an error (none on plain HTTP, or the leaf is being re-issued): the card falls back to the certificate itself.
	TrustAnchor func() ([]byte, error)
	Log         *slog.Logger
	Clock       func() time.Time // nil: time.Now
	// Zone is the organization's time zone the times in alerts are written in (orgtime); nil: UTC.
	Zone orgtime.Source
	// Syslog is where the listener binds (listener.go); the zero value is every address, port 514 then 5514.
	Syslog SyslogConfig
	// Events receives logs.anomaly.detected (see AnomalyEvent). Nil: no event is sent.
	Events Publisher
	// ModuleOn says whether the module is on: an event for the SIEM that comes while the forwarder job does not run yet waits for it
	// only while the module is on. Nil: off (the event is not queued).
	ModuleOn func() bool
	// NeverCount lists the addresses that the address counters (TopAddresses) never count: the box's own addresses, its gateway and the
	// honeypot's decoys, whatever an untrusted line says. Wiring passes the sources the box already has for "is this the box"
	// (cmd/vedette). It is asked at most every 30 seconds with a short timeout. An error (a set that is not known yet, an unreadable decoy
	// record) keeps the last set that was known, and the addresses it returned with the error are used only while there is none. Nil: none is
	// listed (the loopback, unspecified, multicast, link-local and broadcast addresses are never counted in any case).
	NeverCount func(ctx context.Context) ([]netip.Addr, error)
	// Secrets seals the SIEM signing key (SYS-4). Required to save or read the SIEM configuration.
	Secrets *secrets.Store
	// BoxAddrs is the machine's addresses (vedette-host, the container's gateway): no SIEM on Vedette's own ports there (loopback
	// and the container's own interfaces are refused on every port, read at every check); known=false means the box does not know them
	// yet, and then no connection is made (fail closed). Nil: none (tests).
	BoxAddrs func() (addrs []netip.Addr, known bool)
	// SelfAddrs lists more addresses that are Vedette itself (the honeypot's decoys): no SIEM there on any port. nil: none.
	SelfAddrs func() []netip.Addr
	// Hostname is the box's name, the HOSTNAME of every syslog record, the dvchost of every CEF record (sent with no syslog header) and
	// the "box" of every JSON record sent to the SIEM (#471). Wiring passes the OS host name vedette-host reports (core runs in a container, whose own name is not the machine's),
	// already checked against RFC 1123. Nil or "": "vedette". The formatters still make it a plain token (asciiToken, siemText).
	Hostname func(ctx context.Context) string
	// Feeds is where destinations are looked up (iochits.go). Nil: no lookup, no bad connections. The adapter answers ErrFeedsOff while the
	// feeds module is off (PRE-3). The hits are announced on Events: logs.ioc_hit.detected and logs.bad_address.detected.
	Feeds Feeds
	// Incidents says whether the incident an event of this module would count on (logs.bad_address.detected, logs.anomaly.detected)
	// was resolved, by a person or by Vedette, at or after since, with none of its key open: notify's ResolvedSince, wired while notify is
	// on. A bad connection inside IocDedupe is held back as a repeat only while it says false: a repeat after
	// its incident was resolved is a new hit or incident (the hourly budgets still apply). Nil, or an error: false.
	Incidents func(ctx context.Context, event string, data any, since time.Time) (bool, error)
	// Facts is what the box knows about itself and its network, asked once for a pass of the stories that needs it; an error makes the
	// pass wait. Nil: nothing is known.
	Facts func(ctx context.Context) (Facts, error)
	// Alarmed says whether a high or critical incident that is not resolved and was seen after since is about this device ("" none
	// known) or this address, the incident of the story except aside: notify's OpenAbout. Nil: never.
	Alarmed func(ctx context.Context, deviceID, address, except string, since time.Time) (bool, error)
	// AtRisk says whether a flaw of this device is being used in attacks. Nil: never.
	AtRisk func(ctx context.Context, deviceID string) (bool, error)
	// Handled says what people did about the incidents of a story: notify's StoryHandled. Nil: nothing is known.
	Handled func(ctx context.Context, story string) (Handled, error)
	// Received is handed every batch of lines once it is stored, with the kind and name of each line's source: the intrusion detection
	// module reads the IPS and IDS events among them (cmd/vedette wires it while that module is on). It is called after the batch's
	// transaction committed and must not block or write the main database in the call (INV-12). Nil: nothing is handed over.
	Received func(ctx context.Context, lines []StoredLine)
	// Mirror is the mirror (SPAN) port the passive sensor listens on, nil when none is set (or its module is off). Nil: never one.
	Mirror func(ctx context.Context) (*MirrorPort, error)
}

// Service owns logs_sources and logs_retention (main database) and logs_events and the counters (logs.db). Every
// mutation of the configuration runs in one transaction with its core_audit row (SYS-3).
type Service struct {
	cfg Config
	now func() time.Time
	// sigs reads the signature of a line (the profiles in data/profiles, loaded and checked when the service is made).
	sigs *signature.Set
	// exportBytes is ExportMaxBytes; a variable so that a test can lower it.
	exportBytes int64
	// keepMin is diskKeepMin; a variable so that a test can lower it.
	keepMin int64
	// disk reads the free and total space of the filesystem of a directory (store.DiskSpace; a test fakes it). space caches the storage
	// limit and the last disk reading for Ingest's check (space.go); spaceMu guards it.
	disk    func(dir string) (free, total int64, err error)
	spaceMu sync.Mutex
	space   spaceCache
	// kick wakes the purge job (capacity 1); Ingest sends without blocking when the volume is over the bound.
	kick chan struct{}
	// lastStart is when the last purge started; read and written only by the purge job's loop, which is safe only because there
	// is exactly one loop per Service (one Run of the job at a time).
	lastStart time.Time
	// afterPass, when set by a test, runs each time the loop has handled a wake-up (ran: a purge ran, not skipped by the gap).
	afterPass func(ran bool)
	// chunk is purgeChunk; afterChunk, when set by a test, runs after every purge transaction (the writer is free then).
	chunk int
	// searchSem holds MaxSearches tokens; searchTimeout is SearchTimeout (a field so that a test can shorten it).
	searchSem chan struct{}
	// aiSearch are the slots of the searches for an AI model: [0] in the background, [1] one a person waits for (aisearch.go).
	aiSearch      [2]chan struct{}
	searchTimeout time.Duration
	afterChunk    func()
	// scanRows is scanChunk; timeUp, when set by a test, says the keyword search's time is up after n chunks (no real clock).
	scanRows int
	timeUp   func(chunks int) bool
	// afterStart, when set by a test, runs right after the "logs.purge_started" row is written.
	afterStart func()
	// afterCount, when set by a test, runs in settleSizes between counting the lines and writing the sizes.
	afterCount func()
	// afterMaxRead, when set by a test, runs in limitsFor between reading the storage limit and keeping it in the cache.
	afterMaxRead func()
	// changed wakes the syslog listener (capacity 1) when the sources change; listening is the running listener, nil when none.
	changed chan struct{}
	// loadForListener, when set by a test, replaces the read of the sources that feeds the listener.
	loadForListener func(context.Context) ([]sourceRow, error)
	listening       atomic.Pointer[listen.Server]
	// listenSince is when the running listener started (unix ns, 0: none); iocFailed when a threat lookup last failed.
	listenSince atomic.Int64
	iocFailed   atomic.Int64
	// What the health checks remember between two runs; healthMu guards it.
	healthMu    sync.Mutex
	droppedSeen int64
	droppedRise time.Time
	pauseSeen   time.Time
	siem        siemState
	// snap is the last reading of the signature counters, shared by the digest and the events (anomaly.go).
	snapMu  sync.Mutex
	snap    *snapshot
	snapGen uint64 // bumped by every dropSnapshot
	// never is the answer of Config.NeverCount, asked again after neverCountTTL.
	neverMu sync.Mutex
	never   neverSet
	// pend is the exact count of the addresses that have no row in the open buckets (addresses.go); pendMu guards it.
	pendMu  sync.Mutex
	pend    map[pendKey]pendVal
	pendSeq uint64
	// SIEM forwarding (siem*.go): the queue, whether the forwarder job runs, the configuration it works from (nil = not read yet or
	// just changed) and the signal to read it again. allowLoopback is for tests only.
	siemQ         *siemQueue
	siemRunning   atomic.Bool
	siemCache     atomic.Pointer[siemRow]
	siemReload    chan struct{}
	siemMu        sync.Mutex // makes "bump the generation and forget the cache" and "check the generation and store the cache" one step
	allowLoopback bool
	// IOC matching (iochits.go): the failure last logged (so that a run of the same one is said once), and how many hits were announced in the clock hour iocHour.
	iocWorked   atomic.Bool // a threat lookup worked since the start
	iocWarned   atomic.Pointer[string]
	relayMu     sync.Mutex
	relayKeep   [][]events.Event // announcements of logs.db changes not relayed yet (relayOrKeep)
	mirrorMu    sync.Mutex
	mirrorSaved map[mirrorLine]bool // the lines saved of a mirror batch that comes again (MatchMirror)
	iocMu       sync.Mutex
	iocHour     int64
	iocTimeout  time.Duration // iocLookupTimeout; a field so that a test can lower it
	iocSent     int
	// iocSentCritical counts the critical hits announced in iocHour; iocSent the others.
	iocSentCritical int
	iocCapLogged    int64
	iocCapAt        time.Time                                                                 // when the summary of the hour iocCapLogged was announced
	siemSendFn      func(ctx context.Context, cfg siemRow, recs []siemRecord) (string, error) // tests only
	// sec is what Ingest remembers between batches about sign-ins (seccount.go); stories is the loop that makes stories (stories.go).
	sec     secCounters
	stories storyLoop
	// read and reads are what a line and a kind of device say happened (the event files of sigs; a test replaces them).
	read  func(kind, line string) signature.Result
	reads func(kind string) signature.Reads
	// scanned counts a connection between two inside addresses and returns how many addresses the source of it has tried, 0 while
	// that is no scan (scan.go).
	scanned func(c signature.InsideConn, at time.Time) (targets int)
	scans   scans
	// learn and learnScan are how long a source is read before something can be new for it (0: story.DefaultSettings), and mediumCap
	// how many new medium stories are told a day; a test lowers them.
	learn, learnScan time.Duration
	mediumCap        int
	// used are the learned rules in use (learnedread.go), nil until read; usedMu makes reading and dropping them one step each.
	used   atomic.Pointer[learnedUse]
	usedMu sync.Mutex
	missed missedLines
	// wake wakes the loop of the stories (capacity 1) after a batch with events.
	wake chan struct{}
	// secRows is maxSecRows; a test lowers it.
	secRows int
}

// NewService returns the service. Config, Volume, Audit and Log are required, and Config and Volume must differ.
func NewService(cfg Config) (*Service, error) {
	if cfg.Config == nil || cfg.Volume == nil || cfg.Audit == nil || cfg.Log == nil {
		return nil, errors.New("logs: creating service: Config, Volume, Audit and Log are required")
	}
	if cfg.Config == cfg.Volume {
		return nil, errors.New("logs: creating service: the volume must be a database of its own, not the main one")
	}
	now := cfg.Clock
	if now == nil {
		now = time.Now
	}
	sigs, err := signature.Load(profileFiles, "data/profiles")
	if err != nil { // fail closed: a box with a broken profile must not run its digest on half a rule
		return nil, fmt.Errorf("logs: creating service: %w", err)
	}
	if err := sigs.LoadEvents(eventFiles, "data/events"); err != nil {
		return nil, fmt.Errorf("logs: creating service: %w", err)
	}
	s := &Service{cfg: cfg, now: now, sigs: sigs, exportBytes: ExportMaxBytes, keepMin: diskKeepMin, disk: store.DiskSpace, chunk: purgeChunk, scanRows: scanChunk, kick: make(chan struct{}, 1), changed: make(chan struct{}, 1), searchSem: make(chan struct{}, MaxSearches), searchTimeout: SearchTimeout, iocTimeout: iocLookupTimeout, siemQ: newSiemQueue(SiemQueueMax), siemReload: make(chan struct{}, 1),
		read: sigs.Of, reads: sigs.Reads, wake: make(chan struct{}, 1), secRows: maxSecRows, mediumCap: mediumPerDay}
	s.scanned = s.scans.note
	s.aiSearch = [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}
	return s, nil
}

func (s *Service) ts() time.Time { return s.now().UTC().Truncate(time.Millisecond) }

func notFound() error { return apierr.New(404, "not_found", "No such log source.") }

type sourceRow struct {
	ID, Kind, Name, SenderIP, Proto string
	Port                            int
	ClientCert                      string // the pin of a tls source, "" = none
	CreatedAt                       time.Time
	Since                           time.Time // signatures_since: zero when the kind and the sender never changed
	Started                         time.Time // when the counters first saw a line of it (after Since); set by anomalies, zero when none
}

func (s *Service) loadSources(ctx context.Context) ([]sourceRow, error) {
	rows, err := s.cfg.Config.Reader().QueryContext(ctx, `SELECT id, kind, name, sender_ip, proto, port, client_cert_sha256, created_at, signatures_since FROM logs_sources ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading sources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []sourceRow
	for rows.Next() {
		var r sourceRow
		var created string
		var since sql.NullString
		if err := rows.Scan(&r.ID, &r.Kind, &r.Name, &r.SenderIP, &r.Proto, &r.Port, &r.ClientCert, &created, &since); err != nil {
			return nil, fmt.Errorf("logs: reading sources: %w", err)
		}
		if r.CreatedAt, err = time.Parse("2006-01-02T15:04:05.000Z", created); err != nil {
			return nil, fmt.Errorf("logs: reading sources: %w", err)
		}
		if since.Valid {
			if r.Since, err = time.Parse("2006-01-02T15:04:05.000Z", since.String); err != nil {
				return nil, fmt.Errorf("logs: reading sources: %w", err)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SourceName is the id, name and device kind of a declared source.
type SourceName struct{ ID, Name, Kind string }

// SourceNames lists the declared sources by creation time (id, name, kind) from logs_sources only: no inventory lookup, no volume read, no box
// address. It is the narrow read for a caller that asks often (response, once a minute, to name the sources of its log rules); Sources is
// the Logs page view and costs much more.
func (s *Service) SourceNames(ctx context.Context) ([]SourceName, error) {
	rows, err := s.cfg.Config.Reader().QueryContext(ctx, `SELECT id, name, kind FROM logs_sources ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading sources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []SourceName{}
	for rows.Next() {
		var n SourceName
		if err := rows.Scan(&n.ID, &n.Name, &n.Kind); err != nil {
			return nil, fmt.Errorf("logs: reading sources: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Sources lists the declared sources with their state, the box address and the retention (GET /logs/sources).
func (s *Service) Sources(ctx context.Context) (SourcesView, error) {
	rows, err := s.loadSources(ctx)
	if err != nil {
		return SourcesView{}, err
	}
	out := SourcesView{Sources: make([]Source, 0, len(rows))}
	if out.Box, err = s.box(ctx); err != nil {
		return SourcesView{}, err
	}
	// File-system reads, two PRAGMAs and one read of the ts index, no row scan; an unreadable value is null, never a failed page.
	if n, err := s.cfg.Volume.Size(); err == nil {
		out.LogsBytes = &n
	}
	if err := s.storageView(ctx, &out); err != nil {
		return SourcesView{}, err
	}
	seen, err := s.lastReceived(ctx)
	if err != nil {
		return SourcesView{}, err
	}
	perHour, err := s.linesSince(ctx, s.now().Add(-time.Hour))
	if err != nil {
		return SourcesView{}, err
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return SourcesView{}, err
	}
	kept, err := s.kept(ctx)
	if err != nil {
		return SourcesView{}, err
	}
	out.Mirror = s.mirrorView(ctx, pol[MirrorSourceID], kept[MirrorSourceID], perHour[MirrorSourceID])
	devices, err := s.devicesFor(ctx, rows)
	if err != nil {
		return SourcesView{}, err
	}
	now := s.now()
	coverage, err := s.coverage(ctx, rows)
	if err != nil {
		return SourcesView{}, err
	}
	for _, r := range rows {
		src := Source{ID: r.ID, Kind: r.Kind, Name: r.Name, SenderIP: r.SenderIP, Proto: r.Proto, Port: r.Port, CreatedAt: r.CreatedAt, LinesPerHour: perHour[r.ID], State: "never", Policy: pol[r.ID].Policy, Kept: kept[r.ID],
			Coverage: coverage[r.ID]}
		if t, ok := seen[r.ID]; ok {
			src.LastReceived = &t
			src.State = "receiving"
			if now.Sub(t) > silentAfter {
				src.State = "silent"
			}
		}
		if r.ClientCert != "" {
			pin := r.ClientCert
			src.ClientCert = &pin
		}
		src.AssetMatches = []AssetMatch{}
		switch found := devices[r.SenderIP]; len(found) {
		case 0:
		case 1:
			id, name := found[0].ID, found[0].Name
			src.AssetID, src.AssetName = &id, &name
			if found[0].Via != ViaListedIP {
				via := found[0].Via
				src.AssetVia = &via
			}
		default: // two devices have this address: say so, the customer picks
			for _, m := range found {
				am := AssetMatch{ID: m.ID, Name: m.Name}
				if m.Via != ViaListedIP {
					via := m.Via
					am.Via = &via
				}
				src.AssetMatches = append(src.AssetMatches, am)
			}
		}
		out.Sources = append(out.Sources, src)
	}
	return out, nil
}

func (s *Service) box(ctx context.Context) (BoxInfo, error) {
	if s.cfg.Box == nil {
		return BoxInfo{Hostname: "vedette", TLS: s.boxTLS(ctx)}, nil
	}
	b, err := s.cfg.Box.Info(ctx)
	if err != nil {
		return BoxInfo{}, fmt.Errorf("logs: reading the box address: %w", err)
	}
	b.TLS = s.boxTLS(ctx)
	return b, nil
}

// boxTLS describes the certificate the syslog TLS port presents (what a device must trust): nil when the box has no TLS
// configuration or its certificate cannot be read (logged; the page then simply shows nothing). It asks GetCertificate as a handshake
// would, so a renewed certificate shows at once.
func (s *Service) boxTLS(ctx context.Context) *BoxTLS {
	cfg := s.cfg.Syslog.TLS
	if cfg == nil {
		return nil
	}
	var cert *tls.Certificate
	switch {
	case cfg.GetCertificate != nil:
		c, err := cfg.GetCertificate(&tls.ClientHelloInfo{Conn: nil, SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12}})
		if err != nil || c == nil {
			s.cfg.Log.WarnContext(ctx, "logs: the box certificate for syslog over TLS could not be read", "err", err)
			return nil
		}
		cert = c
	case len(cfg.Certificates) > 0:
		cert = &cfg.Certificates[0]
	default:
		return nil
	}
	if len(cert.Certificate) == 0 {
		return nil
	}
	der := cert.Certificate[0]
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: the box certificate for syslog over TLS could not be parsed", "err", err)
		return nil
	}
	out := &BoxTLS{Issuer: leaf.Issuer.String(), Port: tlsDevicePort(s.cfg.Syslog.Ports)}
	pick := leaf // the certificate to import
	switch {
	case bytes.Equal(leaf.RawIssuer, leaf.RawSubject):
		out.Kind = "self_signed"
	default:
		out.Kind = "issued"
		if anchors := s.trustAnchors(); len(anchors) > 0 {
			pick = anchors[0]
			out.PEM = pemOf(anchors)
			for _, c := range anchors {
				if c.Subject.CommonName == boxCAName && leaf.CheckSignatureFrom(c) == nil {
					out.Kind, pick, out.PEM = "box_ca", c, pemOf([]*x509.Certificate{c})
					break
				}
			}
		}
	}
	if out.PEM == "" {
		if out.Kind == "issued" && leaf.Issuer.CommonName == boxCAName {
			return nil // the box CA signed it but cannot be handed out now (the leaf is being re-issued): no card, not a wrong one
		}
		out.PEM = pemOf([]*x509.Certificate{pick})
	}
	sum := sha256.Sum256(pick.Raw)
	out.Fingerprint, out.Subject, out.NotAfter = hex.EncodeToString(sum[:]), pick.Subject.String(), pick.NotAfter.UTC()
	return out
}

// boxCAName is the common name of the box's own certificate authority (cmd/vedette boxca.go).
const boxCAName = "Vedette box CA"

// trustAnchors are the CERTIFICATE blocks of Config.TrustAnchor (a private key in an owner's combined file is never kept); none when it
// is not set or fails.
func (s *Service) trustAnchors() []*x509.Certificate {
	if s.cfg.TrustAnchor == nil {
		return nil
	}
	raw, err := s.cfg.TrustAnchor()
	if err != nil {
		s.cfg.Log.Warn("logs: the box certificate authority cannot be read; the Sources page hides the certificate card", "err", err)
		return nil
	}
	var out []*x509.Certificate
	for len(out) < 8 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func pemOf(cs []*x509.Certificate) string {
	var b []byte
	for _, c := range cs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return string(b)
}

// tlsDevicePort is the port a device sends syslog over TLS to: 6514 on a default box (514, or 5514 inside the core container, which
// publishes 6514), p+1 for another configured port (listen.tlsPorts).
func tlsDevicePort(ports []int) int {
	if len(ports) == 0 || ports[0] <= 0 || ports[0] == 514 || ports[0] == 5514 {
		return 6514
	}
	return min(ports[0]+1, 65535)
}

// hostname is Config.Hostname, "vedette" without one.
func (s *Service) hostname(ctx context.Context) string {
	if s.cfg.Hostname != nil {
		if h := s.cfg.Hostname(ctx); h != "" {
			return h
		}
	}
	return "vedette"
}

func (s *Service) devicesFor(ctx context.Context, rows []sourceRow) (map[string][]DeviceMatch, error) {
	if s.cfg.Inventory == nil || len(rows) == 0 {
		return nil, nil
	}
	ips := make([]string, len(rows))
	for i, r := range rows {
		ips[i] = r.SenderIP
	}
	d, err := s.cfg.Inventory.DevicesAt(ctx, ips)
	if err != nil {
		return nil, fmt.Errorf("logs: reading devices: %w", err)
	}
	return d, nil
}

func (s *Service) lastReceived(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT source_id, last_received FROM logs_source_seen`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading last received: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, ts string
		if err := rows.Scan(&id, &ts); err != nil {
			return nil, fmt.Errorf("logs: reading last received: %w", err)
		}
		t, err := time.Parse("2006-01-02T15:04:05.000Z", ts)
		if err != nil {
			return nil, fmt.Errorf("logs: reading last received: %w", err)
		}
		out[id] = t
	}
	return out, rows.Err()
}

// linesSince sums the counters of every source from the bucket that contains since.
func (s *Service) linesSince(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT source_id, sum(lines) FROM logs_source_buckets WHERE bucket > ? GROUP BY source_id`, since.Unix()/bucketSeconds)
	if err != nil {
		return nil, fmt.Errorf("logs: reading counters: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("logs: reading counters: %w", err)
		}
		out[id] = n
	}
	return out, rows.Err()
}

// view builds the API row of one source just written.
func (s *Service) view(ctx context.Context, id string) (Source, error) {
	v, err := s.Sources(ctx)
	if err != nil {
		return Source{}, err
	}
	for _, src := range v.Sources {
		if src.ID == id {
			return src, nil
		}
	}
	return Source{}, notFound()
}

// pinned is the audit words for a source that requires a client certificate (the fingerprint itself is public and short enough to say).
func pinned(in Input) string {
	if in.ClientCertSHA256 == "" {
		return ""
	}
	return " client-cert " + in.ClientCertSHA256[:16]
}

func duplicate() error {
	return apierr.New(409, "duplicate", "There is already a log source with this IP address. Edit that one instead of adding a new one: a UDP source also takes lines from its IP over TCP.")
}

// AddSource declares a source (POST /logs/sources). One source per sender address.
func (s *Service) AddSource(ctx context.Context, user string, in Input) (Source, error) {
	in, err := in.normalize(s.cfg.Syslog.TLS != nil)
	if err != nil {
		return Source{}, err
	}
	id := store.NewID("ls")
	err = s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		if err := s.checkSender(ctx, tx, in.SenderIP, ""); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO logs_sources (id, kind, name, sender_ip, proto, port, client_cert_sha256, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			id, in.Kind, in.Name, in.SenderIP, in.Proto, in.Port, in.ClientCertSHA256, store.FormatTS(s.now())); err != nil {
			if store.IsUniqueViolation(err) {
				return duplicate()
			}
			return fmt.Errorf("logs: adding a source: %w", err)
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "logs.source_add", Target: in.Name, Detail: fmt.Sprintf("%s %s %s/%d%s", in.Kind, in.SenderIP, in.Proto, in.Port, pinned(in))})
	})
	if err != nil {
		return Source{}, err
	}
	s.sourcesChanged()
	return s.view(ctx, id)
}

// checkSender answers 409 when another source already has this sender address.
func (s *Service) checkSender(ctx context.Context, tx *sql.Tx, ip, selfID string) error {
	var other string
	err := tx.QueryRowContext(ctx, `SELECT id FROM logs_sources WHERE sender_ip = ? AND id <> ?`, ip, selfID).Scan(&other)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("logs: checking the sender address: %w", err)
	}
	return duplicate()
}

// UpdateSource edits a source (PUT /logs/sources/{id}). A missing source is 404 before the input is judged, as in the mock.
func (s *Service) UpdateSource(ctx context.Context, user, id string, in Input) (Source, error) {
	var exists int
	if err := s.cfg.Config.Reader().QueryRowContext(ctx, `SELECT count(*) FROM logs_sources WHERE id = ?`, id).Scan(&exists); err != nil {
		return Source{}, fmt.Errorf("logs: reading a source: %w", err)
	}
	if exists == 0 {
		return Source{}, notFound()
	}
	in, err := in.normalize(s.cfg.Syslog.TLS != nil)
	if err != nil {
		return Source{}, err
	}
	err = s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		if err := s.checkSender(ctx, tx, in.SenderIP, id); err != nil {
			return err
		}
		// What was learned is about a device of one type: a source that becomes another starts again.
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_learned WHERE source_id = ?1 AND EXISTS (SELECT 1 FROM logs_sources WHERE id = ?1 AND kind <> ?2)`, id, in.Kind); err != nil {
			return fmt.Errorf("logs: dropping what was learned: %w", err)
		}
		res, err := tx.ExecContext(ctx, `UPDATE logs_sources SET signatures_since = CASE WHEN kind <> ?1 OR sender_ip <> ?3 THEN ?7 ELSE signatures_since END, kind = ?1, name = ?2, sender_ip = ?3, proto = ?4, port = ?5, client_cert_sha256 = ?8 WHERE id = ?6`, in.Kind, in.Name, in.SenderIP, in.Proto, in.Port, id, store.FormatTS(s.now()), in.ClientCertSHA256)
		if err != nil {
			if store.IsUniqueViolation(err) {
				return duplicate()
			}
			return fmt.Errorf("logs: editing a source: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return notFound() // deleted between the check and the write
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "logs.source_edit", Target: in.Name, Detail: fmt.Sprintf("%s %s %s/%d%s", in.Kind, in.SenderIP, in.Proto, in.Port, pinned(in))})
	})
	if err != nil {
		return Source{}, err
	}
	s.sourcesChanged()
	s.forgetInUse()
	s.missed.forget(id)
	return s.view(ctx, id)
}

// DeleteSource removes a source (DELETE /logs/sources/{id}). The lines it sent are kept by the rules it had, under its name (INV-4).
func (s *Service) DeleteSource(ctx context.Context, user, id string) error {
	err := s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		var name string
		err := tx.QueryRowContext(ctx, `SELECT name FROM logs_sources WHERE id = ?`, id).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return notFound()
		}
		if err != nil {
			return fmt.Errorf("logs: reading a source: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO logs_other_sources (id, name, save_lines, keep_hours, max_bytes) SELECT id, name, 0, keep_hours, max_bytes FROM logs_sources WHERE id = ?`, id); err != nil {
			return fmt.Errorf("logs: keeping the rules of a deleted source: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_learned WHERE source_id = ?`, id); err != nil {
			return fmt.Errorf("logs: dropping what was learned: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_sources WHERE id = ?`, id); err != nil {
			return fmt.Errorf("logs: deleting a source: %w", err)
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "logs.source_delete", Target: name, Detail: "logs already received are kept as long as the source kept them"})
	})
	if err == nil {
		s.sourcesChanged()
		s.forgetInUse()
		s.missed.forget(id)
	}
	return err
}

// Digest is the answer of GET /logs/digest: the lines of the last 24 hours, the new kinds of line, the spikes (INV-6) and the connections to
// addresses and names that a threat feed lists (INV-7, read from logs_ioc_hits on every call, so a new hit shows at once).
func (s *Service) Digest(ctx context.Context) (Digest, error) {
	lines, err := s.linesSince(ctx, s.now().Add(-24*time.Hour))
	if err != nil {
		return Digest{}, err
	}
	total := 0
	for _, n := range lines {
		total += n
	}
	d := Digest{GeneratedAt: s.ts(), Lines24h: total, BaselineDays: BaselineDays, New: []NewItem{}, Spikes: []SpikeItem{}, BadConnections: []IocHit{}}
	if s.cfg.Feeds == nil || s.cfg.Feeds.On() { // PRE-3: with the feeds module off the list is empty (the page says why); the stored hits are kept
		if d.BadConnections, err = s.iocHits(ctx, `ts >= ?`, DigestMax, store.FormatTS(s.now().Add(-24*time.Hour))); err != nil {
			return Digest{}, err
		}
		if s.cfg.Feeds != nil {
			listed, err := s.cfg.Feeds.Listed(ctx)
			if err != nil {
				s.cfg.Log.WarnContext(ctx, "logs: digest: cannot tell whether a feed lists indicators", "err", err)
				listed = true // the page keeps the plain "none" text
			}
			d.IOCMatching = listed
		}
	}
	found, names, err := s.snapshotted(ctx)
	if err != nil {
		return Digest{}, err
	}
	d.HistoryDays = historyDays(names, s.now())
	d.New, d.Spikes, err = s.digestItems(ctx, found, names)
	return d, err
}

// historyDays is how many whole days of logs the digest has to compare with, at most BaselineDays: counted from the first line of the
// source heard from the longest (or its last change of kind or sender). Below BaselineDays the page says it is still learning.
func historyDays(names map[string]sourceRow, now time.Time) int {
	n := 0
	for _, r := range names {
		if !r.Started.IsZero() {
			n = max(n, int(now.Sub(r.Started)/day))
		}
	}
	return min(n, BaselineDays)
}

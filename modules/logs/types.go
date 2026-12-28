package logs

import (
	"context"
	"strings"
	"time"

	"github.com/knt048/vedette/modules/logs/listen"
)

// ModuleID is the id of the module in the registry and in core/jobs.
const ModuleID = "logs"

// Limits (CONTRACT, INV-1, INV-5; starting points to measure, ponytail).
const (
	// MaxLineBytes is the longest line kept: longer ones are cut on a character boundary (the listener, L2, already bounds
	// the wire at 8 KiB; this is the second bound on the consumer's side).
	MaxLineBytes = 2048
	// MaxBatch is the most lines one Ingest call takes (like the 500 items of the observation wire).
	MaxBatch = 500
	// maxIngestLineBytes is where a line is cut before it is sanitized: the sanitizer walks the whole string, and a line of
	// megabytes would be walked for 2,048 bytes of result.
	maxIngestLineBytes = 4 * MaxLineBytes
	// ExportMaxBytes caps what the device_logs export source writes: core caps the whole export at 128 MiB and one
	// source must not use it all. A line is counted as 2 x its bytes + 128, which is an upper bound of what it writes: the JSON
	// object is {"id":"le-<up to 19 digits>","ts":<24>,"source_id":"ls-<26>"=29 characters,"line":"..."} plus a newline, a fixed
	// part of at most 118 bytes, and the line text, already sanitized (no control character but the tab), at most doubles when it
	// is written (a quote, a backslash and a tab become two bytes; the rest is written as it is: no HTML or \u escaping).
	ExportMaxBytes = 32 << 20
	// EventsPage is how many of the newest events GET /logs/events returns.
	EventsPage = 200
	// CountCap is where the "total" of a search stops counting (a count of millions would make every search slow).
	CountCap = 100_000
	// purgeChunk is how many rows one purge transaction deletes: the writer is free between two chunks.
	purgeChunk = 10_000
	// silentAfter is how long without a line before a source that has sent something shows as "silent".
	silentAfter = time.Hour
	// SearchTimeout bounds one search of the lines; MaxSearches is how many may run at once on a box. A search is a scan
	// (instr over the window), so a viewer typing in the box must not be able to occupy the database.
	SearchTimeout = 5 * time.Second
	MaxSearches   = 2
	// scanChunk is how many rows (by the ts index, newest first) one step of a keyword search reads: the time budget is checked between
	// steps, and a step of this size costs well under a second on a 5 million line box.
	scanChunk = 20_000
	// bucketSeconds is the width of a counter bucket.
	bucketSeconds = 300
)

// Input is what a source is created or edited with (SourceInput of contract.ts).
type Input struct {
	Kind     string
	Name     string
	SenderIP string
	Proto    string
	Port     int
	// ClientCertSHA256 pins the client certificate of a tls source (64 lowercase hex characters); "" = no pin.
	ClientCertSHA256 string
}

// Source is a log source as the API shows it (LogSource of contract.ts).
type Source struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Name      string  `json:"name"`
	SenderIP  string  `json:"sender_ip"`
	AssetID   *string `json:"asset_id"`
	AssetName *string `json:"asset_name"`
	// AssetVia is how the device above was found when it is not by its listed IP (ViaSNMPRead); nil for a listed IP or no device.
	AssetVia *string `json:"asset_via"`
	// AssetMatches lists every device that has the address when it is more than one (AssetID and AssetName are then nil: the customer
	// picks); empty otherwise.
	AssetMatches []AssetMatch `json:"asset_matches"`
	Proto        string       `json:"proto"`
	Port         int          `json:"port"`
	LastReceived *time.Time   `json:"last_received"`
	LinesPerHour int          `json:"lines_per_hour"`
	State        string       `json:"state"` // receiving | silent | never
	CreatedAt    time.Time    `json:"created_at"`
	ClientCert   *string      `json:"client_cert_sha256"` // nil: no pin
	// Coverage is what the box reads from its lines besides connections.
	Coverage Coverage `json:"coverage"`
	Policy
	Kept
}

// MirrorPort is the mirror (SPAN) port as the passive sensor last measured it (Config.Mirror).
type MirrorPort struct {
	Iface      string
	Receiving  bool // traffic of other devices arrives
	PacketsPS  int
	LastPacket time.Time // zero: none
}

// MirrorView is the mirror port as a log source (LogMirror of contract.ts).
type MirrorView struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Iface        string     `json:"iface"`
	State        string     `json:"state"` // receiving | silent
	PacketsPerS  int        `json:"packets_per_s"`
	LastPacketAt *time.Time `json:"last_packet_at"`
	LinesPerHour int        `json:"lines_per_hour"` // lines stored: 0 while they are not saved
	Policy
	Kept
}

// BoxInfo says where the box listens (SourcesResponse.box).
type BoxInfo struct {
	IP       *string `json:"ip"` // nil when no LAN range is declared, or the box has no address in it (in a container it cannot see the host's)
	Hostname string  `json:"hostname"`
	LAN      *string `json:"lan"`
	Iface    string  `json:"iface"`
	TLS      *BoxTLS `json:"tls,omitempty"` // the certificate of the syslog TLS port; nil when the box serves no TLS
}

// BoxTLS is what a device must trust to send syslog over TLS (BoxTls of contract.ts), public data. PEM, Fingerprint, Subject and NotAfter
// describe the certificate to import: the box CA that signed the box's own (re-issued) certificate (Kind box_ca), the
// certificate itself when it is self-signed, or the certificates the owner gave the box when another authority issued it.
type BoxTLS struct {
	Kind        string    `json:"kind"`   // box_ca | self_signed | issued: which certificate PEM holds and why
	Issuer      string    `json:"issuer"` // the issuer of the certificate the box presents
	Port        int       `json:"port"`   // the port a device sends to
	Fingerprint string    `json:"fingerprint_sha256"`
	Subject     string    `json:"subject"`
	NotAfter    time.Time `json:"not_after"`
	PEM         string    `json:"pem"`
}

// SourcesView is the answer of GET /logs/sources.
type SourcesView struct {
	Box     BoxInfo  `json:"box"`
	Sources []Source `json:"sources"`
	// Mirror is the mirror port; null when no card is set as one.
	Mirror *MirrorView `json:"mirror"`
	// LogsBytes is the disk space the kept logs take (logs.db and its write-ahead log); DiskFreeBytes is the space left on the filesystem of the
	// box data directory. Each is null when it cannot be read.
	LogsBytes     *int64 `json:"logs_bytes"`
	DiskFreeBytes *int64 `json:"disk_free_bytes"`
	// SharedBytes is what the kept logs of every source together may take now, and AutoBytes what that is with no limit chosen (null: the
	// disk was not read yet). MaxBytes is the lower shared limit an administrator chose (null: automatic). LogsUsedBytes is what the
	// sources keep by their own sizes, what the limit counts. DiskTotalBytes is the size of the data directory's filesystem and DiskFloorBytes what the logs always leave free on it. OldestLineAt is the oldest line kept
	// (null: none), SpaceCut the last time lines were deleted for space (null: never). Each is null when it cannot be read.
	SharedBytes    *int64     `json:"shared_bytes"`
	AutoBytes      *int64     `json:"auto_bytes"`
	MaxBytes       *int64     `json:"max_bytes"`
	LogsUsedBytes  *int64     `json:"logs_used_bytes"`
	DiskTotalBytes *int64     `json:"disk_total_bytes"`
	DiskFloorBytes *int64     `json:"disk_floor_bytes"`
	OldestLineAt   *time.Time `json:"oldest_line_at"`
	SpaceCut       *SpaceCut  `json:"space_cut"`
	// Paused says storing new lines is paused because the disk is nearly full for reasons other than the logs: since when and how many
	// lines were dropped since (counted in memory). Null: lines are stored.
	Paused *Paused `json:"paused"`
}

// Paused is a pause of storing (SourcesView.Paused).
type Paused struct {
	Since        time.Time `json:"since"`
	LinesDropped int64     `json:"lines_dropped"`
}

// UnknownSender is a sender whose syslog was dropped because no source declares it with the protocol it used (UnknownSender of contract.ts).
type UnknownSender struct {
	IP       string    `json:"ip"`
	Proto    string    `json:"proto"`
	Count    int64     `json:"count"`
	LastSeen time.Time `json:"last_seen"`
}

// IgnoredSender is an address an administrator ignored among the dropped senders.
type IgnoredSender struct {
	IP        string    `json:"ip"`
	IgnoredAt time.Time `json:"ignored_at"`
}

// UnknownSendersView is the answer of GET /logs/unknown-senders.
type UnknownSendersView struct {
	Items   []UnknownSender `json:"items"`
	Ignored []IgnoredSender `json:"ignored"`
}

// Event is one stored line as the API shows it (LogEvent).
type Event struct {
	ID         string    `json:"id"`
	TS         time.Time `json:"ts"`
	SourceID   string    `json:"source_id"`
	SourceName string    `json:"source_name"`
	Line       string    `json:"line"`
	// Host, App and Message are the line read through its syslog header (RFC 5424 or RFC 3164, listen.ParseSyslog) for display:
	// no "<38>Nov 13 …" prefix. Host and App are nil when the header does not say; Message is the whole line
	// when there is no header. Line stays the stored text: it is what search and evidence use.
	Host    *string `json:"host"`
	App     *string `json:"app"`
	Message string  `json:"message"`
}

// withHeader fills Host, App and Message from Line. A BSD line without a hostname ("<34>Nov 11 08:30:15 sshd[1]: hi") reads
// its tag as the host (RFC 3164 makes the hostname mandatory); a "host" ending in ":" is that tag, so it is shown as the program.
// Labels drop control and format characters (bidi overrides), whatever the stored line kept.
func (e *Event) withHeader() {
	env := listen.ParseSyslog(e.Line)
	host, app, msg := env.Host, env.App, env.Msg
	if env.Format == listen.FormatRFC3164 && strings.HasSuffix(host, ":") {
		app, _, _ = strings.Cut(strings.TrimSuffix(host, ":"), "[")
		msg = ""
		if i := strings.Index(e.Line, " "+host+" "); i >= 0 {
			msg = e.Line[i+len(host)+2:]
		}
		host = ""
	}
	e.Message = msg
	if h := label(host); h != "" && h != "-" {
		e.Host = &h
	}
	if a := label(app); a != "" {
		e.App = &a
	}
}

func label(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if isControl(r) || r == '\t' {
			return -1
		}
		return r
	}, s))
}

// EventQuery is GET /logs/events.
type EventQuery struct {
	Window string // 1h | 24h | 7d
	Source string // a source id, or empty
	Q      string // a keyword, matched in the line and in the source name
	Cursor string // the NextCursor of a previous answer: search the lines older than it (a keyword search only)
}

// EventsView is the answer of GET /logs/events.
type EventsView struct {
	Events []Event `json:"events"`
	Total  int     `json:"total"`
	// SearchedBackTo and NextCursor are set when a keyword search stopped before the start of the window (EventsPage matches found, or the
	// time budget spent): the lines from now back to SearchedBackTo were searched, NextCursor is the cursor that continues from there.
	SearchedBackTo *time.Time `json:"searched_back_to,omitempty"`
	NextCursor     *string    `json:"next_cursor"`
}

// NewItem is a kind of line a source had not sent before (NewItem of contract.ts).
type NewItem struct {
	ID         string    `json:"id"`
	Signature  string    `json:"signature"`
	SourceID   string    `json:"source_id"`
	SourceName string    `json:"source_name"`
	Count      int       `json:"count"`
	FirstSeen  time.Time `json:"first_seen"`
	Sample     string    `json:"sample"`
}

// SpikeItem is a kind of line that a source sent far more often than usual (SpikeItem of contract.ts).
type SpikeItem struct {
	ID             string  `json:"id"`
	Signature      string  `json:"signature"`
	SourceID       string  `json:"source_id"`
	SourceName     string  `json:"source_name"`
	Count          int     `json:"count"`
	BaselinePerDay float64 `json:"baseline_per_day"`
	Sample         string  `json:"sample"`
}

// Digest is the answer of GET /logs/digest. New and Spikes come from the signature counters (INV-6); BadConnections are the newest
// hits of the last 24 hours (iochits.go, INV-7), empty while the feeds module is off (PRE-3). IOCMatching is false when no connection can be
// matched at all: the feeds module is off, or no switched-on feed lists an indicator (every IOC feed off, or none loaded yet).
type Digest struct {
	GeneratedAt    time.Time   `json:"generated_at"`
	Lines24h       int         `json:"lines_24h"`
	BaselineDays   int         `json:"baseline_days"`
	HistoryDays    int         `json:"history_days"` // whole days of logs so far, at most BaselineDays (historyDays)
	New            []NewItem   `json:"new"`
	Spikes         []SpikeItem `json:"spikes"`
	BadConnections []IocHit    `json:"bad_connections"`
	IOCMatching    bool        `json:"ioc_matching"`
}

// Line is one received line handed to Ingest.
type Line struct {
	SourceID string    // a declared source (the listener resolves the sender address to it)
	At       time.Time // receive time; zero or in the future means now
	Text     string
	// full is the sanitized line before the cut of Text, for reading what it says happened; "" when Text is all of it. beyond says that
	// full is not all of it either.
	full   string
	beyond bool
}

// StoredLine is a line Ingest stored, as Config.Received is handed it: the sanitized text and the receive time, with the source's kind
// and name.
type StoredLine struct {
	SourceID, SourceName, Kind string
	At                         time.Time
	Text                       string
}

// IngestResult says what Ingest did with a batch.
type IngestResult struct {
	Stored  int // lines stored
	Unknown int // lines of a source that is not declared (dropped)
	Unsaved int // lines of a source that does not save its lines: read, not stored
	Dropped int // lines of a declared source not stored: storing is paused, the disk is nearly full (Paused)
}

// Device is an inventory device as the sources list names it.
type Device struct{ ID, Name string }

// How an address belongs to a device (DeviceMatch.Via).
const (
	ViaListedIP = "listed_ip" // the IP the Devices page lists for the device
	ViaSNMPRead = "snmp_read" // the address the device's SNMP is read from (a management address)
)

// DeviceMatch is a device that has an address, and by which kind of address.
type DeviceMatch struct {
	Device
	Via string
}

// AssetMatch is one of several devices that have a source's address (LogSource.asset_matches).
type AssetMatch struct {
	ID   string  `json:"id"`
	Name string  `json:"name"`
	Via  *string `json:"via"` // nil: the listed IP
}

// Inventory is what logs reads about devices: every device a sender address belongs to, to name the sender of a source.
type Inventory interface {
	// DevicesAt returns, for each of these IPv4 addresses, every device the box knows by it (its listed IP, its SNMP read address),
	// ordered by device id; an address no device has is absent. An address that two devices have is returned with both: the caller
	// never picks one silently.
	DevicesAt(ctx context.Context, ips []string) (map[string][]DeviceMatch, error)
}

// Box says where the box listens; nil Box in Config means "unknown" (the page then says no LAN range is declared).
type Box interface {
	Info(ctx context.Context) (BoxInfo, error)
}

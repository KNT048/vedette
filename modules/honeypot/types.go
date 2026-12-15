package honeypot

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/events"
)

// ServiceName is one of the trap services of INV-2.
type ServiceName string

// The services, with the fixed ports of INV-2. The first five are the services of before B3; the others are the OpenCanary
// modules that work in the honeypot image without anything more: snmp and llmnr need scapy (GPL-2) and raw sockets,
// portscan needs iptables in the container, and none of them is offered.
const (
	SMB       ServiceName = "smb"
	RDP       ServiceName = "rdp"
	SSH       ServiceName = "ssh"
	MSSQL     ServiceName = "mssql"
	HTTP      ServiceName = "http"
	HTTPS     ServiceName = "https"
	FTP       ServiceName = "ftp"
	Telnet    ServiceName = "telnet"
	MySQL     ServiceName = "mysql"
	MongoDB   ServiceName = "mongodb"
	Redis     ServiceName = "redis"
	VNC       ServiceName = "vnc"
	Git       ServiceName = "git"
	HTTPProxy ServiceName = "httpproxy"
	TCPBanner ServiceName = "tcpbanner" // a mail server greeting on port 25 (OpenCanary's tcpbanner module)
	TFTP      ServiceName = "tftp"
	NTP       ServiceName = "ntp"
	SIP       ServiceName = "sip"
)

// serviceDef is the fixed port, protocol and display name of a service (INV-2).
type serviceDef struct {
	port  int
	proto string // "tcp" or "udp"
	label string
}

var serviceDefs = map[ServiceName]serviceDef{
	SMB: {445, "tcp", "SMB"}, RDP: {3389, "tcp", "RDP"}, SSH: {22, "tcp", "SSH"}, MSSQL: {1433, "tcp", "MSSQL"}, HTTP: {80, "tcp", "HTTP"},
	HTTPS: {443, "tcp", "HTTPS"}, FTP: {21, "tcp", "FTP"}, Telnet: {23, "tcp", "Telnet"}, MySQL: {3306, "tcp", "MySQL"},
	MongoDB: {27017, "tcp", "MongoDB"}, Redis: {6379, "tcp", "Redis"}, VNC: {5900, "tcp", "VNC"}, Git: {9418, "tcp", "Git"},
	HTTPProxy: {8080, "tcp", "HTTP proxy"}, TCPBanner: {25, "tcp", "SMTP"},
	TFTP: {69, "udp", "TFTP"}, NTP: {123, "udp", "NTP"}, SIP: {5060, "udp", "SIP"},
}

// Services lists the traps in the order the API shows them.
var Services = []ServiceName{SMB, RDP, SSH, MSSQL, HTTP, HTTPS, FTP, Telnet, MySQL, MongoDB, Redis, VNC, Git, HTTPProxy, TCPBanner, TFTP, NTP, SIP}

// Port is the fixed port of a service (INV-2); 0 for an unknown name.
func (s ServiceName) Port() int { return serviceDefs[s].port }

// Proto is "tcp" or "udp" (INV-2); "" for an unknown name.
func (s ServiceName) Proto() string { return serviceDefs[s].proto }

// Label is the name shown for the service ("SMB").
func (s ServiceName) Label() string {
	if d, ok := serviceDefs[s]; ok {
		return d.label
	}
	return string(s)
}

// Valid reports whether s is one of the services.
func (s ServiceName) Valid() bool { return s.Port() != 0 }

// HitKind says what a hit is (contract.ts HitKind).
type HitKind string

// The hit kinds.
const (
	KindService HitKind = "service"
	KindToken   HitKind = "token"
	KindScan    HitKind = "scan"
)

// Trap states (INV-7).
const (
	StateOff       = "off"
	StateListening = "listening"
	StateConflict  = "conflict"
	// StateStarting: switched on, the box is bringing it up (container start and health wait take minutes).
	StateStarting = "starting"
	// StateStopping: switched off, the host has not confirmed yet that it stopped listening.
	StateStopping = "stopping"
	// StateFailed: switched on, but the box could not set it up (the host failed, no appliance); the reason is in Overview.Problem / Decoy.Reason.
	StateFailed = "failed"
)

// Trap is one service across the Trap IPs (contract.ts Trap): on when at least one enabled Trap IP has it.
type Trap struct {
	Service   ServiceName `json:"service"`
	Port      int         `json:"port"`
	Enabled   bool        `json:"enabled"`
	State     string      `json:"state"`
	TrapIPs   []string    `json:"trap_ips"` // names of the enabled Trap IPs that have it
	Hits7d    int         `json:"hits_7d"`
	LastHitAt *string     `json:"last_hit_at"`
}

// TrapIPCounts counts the Trap IPs for the overview: Failing are the enabled ones in state failed or conflict.
type TrapIPCounts struct {
	Total     int `json:"total"`
	Enabled   int `json:"enabled"`
	Listening int `json:"listening"`
	Failing   int `json:"failing"`
}

// BoxRef is the box as the overview names it.
type BoxRef struct {
	IP   *string `json:"ip"`
	Name string  `json:"name"`
}

// Summary counts the real hits (INV-4: never test hits).
type Summary struct {
	Today     int     `json:"today"`
	Week      int     `json:"week"`
	LastHitAt *string `json:"last_hit_at"`
	LastSrc   *string `json:"last_src"`
}

// Overview is GET /honeypot (contract.ts HpOverview).
type Overview struct {
	Problem   *string      `json:"problem"` // why switched-on Trap IPs do not listen at all (host, container), nil otherwise
	LAN       *string      `json:"lan"`
	Box       BoxRef       `json:"box"`
	Ignored7d int          `json:"ignored_7d"`
	TrapIPs   TrapIPCounts `json:"trap_ips"`
	// SMBName is the one NetBIOS name of the share: the name of the first Trap IP handed to the host that has SMB.
	SMBName *string `json:"smb_name"`
	// HTTPPage is the one HTTP login page: "nas" when the first Trap IP handed to the host that has HTTP is a NAS, else "login".
	HTTPPage  *string `json:"http_page"`
	Traps     []Trap  `json:"traps"`
	Summary   Summary `json:"summary"`
	UpdatedAt string  `json:"updated_at"`
}

// Hit is a row of the hit list (contract.ts Hit). SourceIP repeats SrcIP for the response module (INV-8) and is not
// part of the API.
type Hit struct {
	ID         string       `json:"id"`
	TS         string       `json:"ts"`
	Kind       HitKind      `json:"kind"`
	Service    *ServiceName `json:"service"`
	Label      string       `json:"label"`
	Port       *int         `json:"port"`
	SrcIP      string       `json:"src_ip"`
	SrcAssetID *string      `json:"src_asset_id"`
	SrcName    *string      `json:"src_name"`
	IsTest     bool         `json:"is_test"`
	Excerpt    string       `json:"excerpt"`
	// TrapIP is the address that was touched (a scan: the Trap IPs it touched, comma-separated; a token: its value),
	// TrapHostname the name of the Trap IP there, the token's label, or the names a scan touched: the "Trap IP"
	// column of the hit list.
	TrapIP       string `json:"trap_ip"`
	TrapHostname string `json:"trap_hostname"`
	// TestAlert is what each alert channel did with the test alert of a test hit, in the answer of the test that made it (test-hit,
	// test-scan, tokens/{id}/test); absent elsewhere. The hit's events keep the same lines.
	TestAlert *TestAlertSent `json:"test_alert,omitempty"`
	// NoHandshake: a UDP service hit (TFTP, NTP, SIP). UDP has no handshake, so its source can be forged like a scan's: it never
	// confirms a source (SourceConnected) and response holds it from pre-approved rules. Not part of the API: the
	// excerpt says it.
	NoHandshake bool `json:"-"`
}

// SourceIP is the address the hit came from, for the response module.
func (h Hit) SourceIP() string { return h.SrcIP }

// HitEvent is one line around a hit (contract.ts HitEvent).
type HitEvent struct {
	TS     string `json:"ts"`
	Source string `json:"source"`
	Text   string `json:"text"`
	Mark   bool   `json:"mark"`
}

// DetailAsset is the source device of a hit detail.
type DetailAsset struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	IP       string `json:"ip"`
	Approved bool   `json:"approved"`
}

// HitDetail is GET /honeypot/hits/{id} (contract.ts HitDetail).
type HitDetail struct {
	Hit
	Asset         *DetailAsset `json:"asset"`
	Events        []HitEvent   `json:"events"`
	WindowMinutes int          `json:"window_minutes"`
}

// WindowMinutes is the hour of log lines around a hit (INV-9).
const WindowMinutes = 60

// Preset is what a Trap IP looks like (contract.ts TrapPreset): it fills the services and the vendor, which stay editable.
type Preset string

// The presets (presets.go has their services and vendors).
const (
	FileServer Preset = "file_server"
	NAS        Preset = "nas"
	Printer    Preset = "printer"
	Camera     Preset = "camera"
	Linux      Preset = "linux"
	Database   Preset = "database"
	Custom     Preset = "custom"
)

// TrapIP is one Trap IP, a profile (contract.ts TrapIP).
type TrapIP struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	IP       string        `json:"ip"`
	Preset   Preset        `json:"preset"`
	Vendor   *string       `json:"vendor"`
	Services []ServiceName `json:"services"`
	Enabled  bool          `json:"enabled"`
	State    string        `json:"state"`  // what the host reports (Trap states), not the switch
	Reason   *string       `json:"reason"` // why state is failed, conflict, or a note while it listens
	MAC      *string       `json:"mac"`    // the MAC the host gave the address, nil while unknown
	// MACVendor is the company the IEEE registered the MAC's prefix to (the vendor MAC table), what a scanner on the LAN shows; nil for
	// a locally administered MAC or while the MAC is unknown.
	MACVendor *string `json:"mac_vendor"`
	// Attachment is how the address sits on the box (host-api 6.6: its own macvlan link on the management card, moved into
	// the honeypot namespace); nil until the host holds it.
	Attachment *Attachment `json:"attachment"`
	// OpenServices are the services the address answers on now: its own while it listens on a host that keeps them apart,
	// every service the container runs on an older host, none while it does not listen.
	OpenServices []ServiceName `json:"open_services"`
	LastHitAt    *string       `json:"last_hit_at"` // the last real hit on this address
	// DeviceID and DeviceName are the inventory device at this address, when the inventory has one (it is then a conflict).
	DeviceID   *string `json:"device_id"`
	DeviceName *string `json:"device_name"`
	CreatedAt  string  `json:"created_at"`
}

// Attachment is how a Trap IP address sits on the box: Kind "macvlan" (the only way the host makes one), Link the
// name of the link, Parent the card it hangs off ("" when the host does not say).
type Attachment struct {
	Kind   string `json:"kind"`
	Link   string `json:"link"`
	Parent string `json:"parent"`
}

// DecoyLink is what the host says of one address it holds (state/net): its MAC, the link and the parent card.
type DecoyLink struct {
	MAC    string
	Link   string
	Parent string
}

// TrapSuggestion is a device type that exists in the inventory (INV-11).
type TrapSuggestion struct {
	Preset   Preset   `json:"preset"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
}

// TrapIPsResponse is GET /honeypot/trap-ips.
type TrapIPsResponse struct {
	Items       []TrapIP         `json:"items"`
	Suggestions []TrapSuggestion `json:"suggestions"`
	SpareIPs    []string         `json:"spare_ips"`
	// SpareChecked is false while the inventory has no device in the box's network: nothing was compared, so SpareIPs
	// are only "not seen yet", not "unused".
	SpareChecked bool `json:"spare_checked"`
}

// TrapIPInput is the body of POST and PUT /honeypot/trap-ips. Vendor nil (or "") is no vendor.
type TrapIPInput struct {
	Name     string        `json:"name"`
	IP       string        `json:"ip"`
	Preset   Preset        `json:"preset"`
	Vendor   *string       `json:"vendor"`
	Services []ServiceName `json:"services"`
}

// TokenType is the kind of a honey token.
type TokenType string

// The token types.
const (
	TokenFile       TokenType = "file"
	TokenCredential TokenType = "credential"
	TokenURL        TokenType = "url"
	TokenDNS        TokenType = "dns"
)

// Token is a honey token (contract.ts Token). Password is set only for a credential token (INV-10).
type Token struct {
	ID              string    `json:"id"`
	Type            TokenType `json:"type"`
	Name            string    `json:"name"`
	Value           string    `json:"value"`
	Password        *string   `json:"password"`
	PlantAt         string    `json:"plant_at"`
	CreatedAt       string    `json:"created_at"`
	LastTriggeredAt *string   `json:"last_triggered_at"`
	Triggers        int       `json:"triggers"`
}

// TokenInput is POST /honeypot/tokens.
type TokenInput struct {
	Type    TokenType `json:"type"`
	Name    string    `json:"name"`
	PlantAt string    `json:"plant_at"`
	Ext     string    `json:"ext,omitempty"`
}

// HitFilter selects hits. Asset is a device id (the sources whose IP the device has now).
type HitFilter struct{ Asset string }

// ---- ports ----

// Device is a device of the inventory as the module needs it. IP is the zero Addr when the device has none.
type Device struct {
	ID       string
	IP       netip.Addr
	Name     string // hostname, else the IP
	Hostname string // "" when none
	Kind     string
	OS       string
	Approved bool
	Ports    []int // ports seen listening
	IsBox    bool
	MAC      string // lower case, "" when none: a device carrying a decoy's own MAC is the box's decoy, never a device (B2 lab)
}

// Box is the box itself; IP is the zero Addr when unknown. Network is the network of the box's own interface as the host
// reports it (address and prefix length, host bits cleared); the zero Prefix when the host view is unavailable, and the
// declared scan ranges are then the only hint.
type Box struct {
	IP      netip.Addr
	Name    string
	Network netip.Prefix
}

// Inventory is what the module reads of the inventory (cmd/vedette adapts inventory.Service; modules do not import each other).
type Inventory interface {
	Devices(ctx context.Context) ([]Device, error)
	LANRanges(ctx context.Context) ([]netip.Prefix, error)
	Box(ctx context.Context) (Box, error)
}

// HostStatus is what the host says about the decoy machinery. Available is false on a machine that is not an
// appliance (or while vedette-host cannot be reached); Reason then says why. Running means the container is up.
type HostStatus struct {
	Available bool
	Running   bool
	Reason    string
}

// ErrRefused is wrapped by an error of Host.AddDecoyIP that means the host definitely did not take the address (the
// host answered with a refusal or a failed run). Any other error is an unknown outcome (busy, a lost answer, a timeout):
// the host may hold the address, so the module keeps it on record for the teardown and shows no conflict (SYS-5).
var ErrRefused = errors.New("the host refused")

// ErrHostFailed is wrapped, besides ErrRefused, by a refusal that is about the host and not the address: the host could
// not set the address up (its decoy build or namespace failed, its state is unusable). The address is still dropped from
// the record (the host does not hold it), but it is no conflict: the trap shows "off", as for any other host failure
// (INV-7), never "IP clashes with a device" (#475).
var ErrHostFailed = errors.New("the host could not set up the address")

// ErrHostBusy is wrapped by an error of a Host write the host did not take for now: it is busy with another operation (an
// install, a network change waiting for its confirmation) or rate-limits core. Nothing was done; the next Apply asks again.
// A container start (or a first address) that waits only on it reads "starting" for up to startBusyFor, then "failed" (#889).
var ErrHostBusy = errors.New("the host is busy with another operation or rate-limiting core")

// Port is one port a Trap IP answers on (host-api 6.6 `ports`).
type Port struct {
	Proto string // "tcp" or "udp"
	Port  int
}

// DecoySpec is how the host builds one Trap IP address: OUI is the six hex digits of the vendor's MAC prefix ("" = the
// host's locally administered MAC), Ports the only ports the address answers on (the services of its profile).
type DecoySpec struct {
	OUI   string
	Ports []Port
}

// Host is the module's only way to the OS (FORBID-3, SYS-1): decoy IPs (host-api 6.6) and the `honeypot` container
// (6.8, 6.9). Every call is idempotent.
type Host interface {
	Status(ctx context.Context) (HostStatus, error)
	// AddDecoyIP makes the host hold ip as spec says: added when it is not there, its ports or its MAC prefix changed when
	// they differ, nothing when it already matches.
	AddDecoyIP(ctx context.Context, ip netip.Addr, spec DecoySpec) error
	RemoveDecoyIP(ctx context.Context, ip netip.Addr) error
	// StartContainer starts the container; restart is true when core wrote opencanary.conf or honeytokens.json since the
	// last start the host acknowledged, so a container that already runs must read them again (host-api 6.8 restart).
	StartContainer(ctx context.Context, restart bool) error
	StopContainer(ctx context.Context) error // persist: the module is off or no trap is on
}

// Touch is a new TCP or UDP attempt of Src to the Trap IP Dst that the host recorded, allowed port or not, first at At (B2 review M2).
type Touch struct {
	Src, Dst netip.Addr
	At       time.Time
}

// touchReporter is the optional part of a Host that records the attempts (vedette-host GET /v1/state/hp-touches); a Host without
// it (an older host) leaves the sweep to the listener hits.
type touchReporter interface {
	Touches(ctx context.Context) ([]Touch, error)
}

// LogEvent is a log line from another source around a hit.
type LogEvent struct {
	TS     time.Time
	Source string // honeypot | firewall | dhcp | ad | vedette
	Text   string
}

// Logs is the optional view of the logs module (S-LOG-1): the lines around a hit. nil means none.
type Logs interface {
	Around(ctx context.Context, at time.Time, window time.Duration, src netip.Addr) ([]LogEvent, error)
}

// Event is an event handed to the Publisher (name <module>.<object>.<verb>), as the event log (core/events) stores it.
type Event = events.Event

// Publisher writes events to the event log (core/events.Bus) in the transaction that stores the hits they announce.
type Publisher interface {
	// AddTx writes e in tx, the transaction that stores what it announces (core/events: honeypot.hit.created has durable readers).
	AddTx(ctx context.Context, tx *sql.Tx, e Event) error
}

// TestAlerter sends, for a test hit, the alert a real hit would send, marked Test, and says what each alert channel did (notify, wired
// in cmd/vedette): the person sees the path from the trap to their phone work. A test alert is never an incident and counts nowhere.
type TestAlerter interface {
	TestAlert(ctx context.Context, hit HitEventData) ([]TestAlertResult, error)
}

// TestAlertSent is what the alert channels did with the test alert of a test hit; Channels is empty when no channel is on.
type TestAlertSent struct {
	Channels []TestAlertResult `json:"channels"`
}

// TestAlertResult is what one alert channel did with a test alert: delivered (OK), skipped because the real alert would not go
// through it either (Skipped), or failed; Detail says it in a sentence.
type TestAlertResult struct {
	Channel string `json:"channel"` // the channel type (email, telegram, …)
	Name    string `json:"name"`    // its name as people read it ("Email", "Zalo OA")
	OK      bool   `json:"ok"`
	Skipped bool   `json:"skipped"`
	Detail  string `json:"detail"`
}

// ModuleGate says whether a module is on (modreg.Registry implements it).
type ModuleGate interface{ Enabled(id string) bool }

// EventHitCreated is the event of a real hit (POST-1). Test hits publish nothing (INV-4).
const EventHitCreated = "honeypot.hit.created"

// HitEventData is the data of EventHitCreated. Every text is cut to size and came from the network. Decoy is the name of
// what was touched (the Trap IP's name, the bait token's label, the names of the Trap IPs a sweep touched, or "Decoy sweep"
// for a probe the container saw; the trap IP when the name is empty);
// SrcAssetID is the inventory device at the source address when the hit was stored, "" for none (the response trigger reads both).
type HitEventData struct {
	ID         string  `json:"id"`
	TS         string  `json:"ts"`
	Kind       HitKind `json:"kind"`
	Service    string  `json:"service"`
	Port       int     `json:"port"`
	SrcIP      string  `json:"src_ip"`
	Label      string  `json:"label"`
	Decoy      string  `json:"decoy"`
	SrcAssetID string  `json:"src_asset_id"`
	SrcName    string  `json:"src_name"` // the name of that device, "" for none (notify names it on the incident)
	// Unconfirmed: the source completed no handshake (a UDP service hit), so it may be forged: response holds it from pre-approved
	// rules and from its scan budget as it does a scan. Absent (false) on every other hit.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

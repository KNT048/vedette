package findings

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// The counts of other modules Home's overview carries (GET /findings/overview, overview.go).

// alertDays is the window of the "alerts sent" count.
const alertDays = 7

// NotifyModule is the id of the module whose sent messages Home counts.
const NotifyModule = "notify"

// HomeSources are the counts of other modules GET /findings/overview carries, wired by the binary (findings imports neither inventory
// nor notify). Devices is inventory's "All" and "To review" counts; Alerts is notify's sent and failed alert messages since a time;
// Incidents is notify's open and urgent (high, critical) incidents. A nil Devices counts the devices from Inventory.AssetIDs with no
// "to review"; a nil Alerts or Incidents, or notify off, answers null for it.
type HomeSources struct {
	Devices   func(ctx context.Context) (total, pending int, err error)
	Alerts    func(ctx context.Context, since time.Time) (sent, failed int, err error)
	Incidents func(ctx context.Context) (open, urgent int, err error)
	// Public is External exposure's open issues of verified public targets that name an exploited CVE (S-EXP-2b), counted apart from
	// the findings; nil (no source, or the module off) answers null.
	Public func(ctx context.Context) (*PublicExploited, error)
}

// PublicExploited is contract.ts Overview.public: exposure's exploited issues, counted apart from the open findings like possible, and
// the first PublicTop of them in exposure's order.
type PublicExploited struct {
	Exploited int           `json:"exploited"`
	Strong    int           `json:"strong"`
	Items     []PublicIssue `json:"items"`
}

// PublicTop is how many of the public exploited issues Home's overview carries (contract.ts PUBLIC_TOP).
const PublicTop = 5

// PublicIssue is one of them (contract.ts ExploitedIssue), as exposure states it: findings reads none of its fields.
type PublicIssue struct {
	IssueID    string       `json:"issue_id"`
	Target     PublicTarget `json:"target"`
	Host       string       `json:"host"`
	Port       *int         `json:"port"`
	CVEs       []string     `json:"cves"`
	Title      string       `json:"title"`
	Severity   string       `json:"severity"`
	Basis      string       `json:"basis"`
	Backport   bool         `json:"backport"`
	QoD        *int         `json:"qod"`
	Strong     bool         `json:"strong"`
	Ransomware bool         `json:"ransomware"`
	Product    *string      `json:"product"`
	Version    *string      `json:"version"`
	FixedIn    *string      `json:"fixed_in"`
	FirstSeen  string       `json:"first_seen"`
	LastSeen   string       `json:"last_seen"`
}

// PublicTarget is the target a public issue is of.
type PublicTarget struct {
	ID    string `json:"id"`
	Value string `json:"value"`
	Kind  string `json:"kind"`
}

// SetHome registers the sources of the device and alert counts (the binary, at start-up).
func (h *FindingHandlers) SetHome(src HomeSources) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.home = src
	h.ov.gen = staleGen // counted without these sources: computed again in the background, the kept answer meanwhile
}

// SummaryAlerts is notify's counts over the last Days days.
type SummaryAlerts struct {
	Sent   int `json:"sent"`
	Failed int `json:"failed"`
	Days   int `json:"days"`
}

// SummaryIncidents is notify's open incidents (new or acknowledged) and, of them, the high and critical ones.
type SummaryIncidents struct {
	Open   int `json:"open"`
	Urgent int `json:"urgent"`
}

// summaryState is the part of FindingHandlers that holds Home's overview: sumMu serialises the computations; the background loop
// (overview.go) starts once, on the first request.
type summaryState struct {
	sumMu       sync.Mutex
	ov          overviewCache
	ovLoaded    bool // fnd_overview_kept was read (or an answer computed)
	home        HomeSources
	refreshOnce sync.Once
	refreshing  atomic.Bool   // a refresher runs (overview.go)
	refreshAsks atomic.Uint64 // the service's writes since the start, as the refresher counts them
	// under mu: the last request for Home, and the failed computations in a row (the last error, when the next try may start)
	lastAsked time.Time
	failures  int
	lastErr   error
	retryAt   time.Time
}

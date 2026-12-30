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
	Alerts    func(ctx context.Context, since time.Time) (sent, failed, seen int, lastFailed string, err error)
	Incidents func(ctx context.Context) (open, urgent int, news string, err error)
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
	// Seen: the ones that did not arrive and a person marked as seen; Failed does not hold them. LastFailedAt: the newest of Failed.
	Seen         int     `json:"seen"`
	LastFailedAt *string `json:"last_failed_at"`
	Days         int     `json:"days"`
}

// SummaryIncidents is notify's open incidents (new or acknowledged) and, of them, the high and critical ones nobody
// acknowledged; NewsAt: when the newest of those became one.
type SummaryIncidents struct {
	Open   int     `json:"open"`
	Urgent int     `json:"urgent"`
	NewsAt *string `json:"news_at"`
}

// summaryState is the part of FindingHandlers that holds Home's overview: sumMu serialises the computations; the background loop
// (overview.go) starts once, on the first request.
type summaryState struct {
	sumMu       sync.Mutex
	ov          overviewCache
	ovLoaded    bool // fnd_overview_kept was read (or an answer computed)
	startCount  bool // StartKept had the answer counted and nobody asked for Home since
	home        HomeSources
	refreshOnce sync.Once
	refreshing  atomic.Bool   // a refresher runs (overview.go)
	refreshAsks atomic.Uint64 // the service's writes since the start, as the refresher counts them
	pubGen      atomic.Uint64 // changes of External exposure's public issues (PublicChanged): with Service.gen, what Home counted
	// under mu: the last request for Home, and the failed computations in a row (the last error, when the next try may start)
	lastAsked time.Time
	failures  int
	lastErr   error
	retryAt   time.Time
}

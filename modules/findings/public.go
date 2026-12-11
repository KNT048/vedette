package findings

import (
	"context"
	"time"
)

// The public targets of External exposure (public IP addresses and domains) are assets of the findings read model, as devices are:
// their open findings count in Home's and the lists' totals, rank with the devices by urgency, combine into the fix blocks of By fix
// and are handled from Findings. Exposure stays their one source of truth: findings stores nothing of them, reads them through
// PublicSource at every computation and hands a person's handling back to it.

// PublicSource is External exposure's issues of the public targets, as findings reads them: declared here, implemented by the binary
// (findings imports no exposure), registered with FindingHandlers.SetPublic.
type PublicSource interface {
	// Issues returns every issue of a public target that names a CVE, in every state (open, handled, gone), with no limit, in one read:
	// every answer findings computes reads them once, so its totals and its pages agree. nil, nil while the exposure module is off.
	Issues(ctx context.Context) ([]PublicIssue, error)
	// Handle marks the open issues among ids (at most PublicMaxIssues) handled with one resolution and note, by a person (exposure's
	// HandleIssues); until is the last day of an accepted risk (00:00 UTC), zero otherwise. It returns how many it handled. A refusal
	// of exposure's comes as a core API error (core/apierr), which findings' handlers answer with its status and code; any other error
	// is a failure (500).
	Handle(ctx context.Context, ids []string, res Resolution, note string, until time.Time, by string) (int, error)
	// Reopen opens the handled issues among ids (at most PublicMaxIssues) again, by a person (exposure's ReopenIssues), and returns
	// how many it reopened; its errors as Handle's.
	Reopen(ctx context.Context, ids []string, by string) (int, error)
}

// PublicMaxIssues is how many issues one handling or reopening hands External exposure: its own limit (exposure's MaxIssueIDs).
// Findings that rest on more are refused before (ErrPublicTooMany).
const PublicMaxIssues = 500

// The states of a public issue (exposure's exp_issue.state).
const (
	PublicOpen    = "open"
	PublicHandled = "handled"
	PublicGone    = "gone" // a later scan read the place again and no longer found it
)

// PublicIssue is one issue of a public target, as exposure states it.
type PublicIssue struct {
	ID     string // exposure's issue id
	Target PublicTarget
	// ServiceID is the exposure service the issue is on; "" when it is bound to none (a WordPress component of a site, a finding of
	// the address itself).
	ServiceID string
	Host      string // the service's IP address, else the target's value
	Port      int    // 0 when none
	Engine    string // match, nuclei, zap, openvas, surface (exposure.IssueEngine)
	CVEs      []string
	Title     string
	// Basis is how the issue found its CVEs (version, product, js_library, template, openvas); Strong says the flaw is proved, by
	// exposure's rule: a version compared without a possible backport, a check that saw the flaw answer, or an OpenVAS result of a
	// quality of detection of 95 or more. A strong issue's CVEs are open findings; a weak one's are listed in Needs review.
	Basis    string
	Backport bool
	QoD      *int
	Strong   bool
	// CPE is the CPE the matcher compared (a CPE 2.2 URI, a 2.3 string or its base "a:php:php"): findings reads the product from it
	// as the inventory's lines are read (core/productid), so a public product and a LAN line of it share one fix key. "" when the
	// issue names no product, or was written before exposure kept it.
	CPE     string
	Product string // the product as the issue names it ("PHP"); "" when none
	Version string // the version the matcher compared; "" when none
	// Fix is the fix the matcher computed (FixOf); nil when the issue does not keep it, then FixedIn (an update to that release) or
	// none (unknown).
	Fix     *Fix
	FixedIn string

	State         string     // PublicOpen, PublicHandled or PublicGone
	Resolution    Resolution // handled: the person's resolution
	ResolvedBy    string
	ResolvedAt    time.Time
	Note          string
	AcceptedUntil time.Time // accepted: the last day, 00:00 UTC

	FirstSeen time.Time
	OpenedAt  time.Time // when it last became open (first seen, or open again)
	LastSeen  time.Time // the last scan that found it; for a gone issue, the closest time to its going findings has
}

// PublicTarget is the target a public issue is of.
type PublicTarget struct {
	ID    string
	Value string // the IP address or domain name
	Kind  string // ip or domain
	// Parent is the domain target a discovered name sits under ("" for a target a person added); ParentValue is that domain's name.
	Parent, ParentValue string
}

// SetPublic registers External exposure's public issues (the binary, at start-up); nil removes them. The kept lists and Home are
// counted again with them, as SetHome does.
func (h *FindingHandlers) SetPublic(src PublicSource) {
	h.kept.setPublic(src)
	h.pubGen.Add(1)
}

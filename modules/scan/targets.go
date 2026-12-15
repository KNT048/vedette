package scan

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// ExternalTarget is a target of the exposure module as the scan list shows it. External targets are listed but
// not scanned by this version: the reason is always one of unverified, expired, not_supported.
type ExternalTarget struct {
	ID       string // exposure target id, without the "ext:" prefix
	Value    string // the domain or the IP
	IP       string // the IP of an IP target, the last known address of a domain, or "—"
	Verified bool
	Expired  bool
}

// External lists the exposure module's targets. Nil: the list has no external part.
type External interface {
	Targets(ctx context.Context) ([]ExternalTarget, error)
}

// ExternalPrefix marks an external target id in the scan list (contract.ts ScanTarget.id).
const ExternalPrefix = "ext:"

// TargetView is contract.ts ScanTarget.
type TargetView struct {
	ID         string  `json:"id"`
	Kind       string  `json:"kind"` // internal | external
	DeviceKind *string `json:"device_kind"`
	Label      string  `json:"label"`
	IP         string  `json:"ip"`
	Fragile    bool    `json:"fragile"`
	Findings   int     `json:"findings"`
	// What a vulnerability check of the device can do (checkCount): its suspected findings, how many of them have a safe check,
	// and how many confirmed ones have a check to run again. Zero for an external target.
	Suspected  int     `json:"suspected"`
	Checkable  int     `json:"checkable"`
	Again      int     `json:"again"`
	Selectable bool    `json:"selectable"`
	PickOnly   bool    `json:"pick_only"` // only a person's tick picks it; the GUI never ticks it for them
	Box        bool    `json:"box"`       // the Vedette box itself: pick-only, the GUI says so
	Reason     *string `json:"reason"`
	// For the picker's search and filters; nil (false for Approved) on an external target.
	MAC      *string `json:"mac"`
	Vendor   *string `json:"vendor"`
	Approved bool    `json:"approved"`
	LastSeen *string `json:"last_seen"`
}

func orNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// reasonText ends the sentence "<label> (<ip>) ..." of a 400 out_of_scope (the mock's REASON).
var reasonText = map[string]string{
	"unapproved":         "has not been approved in the inventory",
	"excluded":           "is on the exclusion list",
	"out_of_scope":       "is outside the confirmed network range",
	"no_ip":              "has no IP address in the inventory; add its IP on the device page to scan it",
	"regular_scan_never": "is set to never be scanned in the inventory; change that setting first",
	"unverified":         "has no verified ownership (do it on the External exposure page)",
	"expired":            "verification expired, verify again (on the External exposure page)",
	"not_supported":      "is an external target, and this version does not scan external targets yet",
	"needs_consent":      "is outside the automatic scope; confirm that you want it scanned",
	"not_local":          "does not have a local address",
	"ignored":            "is ignored in the inventory",
}

// skipNote is the note of a result row when a device is not scanned at the moment it is reached (INV-1: every
// target is checked again right before its job leaves core).
var skipNote = map[string]string{ //nolint:gosec // G101: notes shown to the user, not credentials
	"unapproved":                "Not approved in the inventory any more; not scanned.",
	"excluded":                  "On the exclusion list; not scanned.",
	"out_of_scope":              "Outside the confirmed scope now; not scanned.",
	"no_ip":                     "The device has no IP address now; not scanned.",
	"scope_not_confirmed":       "The scan scope commitment is not ticked any more; not scanned.",
	"box":                       "The Vedette box itself: scanned only when you pick it in Scan now.",
	"regular_scan_never":        "Set to never be scanned, or its network scan is off, on its device page; not scanned.",
	"declared_by_hand":          "Added by hand: its network scan is off until you turn it on on its page (Sources); not scanned.",
	"fragile_passive_only":      "Fragile device: scanned only when you pick it in Scan now.",
	"unclassified_passive_only": "Device type unknown: scanned only when you pick it in Scan now.",
	"gone":                      "No longer in the inventory; not scanned.",
	"moved":                     "The device's address changed since the scan started; not scanned.",
}

// excluded says whether ip is on the scan module's own exclusion list (INV-1).
func excluded(ip string, list []string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, e := range list {
		if b, err := netip.ParseAddr(e); err == nil && b == a {
			return true
		}
		if p, err := netip.ParsePrefix(e); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// consent is the scan-consent rule in one place: may device d be scanned now, and how. explicit is true for a device a person
// picked in Scan now (that pick is the consent for fragile and unclassified devices); consented when the person also consented to it
// although the automatic scope leaves it out (a pick's override); schedules and KEV rescans pass false for both. It returns the
// inventory's decision folded with scan's own rules (approved, scan exclusions) as a scan reason: "" when allowed.
func (s *Service) consent(ctx context.Context, st Settings, d Device, explicit, consented bool) (reason string, careful bool, err error) {
	dec, err := s.cfg.Inventory.VulnScanPolicy(ctx, d.ID, explicit, consented)
	if err != nil {
		return "", false, fmt.Errorf("scan: reading the scan policy of %s: %w", d.ID, err)
	}
	reason, careful = fold(st, d, dec)
	return reason, careful, nil
}

// policies reads the consent decision of every device in devs in one inventory read: no read per device. A
// device deleted since devs was read gets the decision of a gone device, as VulnScanPolicy's adapter gives it.
func (s *Service) policies(ctx context.Context, devs []Device, explicit bool) (map[string]Decision, error) {
	if len(devs) == 0 {
		return map[string]Decision{}, nil
	}
	ids := make([]string, len(devs))
	for i, d := range devs {
		ids[i] = d.ID
	}
	m, err := s.cfg.Inventory.VulnScanPolicies(ctx, ids, explicit, false)
	if err != nil {
		return nil, fmt.Errorf("scan: reading the scan policy of %d devices: %w", len(ids), err)
	}
	for _, id := range ids {
		if _, ok := m[id]; !ok {
			m[id] = Decision{Reason: ReasonGone}
		}
	}
	return m, nil
}

// fold is consent once the inventory's decision is read: the decision folded with scan's own rules (approved,
// scan exclusions) as a scan reason, "" when allowed.
func fold(st Settings, d Device, dec Decision) (reason string, careful bool) {
	switch {
	case (dec.Reason == reasonBox || dec.Reason == reasonNever) && !dec.Consentable: // a network scan turned off is a consent reason
		return dec.Reason, false
	case !d.Approved:
		return "unapproved", false // Discovery may look at it, the vulnerability scan does not
	case excluded(d.IP, st.Exclusions):
		return "excluded", false
	case !dec.Allowed:
		return dec.Reason, false
	case dec.IP != "" && dec.IP != d.IP: // review L1: the inventory decided on another address than the one the job would use
		return "moved", false
	}
	return "", dec.Careful
}

// targetReason turns a consent reason into the reason of the scan list, which knows fewer of them; a missing
// commitment is not a target's reason (can_scan says it).
func targetReason(r string) string {
	switch r {
	case "", reasonNoScope:
		return ""
	case "unapproved", "excluded", reasonNever, reasonNoIP: // the box is never a list reason: picked, it is allowed
		return r
	case "declared_by_hand": // Added by hand, its network scan off: the list says "never" (scan off on its page)
		return reasonNever
	}
	return reasonOutOfScope
}

// Targets lists every device and external target with whether it can be picked in Scan now and why not (S-SCAN-1).
func (s *Service) Targets(ctx context.Context) ([]TargetView, error) {
	st, err := s.settings(ctx, s.cfg.DB.Reader())
	if err != nil {
		return nil, err
	}
	devs, err := s.cfg.Inventory.Devices(ctx)
	if err != nil {
		return nil, fmt.Errorf("scan: reading the devices: %w", err)
	}
	// Two batch reads for the whole list: the decision when picked, and the one of an automatic run.
	picked, err := s.policies(ctx, devs, true)
	if err != nil {
		return nil, err
	}
	auto, err := s.policies(ctx, devs, false)
	if err != nil {
		return nil, err
	}
	out := make([]TargetView, 0, len(devs))
	for _, d := range devs {
		r, _ := fold(st, d, picked[d.ID])
		if r == ReasonGone {
			continue
		}
		v := TargetView{ID: d.ID, Kind: "internal", DeviceKind: ptr(d.Kind), Label: d.Label, IP: d.IP, Fragile: d.Fragile || d.Kind == "unknown", Box: d.Box,
			MAC: orNil(d.MAC), Vendor: orNil(d.Vendor), Approved: d.Approved, LastSeen: orNil(d.LastSeen)}
		dec := picked[d.ID]
		switch tr := targetReason(r); {
		case tr != "" && dec.Consentable && r == dec.Reason: // outside the automatic scope: a pick with the person's consent may scan it
			v.Reason = ptr(reasonNeedsConsent)
		case tr != "" && dec.Scope == "not_local", tr != "" && dec.Scope == "ignored":
			v.Reason = ptr(dec.Scope)
		case tr != "":
			v.Reason = ptr(tr)
		}
		v.Selectable = v.Reason == nil
		if v.Selectable { // allowed when picked; would an automatic run be refused? then only a pick may include it
			a, _ := fold(st, d, auto[d.ID])
			v.PickOnly = a != ""
		}
		out = append(out, v)
	}
	if err := s.countFindings(ctx, out); err != nil {
		return nil, err
	}
	if s.cfg.External != nil {
		ext, err := s.cfg.External.Targets(ctx)
		if err != nil {
			return nil, fmt.Errorf("scan: reading the external targets: %w", err)
		}
		for _, e := range ext {
			r := "not_supported"
			switch {
			case !e.Verified:
				r = "unverified"
			case e.Expired:
				r = "expired"
			}
			out = append(out, TargetView{ID: ExternalPrefix + e.ID, Kind: "external", Label: e.Value, IP: e.IP, Reason: ptr(r)})
		}
	}
	return out, nil
}

// countFindings sets the number of open findings (suspected or confirmed) of each device and what a check of it can do.
func (s *Service) countFindings(ctx context.Context, ts []TargetView) error {
	counts, open, err := s.checkCounts(ctx)
	if err != nil {
		return err
	}
	for i := range ts {
		c := counts[ts[i].ID]
		ts[i].Findings, ts[i].Suspected, ts[i].Checkable, ts[i].Again = open[ts[i].ID], c.Suspected, c.Checkable, c.Again
	}
	return nil
}

func (t TargetView) checks() checkCount {
	return checkCount{Suspected: t.Suspected, Checkable: t.Checkable, Again: t.Again}
}

// refusal is the 400 out_of_scope of a target that cannot be picked.
func refusal(t TargetView) error {
	r := "out_of_scope"
	if t.Reason != nil {
		r = *t.Reason
	}
	return apiErr(400, "out_of_scope", "%s (%s) %s, so it cannot be scanned.", t.Label, t.IP, reasonText[r])
}

func unknownTarget(id string) error {
	return apiErr(400, "unknown_target", "There is no target \"%s\" in the scan list.", clip(strings.TrimSpace(id), 40))
}

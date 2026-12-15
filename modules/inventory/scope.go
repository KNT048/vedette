package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/knt048/vedette/core/localnet"
)

// ScanScope is a device's place in the automatic scope (Scans › Policy: the networks plus the devices included one by one, minus the
// exclusions): whether the box scans it by itself, and why. One function decides it (ScopeOf); every automatic scan reads it through
// the scan policies, and GET /inventory/devices and the device page show it, so a page never says what the box does not do.
type ScanScope struct {
	On     bool   `json:"on"`
	Reason string `json:"reason"`
	// InsideCIDR is the network the address is inside (as saved), whatever the reason; "" when it is inside none.
	InsideCIDR string `json:"inside_cidr,omitempty"`
}

// Reasons of a ScanScope (the API's scan_scope.reason).
const (
	ScopeInsideNetwork  = "inside_network"   // found by a sensor, inside a network, network scan at its default
	ScopeIncluded       = "included"         // network scan turned on: included as a device, at whatever address it has
	ScopeIncludedInside = "included_inside"  // included as a device, and inside a network as well
	ScopeOutside        = "outside_networks" // found by a sensor, outside every network, network scan at its default
	ScopeByHand         = "by_hand"          // added by hand, network scan never turned on
	ScopeTurnedOff      = "turned_off"       // network scan turned off: not scanned by itself even inside a network
	ScopeExcluded       = "excluded"         // the address is in an exclusion: never touched
	ScopeIgnored        = "ignored"          // a person ignored the device
	ScopeBox            = "box"              // the Vedette box itself or one of its decoys
	ScopeNotLocal       = "not_local"        // the address is not a local network address
	ScopeNoIP           = "no_ip"            // no address
	// ScopeAddressDoubt: included, known only by its address, and another device answered at that address within ipTrust (two
	// different cards, or a card of a device a person kept separate from this one): paused, it may not be the person's device now.
	ScopeAddressDoubt = "address_doubt"
	// ScopeAgentAddress: included, outside the networks, and its address comes only from the report of its own agent: paused until
	// another source (a sensor that sees its card there) confirms the address.
	ScopeAgentAddress = "agent_address"
)

// consentReason says a device out of the automatic scope for this reason may still be checked when a person picks it and consents to
// it for that run: its network scan turned off, added by hand, outside the networks (an address only its agent reported included), or
// its address in doubt. Never the box, an ignored device, no address, an address that is not local or excluded.
func consentReason(reason string) bool {
	switch reason {
	case ScopeTurnedOff, ScopeByHand, ScopeOutside, ScopeAgentAddress, ScopeAddressDoubt:
		return true
	}
	return false
}

// ScopeOf decides a device's place in the automatic scope from its row (f), the settings and the box's addresses (the box's own and its
// decoys': box). In this order: the box, ignored, no address, an address that is not local, an exclusion, the network scan turned off;
// then a device included as one (paused when its address is in doubt or only its agent reported it outside the networks), one added
// by hand and never turned on, and the networks.
func ScopeOf(f scanFacts, st Settings, box []netip.Addr) ScanScope {
	sc := ScanScope{}
	if f.addr.IsValid() {
		sc.InsideCIDR = st.network(f.addr)
	}
	reason := func(r string) ScanScope { sc.Reason = r; return sc }
	switch {
	case f.isBox || (f.addr.IsValid() && slices.Contains(box, f.addr.Unmap())):
		return reason(ScopeBox)
	case f.ignored:
		return reason(ScopeIgnored)
	case !f.addr.IsValid():
		return reason(ScopeNoIP)
	case !localnet.Addr(f.addr.Unmap()):
		return reason(ScopeNotLocal)
	case st.Excluded(f.addr):
		return reason(ScopeExcluded)
	case f.scanSrc == SourceOff:
		return reason(ScopeTurnedOff)
	case f.scanSrc == SourceOn && f.doubt:
		return reason(ScopeAddressDoubt)
	case f.scanSrc == SourceOn && f.agentAddr && sc.InsideCIDR == "":
		return reason(ScopeAgentAddress)
	case f.scanSrc == SourceOn && sc.InsideCIDR != "":
		sc.On = true
		return reason(ScopeIncludedInside)
	case f.scanSrc == SourceOn:
		sc.On = true
		return reason(ScopeIncluded)
	case f.origin == "manual":
		return reason(ScopeByHand)
	case sc.InsideCIDR != "":
		sc.On = true
		return reason(ScopeInsideNetwork)
	}
	return reason(ScopeOutside)
}

// network is the saved network that holds ip ("" when none), whatever the exclusions say.
func (st Settings) network(ip netip.Addr) string {
	ip = ip.Unmap()
	for _, r := range st.LANRanges {
		if p, err := netip.ParsePrefix(r); err == nil && p.Contains(ip) {
			return r
		}
	}
	return ""
}

// compatReason is the reason a scan policy has always answered for a scope refusal (the words every reader of a refusal shows); the
// scope reason itself is in ScanDecision.Scope.
func compatReason(scope string) string {
	switch scope {
	case ScopeBox:
		return ReasonBox
	case ScopeNoIP:
		return ReasonNoIP
	case ScopeByHand:
		return ReasonDeclaredByHand
	case ScopeTurnedOff, ScopeIgnored: // as before: an ignored device reads its network scan as off
		return ReasonRegularScanNever
	}
	return ReasonOutOfScope
}

// The values of the Devices search's scan filter (DeviceFilter.Scan).
const (
	ScanFilterIncluded = "included"
	ScanFilterOff      = "off"
)

// scopes is ScopeOf for every device (id ""), or for the one device id: one settings read, one read of the box's addresses and one
// query, so a list of every device costs three reads.
func (s *Service) scopes(ctx context.Context, db querier, id string) (map[string]ScanScope, error) {
	st, err := loadSettings(ctx, db)
	if err != nil {
		return nil, err
	}
	box, err := s.BoxIPs(ctx)
	if err != nil {
		return nil, err
	}
	q, args := `SELECT id, `+scanCols+` FROM inv_asset`, []any{s.doubtCutoff()}
	if id != "" {
		q, args = q+` WHERE id = ?`, append(args, id)
	}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the scan scope: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]ScanScope{}
	for rows.Next() {
		var id string
		var f scanFacts
		if err := f.scan(rows, &id); err != nil {
			return nil, fmt.Errorf("inventory: read the scan scope: %w", err)
		}
		out[id] = ScopeOf(f, st, box)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("inventory: read the scan scope: %w", err)
	}
	return out, nil
}

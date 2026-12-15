package scan

import "context"

// Reach says why the vulnerability scan does not reach one device, for the finding page's "why only suspected" line.
type Reach string

// The Reach values. ReachUnknown is every other answer, including "allowed": the inventory's one-device answer does not say
// whether the device is approved or excluded, so the page then says nothing about the scan rather than guess.
const (
	ReachOutside   Reach = "outside"    // outside the automatic scope: a pick with consent reaches it
	ReachOff       Reach = "off"        // network scanning is off
	ReachNoRanges  Reach = "no_ranges"  // the scan scope is not confirmed yet
	ReachByHand    Reach = "by_hand"    // added by hand, network scan never turned on: a pick with consent reaches it
	ReachDeviceOff Reach = "device_off" // this device's own network scan setting is off: a pick with consent reaches it
	ReachExcluded  Reach = "excluded"   // the address is on the exclusion list: never
	ReachNever     Reach = "never"      // a person set "never scan": never
	ReachUnknown   Reach = ""
)

// Reach reads the inventory's scan policy for the one device, as a scan a person picked would meet it: one read, no list of
// devices. A read that fails is ReachUnknown.
func (s *Service) Reach(ctx context.Context, assetID string) (Reach, error) {
	dec, err := s.cfg.Inventory.VulnScanPolicy(ctx, assetID, true, false)
	if err != nil {
		return ReachUnknown, err
	}
	// the same reasons the consent dialog groups: the ones a person may cross (Consentable) and the ones nobody does
	switch {
	case dec.Scope == "excluded":
		return ReachExcluded, nil
	case dec.Reason == reasonOutOfScope && dec.Consentable:
		return ReachOutside, nil
	case dec.Reason == "scanning_off":
		return ReachOff, nil
	case dec.Reason == reasonNoScope:
		return ReachNoRanges, nil
	case dec.Reason == "declared_by_hand" && dec.Consentable:
		return ReachByHand, nil
	case dec.Reason == reasonNever && dec.Consentable:
		return ReachDeviceOff, nil
	case dec.Reason == reasonNever:
		return ReachNever, nil
	}
	return ReachUnknown, nil
}

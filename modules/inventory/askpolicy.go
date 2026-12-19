package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/knt048/vedette/content/devicetypes"
)

// Reading a device's firmware (INV-70, decision of 19/12: reading the firmware is basic and no scan, so the fragile rule does not apply
// to it). The box reads it with the readers of its fixed list, by default and at most once a day per device: ipp (a printer's maker,
// model and firmware, sensor-active INV-48) and upnp (the description its own announcement names, INV-47). An admin's switch per device
// (inv_asset.ask_source) turns it off for that device ("off" wins; "on" and the default read). It changes no scan policy: a fragile
// device stays fragile and is never scanned because of it.

// The readers of the ask switch.
const (
	ReaderIPP  = "ipp"
	ReaderUPnP = "upnp"
)

// The refusals AskPolicy gives besides the scope's (ScopeOf) and "suggestions_off" (a UPnP description nothing would read).
const (
	AskReasonOff        = "ask_off"     // an admin turned reading the device's firmware off
	AskReasonNotPrinter = "not_printer" // the IPP read is only for a printer
	// AskReasonScanningOff: an admin turned network scanning off for the box (Settings.Active.Enabled): it sends devices no frame of its
	// own, so no firmware read either.
	AskReasonScanningOff = "scanning_off"
	AskReasonNever       = "never"
	AskReasonNoCard      = "no_card"
)

// AskDecision is the answer of AskPolicy: whether the box may ask the device now, else why not, with the device's card and address of
// the same read.
type AskDecision struct {
	Allowed bool
	Reason  string
	MAC     string
	IP      netip.Addr
}

// AskPolicy decides whether sensor-active may read a device's firmware with reader now (INV-70), in this order: every refusal of the
// scope but "added by hand" (the box or a decoy, ignored, no or a non-local address, excluded, its network scan turned off, its address
// in doubt, an agent's address); network scanning turned off for the box (an admin asked for no frames to devices); no card (the
// worker sends nothing unless the ARP table gives the address to that card); set to never be scanned (a person's explicit "never"); the
// admin's switch off (every reader); then the IPP read for a printer kind, and the UPnP description while suggestions are on (nothing
// else reads it), whether the device is fragile or its kind still unknown. The LAN ranges
// and the scan window do not apply (sensor-active INV-3's exception); the network listener's switch is sensor-active's gate.
func (s *Service) AskPolicy(ctx context.Context, assetID, reader string) (AskDecision, error) {
	if reader != ReaderIPP && reader != ReaderUPnP {
		return AskDecision{}, fmt.Errorf("inventory: unknown reader %q", reader)
	}
	f, st, err := s.scanFacts(ctx, assetID)
	if err != nil {
		return AskDecision{}, err
	}
	box, err := s.BoxIPs(ctx)
	if err != nil {
		return AskDecision{}, err
	}
	var mac, ask sql.NullString
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT mac, ask_source FROM inv_asset WHERE id = ?`, assetID).Scan(&mac, &ask); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AskDecision{}, ErrNotFound
		}
		return AskDecision{}, fmt.Errorf("inventory: read device: %w", err)
	}
	on, err := s.recogEnabled(ctx, s.db.Reader())
	if err != nil {
		return AskDecision{}, err
	}
	return AskDecision(decideAsk(f, st, box, mac.String, on, ask.String, reader)), nil
}

// decideAsk is AskPolicy's rule over the device row: ask is the stored switch ("on", "off" or "" for the default, which reads).
func decideAsk(f scanFacts, st Settings, box []netip.Addr, mac string, suggestions bool, ask, reader string) UPnPDecision {
	d := UPnPDecision{MAC: mac, IP: f.addr}
	switch sc := ScopeOf(f, st, box); sc.Reason {
	case ScopeInsideNetwork, ScopeIncluded, ScopeIncludedInside, ScopeOutside:
	case ScopeByHand: // added by hand: its card binds the address (checked below and by the worker's ARP table)
	default:
		d.Reason = sc.Reason
		return d
	}
	switch {
	case !st.Active.Enabled:
		d.Reason = AskReasonScanningOff
	case mac == "":
		d.Reason = AskReasonNoCard
	case f.regular == "never":
		d.Reason = AskReasonNever
	case ask == SourceOff:
		d.Reason = AskReasonOff
	case reader == ReaderIPP && !actsAsPrinter(f.kind):
		d.Reason = AskReasonNotPrinter
	case reader == ReaderIPP:
		d.Allowed = true
	case suggestions:
		d.Allowed = true
	default:
		d.Reason = "suggestions_off"
	}
	return d
}

// actsAsPrinter says a device's kind acts as a printer (content/devicetypes: a multi-function printer is one).
func actsAsPrinter(kind string) bool {
	return slices.Contains(devicetypes.ActingAs([]string{"printer"}), kind)
}

// AskCandidate is a device whose firmware the box may read (AskCandidates).
type AskCandidate struct {
	ID, MAC string
	IP      netip.Addr
}

// maxAskCandidates bounds AskCandidates: a network's printers are a short list (a longer one is cut, by id).
const maxAskCandidates = 4096

// AskCandidates is every device whose firmware the box may read with reader: its switch not off, its kind acting as a printer (ipp), an
// address and a card, not the box and not ignored. Whether each may be asked now is AskPolicy's, read right before the job.
func (s *Service) AskCandidates(ctx context.Context, reader string) ([]AskCandidate, error) {
	if reader != ReaderIPP {
		return nil, nil
	}
	kinds := devicetypes.ActingAs([]string{"printer"})
	args := []any{SourceOff}
	for _, k := range kinds {
		args = append(args, k)
	}
	args = append(args, maxAskCandidates)
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id, ip, mac FROM inv_asset WHERE coalesce(ask_source, '') <> ? AND kind IN (`+strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",")+`)
		AND ip IS NOT NULL AND mac IS NOT NULL AND is_box = 0 AND ignored_at IS NULL ORDER BY id LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the devices to ask: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []AskCandidate
	for rows.Next() {
		var c AskCandidate
		var ip string
		if err := rows.Scan(&c.ID, &ip, &c.MAC); err != nil {
			return nil, fmt.Errorf("inventory: read the devices to ask: %w", err)
		}
		if c.IP, err = netip.ParseAddr(ip); err != nil || !c.IP.Is4() {
			continue
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// askState resolves a device's stored switch for the API: on (the default reads) unless an admin turned it off.
func askState(stored string) string {
	if stored == SourceOff {
		return SourceOff
	}
	return SourceOn
}

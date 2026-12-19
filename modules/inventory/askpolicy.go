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
	"github.com/knt048/vedette/core/store"
)

// Asking a device about itself (INV-70). An admin's switch per device (inv_asset.ask_source) lets the box ask the device about itself
// with the readers of the box's fixed list: ipp (a printer's maker, model and firmware, sensor-active INV-48) and upnp (the description
// its own announcement names, INV-47). It is no scan and changes no scan policy: a device whose switch is on stays fragile, keeps its
// scan settings and is never scanned because of it.

// The readers of the ask switch.
const (
	ReaderIPP  = "ipp"
	ReaderUPnP = "upnp"
)

// The refusals AskPolicy gives besides the scope's (ScopeOf) and UPnP's own ("fragile", "settling", "suggestions_off").
const (
	AskReasonOff        = "ask_off"     // an admin turned asking the device off
	AskReasonNotOn      = "ask_not_on"  // a printer is never asked about itself until an admin turns it on
	AskReasonNotPrinter = "not_printer" // the IPP read is only for a printer
	AskReasonNever      = "never"
	AskReasonNoCard     = "no_card"
)

// AskDecision is the answer of AskPolicy: whether the box may ask the device now, else why not, with the device's card and address of
// the same read.
type AskDecision struct {
	Allowed bool
	Reason  string
	MAC     string
	IP      netip.Addr
}

// AskPolicy decides whether sensor-active may ask a device about itself with reader now (INV-70), in this order: every refusal of the
// scope (the box or a decoy, ignored, no or a non-local address, excluded, its network scan turned off, added by hand, its address in
// doubt, an agent's address); no card; set to never be scanned; the admin's switch off (every reader); the admin's switch on (allowed:
// the only things it overrides are the fragile mark and the wait of a device of unknown kind; the IPP read still needs a printer); the
// default: never the IPP read, and the UPnP rule of before (decideUPnP). The LAN ranges, the active-scanning switch and the scan
// window do not apply (sensor-active INV-3's discovery exception); the network listener's switch is sensor-active's gate.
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
	var first string
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT mac, first_seen, ask_source FROM inv_asset WHERE id = ?`, assetID).Scan(&mac, &first, &ask); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AskDecision{}, ErrNotFound
		}
		return AskDecision{}, fmt.Errorf("inventory: read device: %w", err)
	}
	on, err := s.recogEnabled(ctx, s.db.Reader())
	if err != nil {
		return AskDecision{}, err
	}
	u := decideAsk(f, st, box, mac.String, first, on, store.FormatTS(s.clock().UTC().Add(-UPnPSettle)), ask.String, reader)
	return AskDecision(u), nil
}

// decideAsk is AskPolicy's rule over the device row: ask is the stored switch ("on", "off" or "" for the default).
func decideAsk(f scanFacts, st Settings, box []netip.Addr, mac, firstSeen string, suggestions bool, settled, ask, reader string) UPnPDecision {
	if reader == ReaderUPnP && ask != SourceOn && ask != SourceOff { // the default: the UPnP rule of before, exactly
		return decideUPnP(f, st, box, mac, firstSeen, suggestions, settled)
	}
	d := UPnPDecision{MAC: mac, IP: f.addr}
	sc := ScopeOf(f, st, box)
	switch {
	case sc.Reason == ScopeInsideNetwork, sc.Reason == ScopeIncluded, sc.Reason == ScopeIncludedInside, sc.Reason == ScopeOutside:
	case sc.Reason == ScopeByHand && reader == ReaderIPP:
		// a printer a person added by hand: the admin's switch is the consent to ask it (the switch is checked below), and the address
		// is bound by its card (a MAC is required here, and the worker sends nothing unless the ARP table gives the address to it)
	default:
		d.Reason = sc.Reason
		return d
	}
	switch {
	case mac == "":
		d.Reason = AskReasonNoCard
	case f.regular == "never":
		d.Reason = AskReasonNever
	case ask == SourceOff:
		d.Reason = AskReasonOff
	case reader == ReaderIPP && ask != SourceOn:
		d.Reason = AskReasonNotOn
	case reader == ReaderIPP && !actsAsPrinter(f.kind):
		d.Reason = AskReasonNotPrinter
	case reader == ReaderIPP:
		d.Allowed = true
	case suggestions: // the UPnP description of a device an admin allowed: fragile or of unknown kind; nothing reads it without suggestions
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

// AskCandidate is a device an admin allowed the box to ask (AskCandidates).
type AskCandidate struct {
	ID, MAC string
	IP      netip.Addr
}

// maxAskCandidates bounds AskCandidates: the switch is an admin's per device, so the list is short; a longer one is cut (oldest
// switched devices by id first) and the rest are asked in later rounds once the first ones are asked.
const maxAskCandidates = 4096

// AskCandidates is every device an admin let the box ask with reader: its switch on, its kind acting as a printer (ipp), an address and a
// card, not the box and not ignored. Whether each may be asked now is AskPolicy's, read right before the job.
func (s *Service) AskCandidates(ctx context.Context, reader string) ([]AskCandidate, error) {
	if reader != ReaderIPP {
		return nil, nil
	}
	kinds := devicetypes.ActingAs([]string{"printer"})
	args := []any{SourceOn}
	for _, k := range kinds {
		args = append(args, k)
	}
	args = append(args, maxAskCandidates)
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id, ip, mac FROM inv_asset WHERE ask_source = ? AND kind IN (`+strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",")+`)
		AND ip IS NOT NULL AND mac IS NOT NULL AND is_box = 0 AND ignored_at IS NULL ORDER BY id LIMIT ?`, args...) //nolint:gosec // only "?" placeholders are concatenated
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

// askState resolves a device's stored ask switch for the API: on only when an admin turned it on.
func askState(stored string) string {
	if stored == SourceOn {
		return SourceOn
	}
	return SourceOff
}

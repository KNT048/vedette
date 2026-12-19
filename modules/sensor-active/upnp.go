package sensoractive

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/localnet"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/store"
)

// UPnP device descriptions (INV-47). A device on the box's own network announces over SSDP where its UPnP description is; the passive
// sensor hands core the LOCATION of a root device that names the sender's own address (sensor-passive INV-14), and this module
// decides whether the box asks for it. It is the second step of the discovery the box already does on its LAN (the SSDP search the
// network listener sends), not a scan: it is not bound to the scan window (INV-3's discovery exception), but network discovery off
// for the box stops it (the inventory's UPnPPolicy says scanning_off). Its own gate, read when the LOCATION arrives and again right before each job:
//
//   - the network listener (LAN discovery, the switch that governs the SSDP search) and this module are on, and suggestions are on
//     (nothing else reads the answer);
//   - the device is known by the card that announced, and the inventory's address of that card is the announced one;
//   - the inventory's UPnPPolicy allows it: never the box or a decoy, an ignored or excluded device, a device whose network scan a
//     person turned off or set to never, one whose address is in doubt, one an admin turned off; a fragile device and one of unknown
//     kind are read too (reading the firmware is no scan, inventory INV-70);
//   - at most upnpPerHour GETs an hour for the whole box (counted from the probe log), one a day per device, and a device whose
//     announcement did not change is asked again only after upnpRefresh (a day); a failed GET waits a day, a third failure in a row a week.
//
// Every GET writes a probe row (shape upnp, no path) and every batch one audit row; the LOCATION is kept only until it is asked (or
// 7 days), never logged and never in the API. What the device's document said reaches the inventory as one says row of kind
// upnpdesc (suggest-only, inventory INV-65).

const (
	upnpPerHour   = 60
	upnpDayFloor  = 24 * time.Hour
	upnpRefresh   = 24 * time.Hour // a device's firmware is read once a day (decision of 19/12), never more
	upnpPendTTL   = 7 * 24 * time.Hour
	upnpBackoff   = 24 * time.Hour
	upnpPause     = 7 * 24 * time.Hour
	upnpMaxFails  = 3
	upnpKeysKept  = 4
	upnpJobBudget = time.Duration(sensorlink.MaxUPnPSeconds) * time.Second
)

// UPnPInventory is the part of the inventory the description reads need; the Inventory of Config implements it on the box (the
// cmd/vedette adapter). An Inventory without it never asks a device for its description.
type UPnPInventory interface {
	// DeviceOfCard is the device that has the card mac and the address the inventory bound to it ("" when no device has the card).
	DeviceOfCard(ctx context.Context, mac string) (id string, ip netip.Addr, err error)
	// UPnPPolicy decides whether the box may ask the device for its description now. A decision with no card is a device a person added
	// by hand: the read learns its card.
	UPnPPolicy(ctx context.Context, assetID string) (UPnPDecision, error)
	// HandDeviceAt is the device a person added by hand at exactly ip with no card yet ("" when none).
	HandDeviceAt(ctx context.Context, ip netip.Addr) (string, error)
	// LearnCard gives a device added by hand with no card the card its address answered from; an error when the inventory refuses it.
	LearnCard(ctx context.Context, assetID string, ip netip.Addr, mac string) error
}

// UPnPDecision is the inventory's answer: allowed, or the reason it is not (UPnPWait* reasons keep the LOCATION for later), with the
// device's card and address of the same read.
type UPnPDecision struct {
	Allowed bool
	Reason  string
	MAC     string
	IP      netip.Addr
}

// The refusals that keep a LOCATION for a later round: the device's kind may become known (settling) and suggestions may be turned on
// again. Every other refusal drops it.
const (
	UPnPWaitSettling    = "settling"
	UPnPWaitSuggestions = "suggestions_off"
)

// UPnPStats counts, since core started, what became of the LOCATIONs and the GETs: the requests kept for later (Pending), the GETs
// sent (Asked) and read (Answered), the GETs that failed by outcome (sensorlink.UPnPOutcomes but ok), and the announcements and due
// requests not asked by reason (the inventory's refusal: fragile, excluded, never, turned_off, ignored, by_hand, box, settling,
// suggestions_off, ...; unknown_card: no device has the card; ip_mismatch: the announced address is not the card's; moved: the card or
// the address changed before the job; invalid: out of the grammar; off: the module or the network listener is off; rate: a round
// held by the hour's cap). The person reads them on the sensor's card (GET /inventory/sensors upnp_reads).
type UPnPStats struct {
	Pending, Asked, Answered int64
	Failed, NotAsked         map[string]int64
}

type upnpCounters struct {
	mu                       sync.Mutex
	pending, asked, answered int64
	failed, notAsked         map[string]int64
}

func (c *upnpCounters) not(reason string, n int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.notAsked == nil {
		c.notAsked = map[string]int64{}
	}
	if reason == "" {
		reason = "other"
	}
	c.notAsked[reason] += n
}

func (c *upnpCounters) got(outcome string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked++
	if outcome == sensorlink.UPnPOK {
		c.answered++
		return
	}
	if c.failed == nil {
		c.failed = map[string]int64{}
	}
	c.failed[outcome]++
}

// UPnPStats returns the counters.
func (s *Service) UPnPStats() UPnPStats {
	c := &s.upnpStats
	c.mu.Lock()
	defer c.mu.Unlock()
	return UPnPStats{Pending: c.pending, Asked: c.asked, Answered: c.answered, Failed: maps.Clone(c.failed), NotAsked: maps.Clone(c.notAsked)}
}

// upnpState is the Service's own part of the description reads.
type upnpState struct {
	upnp      UPnPReader
	upnpInv   UPnPInventory
	discovery func() bool
	upnpMu    sync.Mutex // one round at a time
	upnpStats upnpCounters
}

var _ observe.LocationSink = (*Service)(nil)

// upnpGate says whether a description may be asked at all now: the module on, the network listener on, an inventory that knows the
// rules and a worker path.
func (s *Service) upnpGate() bool {
	return !s.off.Load() && s.upnpInv != nil && s.upnp != nil && (s.discovery == nil || s.discovery())
}

// RecordLocations implements observe.LocationSink: each LOCATION is checked again, matched to its device by the card, and kept as the
// device's pending description request when the device's announcement changed (or was last asked over upnpRefresh ago) and the
// inventory allows it. Nothing is sent here.
func (s *Service) RecordLocations(ctx context.Context, locs []observe.Location) error {
	if len(locs) == 0 {
		return nil
	}
	if !s.upnpGate() {
		s.upnpStats.not("off", int64(len(locs)))
		return nil
	}
	now := s.clock().UTC()
	for _, l := range locs {
		loc, err := sensorlink.ParseUPnPLocation(l.URL)
		if err != nil || loc.String() != l.URL || loc.IP != l.IP || !localnet.Addr(l.IP) || !sensorlink.UPnPPortAllowed(loc.Port) || !upnpKeyRE.MatchString(l.Key) || !sensorlink.ValidMAC(l.MAC) {
			s.upnpStats.not("invalid", 1)
			continue
		}
		id, ip, err := s.upnpInv.DeviceOfCard(ctx, l.MAC)
		if err != nil {
			return err
		}
		if id == "" { // a device a person added by hand at the address, whose card is not known yet: the read learns it
			if id, err = s.upnpInv.HandDeviceAt(ctx, l.IP); err != nil {
				return err
			}
			ip = l.IP
		}
		switch {
		case id == "":
			s.upnpStats.not("unknown_card", 1)
			continue
		case ip != l.IP: // the address of the announcement is not the one the box bound to that card
			s.upnpStats.not("ip_mismatch", 1)
			continue
		}
		d, err := s.upnpInv.UPnPPolicy(ctx, id)
		if err != nil {
			return err
		}
		keep := d.Allowed || d.Reason == UPnPWaitSettling || d.Reason == UPnPWaitSuggestions
		// no card in the decision: a device added by hand; the worker sends nothing unless the ARP table gives the address the
		// announcement's card, and that card becomes the device's (LearnCard) once it answers
		if !keep || (d.MAC != l.MAC && d.MAC != "") || d.IP != l.IP {
			s.upnpStats.not(cmp.Or(d.Reason, "moved"), 1)
			if err := s.heard(ctx, id, l, now); err != nil {
				return err
			}
			continue
		}
		pended, err := s.pendUPnP(ctx, id, l, now)
		if err != nil {
			return err
		}
		if pended {
			s.upnpStats.mu.Lock()
			s.upnpStats.pending++
			s.upnpStats.mu.Unlock()
		}
	}
	return nil
}

var upnpKeyRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

// heard records that a device announced, without a request for its description: a row with no pending LOCATION (the device's last
// one is dropped, so no path of a device the box may not ask is kept).
func (s *Service) heard(ctx context.Context, id string, l observe.Location, now time.Time) error {
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO sa_upnp (asset_id, mac, ip, heard_at) VALUES (?1, ?2, ?3, ?4)
			ON CONFLICT (asset_id) DO UPDATE SET mac = excluded.mac, ip = excluded.ip, heard_at = excluded.heard_at,
				pending_url = NULL, pending_key = NULL, pending_at = NULL`, id, l.MAC, l.IP.String(), store.FormatTS(now))
		if err != nil {
			return fmt.Errorf("sensoractive: keep a UPnP announcement: %w", err)
		}
		return nil
	})
}

// pendUPnP keeps l as the device's pending request when its key was not fetched yet, or the last fetch is upnpRefresh old; reports
// whether it did.
func (s *Service) pendUPnP(ctx context.Context, id string, l observe.Location, now time.Time) (bool, error) {
	pended := false
	err := s.db.Write(ctx, func(tx *sql.Tx) error {
		var keys string
		var last sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT keys, last_get_at FROM sa_upnp WHERE asset_id = ?`, id).Scan(&keys, &last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("sensoractive: read a UPnP state: %w", err)
		}
		fresh := last.Valid && last.String > store.FormatTS(now.Add(-upnpRefresh))
		pended = !slices.Contains(strings.Split(keys, ","), l.Key) || !fresh
		ts := store.FormatTS(now)
		if !pended {
			_, err = tx.ExecContext(ctx, `INSERT INTO sa_upnp (asset_id, mac, ip, heard_at) VALUES (?1, ?2, ?3, ?4)
				ON CONFLICT (asset_id) DO UPDATE SET mac = excluded.mac, ip = excluded.ip, heard_at = excluded.heard_at`, id, l.MAC, l.IP.String(), ts)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO sa_upnp (asset_id, mac, ip, heard_at, pending_url, pending_key, pending_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?4)
				ON CONFLICT (asset_id) DO UPDATE SET mac = excluded.mac, ip = excluded.ip, heard_at = excluded.heard_at,
					pending_url = excluded.pending_url, pending_key = excluded.pending_key,
					pending_at = CASE WHEN pending_key = excluded.pending_key THEN pending_at ELSE excluded.pending_at END`, id, l.MAC, l.IP.String(), ts, l.URL, l.Key)
		}
		if err != nil {
			return fmt.Errorf("sensoractive: keep a UPnP announcement: %w", err)
		}
		return nil
	})
	return pended, err
}

// upnpRow is a device whose description is due.
type upnpRow struct {
	id, mac, url, key string
	ip                netip.Addr
	failures          int
	learn             bool // a device added by hand with no card yet: mac is the announcement's, its own once it answers
	// the state before the job, put back only when the job never reached a worker
	lastGet, outcome, nextAt sql.NullString
}

// UPnPRound asks the devices whose description is due for it: at most what is left of the hour's upnpPerHour and
// sensorlink.MaxUPnPTargets, oldest announcement first, each one's policy read again right before the job. It is the job
// "upnp-round" (every minute, any time of day: INV-3's discovery exception). A LOCATION kept upnpPendTTL without being asked goes.
func (s *Service) UPnPRound(ctx context.Context) error {
	s.upnpMu.Lock() // rounds run one after another: a round that finds the last one still asking waits for it (INV-28: no wait gives up)
	defer s.upnpMu.Unlock()
	now := s.clock().UTC()
	if err := s.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sa_upnp SET pending_url = NULL, pending_key = NULL, pending_at = NULL WHERE pending_at < ?`, store.FormatTS(now.Add(-upnpPendTTL)))
		return err
	}); err != nil {
		return fmt.Errorf("sensoractive: expire UPnP requests: %w", err)
	}
	if !s.upnpGate() || !s.upnp.UPnPReady() {
		return nil
	}
	var used int
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sa_probe WHERE shape = 'upnp' AND time >= ? AND result NOT LIKE 'not sent%'`, store.FormatTS(now.Add(-time.Hour))).Scan(&used); err != nil {
		return fmt.Errorf("sensoractive: count UPnP requests: %w", err)
	}
	room := min(upnpPerHour-used, sensorlink.MaxUPnPTargets)
	if room <= 0 {
		s.upnpStats.not("rate", 1)
		return nil
	}
	due, err := s.upnpDue(ctx, now, room)
	if err != nil || len(due) == 0 {
		return err
	}
	var targets []sensorlink.UPnPTarget
	var rows []upnpRow
	for _, r := range due {
		if slices.ContainsFunc(targets, func(t sensorlink.UPnPTarget) bool { return t.IP == r.ip.String() }) {
			continue // two devices at one address (a lease that moved): the oldest request goes, this one waits for a later round
		}
		d, err := s.upnpInv.UPnPPolicy(ctx, r.id)
		if err != nil {
			return err
		}
		if !d.Allowed || (d.MAC != r.mac && d.MAC != "") || d.IP != r.ip { // changed since the announcement: marked fragile, excluded, moved, ...
			reason := d.Reason
			if d.Allowed {
				reason = "moved"
			}
			s.upnpStats.not(reason, 1)
			if d.Allowed || (d.Reason != UPnPWaitSettling && d.Reason != UPnPWaitSuggestions) {
				if err := s.dropPending(ctx, r.id); err != nil {
					return err
				}
			}
			continue
		}
		loc, err := sensorlink.ParseUPnPLocation(r.url)
		if err != nil || loc.IP != r.ip {
			if err := s.dropPending(ctx, r.id); err != nil {
				return err
			}
			continue
		}
		targets = append(targets, sensorlink.UPnPTarget{IP: loc.IP.String(), MAC: r.mac, Scheme: loc.Scheme, Port: loc.Port, Path: loc.Path})
		r.learn = d.MAC == ""
		rows = append(rows, r)
	}
	if len(targets) == 0 {
		return nil
	}
	return s.upnpJob(ctx, targets, rows)
}

// upnpDue lists the devices with a pending LOCATION that may be asked now: not within a day of their last GET, not backing off.
func (s *Service) upnpDue(ctx context.Context, now time.Time, limit int) ([]upnpRow, error) {
	q, err := s.db.Reader().QueryContext(ctx, `SELECT asset_id, mac, ip, pending_url, pending_key, failures, last_get_at, outcome, next_at FROM sa_upnp
		WHERE pending_url IS NOT NULL AND (next_at IS NULL OR next_at <= ?1) AND (last_get_at IS NULL OR last_get_at <= ?2)
		ORDER BY pending_at, asset_id LIMIT ?3`, store.FormatTS(now), store.FormatTS(now.Add(-upnpDayFloor)), limit)
	if err != nil {
		return nil, fmt.Errorf("sensoractive: read UPnP requests: %w", err)
	}
	defer func() { _ = q.Close() }()
	var out []upnpRow
	for q.Next() {
		var r upnpRow
		var ip string
		if err := q.Scan(&r.id, &r.mac, &ip, &r.url, &r.key, &r.failures, &r.lastGet, &r.outcome, &r.nextAt); err != nil {
			return nil, fmt.Errorf("sensoractive: read UPnP requests: %w", err)
		}
		if r.ip, err = netip.ParseAddr(ip); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, q.Err()
}

func (s *Service) dropPending(ctx context.Context, id string) error {
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sa_upnp SET pending_url = NULL, pending_key = NULL, pending_at = NULL WHERE asset_id = ?`, id)
		return err
	})
}

// upnpJob writes one probe row a target, sends the job and keeps what came back. The device's day, its back-off and the hour's count
// are used up when the job is handed to the worker, not when its result is taken: in the transaction of the probe rows each device is
// marked asked now with a provisional failure (last_get_at, failures + 1, next_at), so a result core refuses, a worker lost in the
// middle of the job or a stop still leave the devices asked (every target then ends as error, counted and in the audit row). Only a
// job no worker could take (ErrUPnPUnavailable) sent nothing: its rows say "not sent" and each device's state is put back.
func (s *Service) upnpJob(ctx context.Context, targets []sensorlink.UPnPTarget, rows []upnpRow) error {
	// what the job used up is written whatever happens to ctx (the module turned off, core stopping): one context of its own for
	// every write after the hand-over, and for the state put back when nothing was sent
	wctx := store.Detach(ctx)
	ids := make([]int64, len(targets))
	start := s.clock().UTC()
	if err := s.db.Write(ctx, func(tx *sql.Tx) error {
		for i, t := range targets {
			res, err := tx.ExecContext(ctx, `INSERT INTO sa_probe (time, run_id, shape, rate, hosts, flags, targets, result) VALUES (?, NULL, 'upnp', 1, 1, ?, ?, 'started')`,
				store.FormatTS(start), "GET "+t.Scheme+" port "+strconv.Itoa(t.Port), t.IP)
			if err != nil {
				return err
			}
			if ids[i], err = res.LastInsertId(); err != nil {
				return err
			}
			r := rows[i]
			if _, err := tx.ExecContext(ctx, `UPDATE sa_upnp SET last_get_at = ?2, outcome = 'error', failures = ?3, next_at = ?4 WHERE asset_id = ?1`,
				r.id, store.FormatTS(start), r.failures+1, store.FormatTS(start.Add(upnpWait(r.failures+1)))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("sensoractive: probe log: %w", err)
	}
	jctx, cancel := context.WithTimeout(ctx, upnpJobBudget+30*time.Second)
	defer cancel()
	answers, err := s.upnp.RunUPnP(jctx, sensorlink.UPnPJob{Targets: targets})
	if errors.Is(err, ErrUPnPUnavailable) { // never handed to a worker: nothing was sent
		for _, id := range ids {
			s.finishProbe(wctx, id, "not sent: "+err.Error())
		}
		return s.db.Write(wctx, func(tx *sql.Tx) error {
			for _, r := range rows {
				if _, err := tx.ExecContext(wctx, `UPDATE sa_upnp SET last_get_at = ?2, outcome = ?3, failures = ?4, next_at = ?5 WHERE asset_id = ?1`,
					r.id, r.lastGet, r.outcome, r.failures, r.nextAt); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err != nil { // handed over: the GETs may have gone out, whatever came back
		s.log.WarnContext(ctx, "sensoractive: a UPnP description job ended without a result core took; its devices count as asked", "error", err)
		answers = nil
	}
	now := s.clock().UTC()
	var says []observe.Says
	var words []string
	for i, t := range targets {
		r := rows[i]
		a := sensorlink.UPnPAnswer{Target: t.IP, Outcome: sensorlink.UPnPError}
		note := "error: the job ended before this device's answer"
		if err != nil {
			note = "error: " + err.Error()
		}
		if j := slices.IndexFunc(answers, func(a sensorlink.UPnPAnswer) bool { return a.Target == t.IP }); j >= 0 {
			a, note = answers[j], answers[j].Outcome
		}
		s.finishProbe(wctx, ids[i], note)
		s.upnpStats.got(a.Outcome)
		text := ""
		if a.Outcome == sensorlink.UPnPOK && a.Desc != nil {
			text = upnpText(*a.Desc)
		}
		if a.Outcome == sensorlink.UPnPOK && r.learn { // the worker sent the GET only to the announcement's card: it becomes the device's
			if err := s.upnpInv.LearnCard(wctx, r.id, r.ip, r.mac); err != nil {
				s.log.WarnContext(wctx, "sensoractive: the card a device added by hand answered from was not taken; its description is not kept", "device", r.id, "error", err)
				text = ""
			}
		}
		if err := s.fetched(wctx, r, a.Outcome, now); err != nil { // one device's write never loses the others' answers
			s.log.WarnContext(wctx, "sensoractive: the state of a UPnP description read was not kept", "device", r.id, "error", err)
		}
		words = append(words, t.IP+" "+a.Outcome)
		if text != "" {
			says = append(says, observe.Says{Role: observe.SaysFromScan, Kind: observe.SaysUPnPDesc, Device: r.id, Text: text, HeardAt: now})
		}
	}
	if s.audit != nil {
		detail := fmt.Sprintf("%d devices asked for their UPnP description: %s", len(words), strings.Join(words, ", "))
		if err := s.db.Write(wctx, func(tx *sql.Tx) error {
			return s.auditTx(wctx, tx, "system", "inventory.upnp_read", "-", detail)
		}); err != nil {
			s.log.WarnContext(wctx, "sensoractive: the audit row of a UPnP description read was not written", "error", err)
		}
	}
	if len(says) > 0 && s.says != nil {
		if err := s.says.RecordSays(wctx, says); err != nil {
			s.log.WarnContext(ctx, "sensoractive: the UPnP descriptions read were not kept", "count", len(says), "error", err)
		}
	}
	return nil
}

// upnpWait is how long a device waits after its fails-th failure in a row: a day, a week from the third.
func upnpWait(fails int) time.Duration {
	if fails >= upnpMaxFails {
		return upnpPause
	}
	return upnpBackoff
}

// fetched records the end of one GET: the LOCATION goes; an answer read adds the key to the last upnpKeysKept, a failure counts and
// backs off a day, a week after upnpMaxFails in a row.
func (s *Service) fetched(ctx context.Context, r upnpRow, outcome string, now time.Time) error {
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		var keys string
		if err := tx.QueryRowContext(ctx, `SELECT keys FROM sa_upnp WHERE asset_id = ?`, r.id).Scan(&keys); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil // the device went meanwhile
			}
			return err
		}
		ts := store.FormatTS(now)
		var err error
		if outcome == sensorlink.UPnPOK {
			list := slices.DeleteFunc(strings.Split(keys, ","), func(k string) bool { return k == "" || k == r.key })
			list = append([]string{r.key}, list...)
			if len(list) > upnpKeysKept {
				list = list[:upnpKeysKept]
			}
			_, err = tx.ExecContext(ctx, `UPDATE sa_upnp SET pending_url = NULL, pending_key = NULL, pending_at = NULL, last_get_at = ?2, outcome = ?3,
				failures = 0, next_at = NULL, keys = ?4 WHERE asset_id = ?1`, r.id, ts, outcome, strings.Join(list, ","))
		} else {
			fails := r.failures + 1
			_, err = tx.ExecContext(ctx, `UPDATE sa_upnp SET pending_url = NULL, pending_key = NULL, pending_at = NULL, last_get_at = ?2, outcome = ?3,
				failures = ?4, next_at = ?5 WHERE asset_id = ?1`, r.id, ts, outcome, fails, store.FormatTS(now.Add(upnpWait(fails))))
		}
		return err
	})
}

// The bounds of the says text's fields. A value longer, or holding a ";" (the separator of the text), is left out.
const (
	upnpMakerMax  = 64
	upnpModelMax  = 64
	upnpNumberMax = 32
)

var (
	// upnpDeviceTypeRE is a standard device type: only its name and version are kept ("InternetGatewayDevice:2").
	upnpDeviceTypeRE = regexp.MustCompile(`^urn:schemas-upnp-org:device:([A-Za-z0-9_-]{1,32}):([0-9]{1,2})$`)
	upnpVersionRE    = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._()-]{0,39}$`)
)

// upnpText is the says text of an answer: "manufacturer=<v>; modelName=<v>; modelNumber=<v>; version=<v>; deviceType=<type:n>", the
// fields that pass their checks, in that order; under observe.MaxSaysText bytes (the device type, then the model number, then the
// version go first when it would not be). "" when nothing is left. Every value is the device's untrusted text: checked here again,
// whatever the worker did.
func upnpText(d sensorlink.UPnPDesc) string {
	ok := func(v string, maxLen int) string {
		v = strings.Join(strings.Fields(v), " ")
		if v == "" || len(v) > maxLen || strings.Contains(v, ";") || !utf8.ValidString(v) || !observe.ValidSaysText(v) {
			return ""
		}
		return v
	}
	type part struct{ k, v string }
	parts := []part{{"manufacturer", ok(d.Manufacturer, upnpMakerMax)}, {"modelName", ok(d.ModelName, upnpModelMax)}, {"modelNumber", ok(d.ModelNumber, upnpNumberMax)}}
	if upnpVersionRE.MatchString(d.Version) && strings.ContainsAny(d.Version, "0123456789") {
		parts = append(parts, part{"version", d.Version})
	} else {
		parts = append(parts, part{"version", ""})
	}
	if m := upnpDeviceTypeRE.FindStringSubmatch(d.DeviceType); m != nil {
		parts = append(parts, part{"deviceType", m[1] + ":" + m[2]})
	} else {
		parts = append(parts, part{"deviceType", ""})
	}
	build := func() string {
		var out []string
		for _, p := range parts {
			if p.v != "" {
				out = append(out, p.k+"="+p.v)
			}
		}
		return strings.Join(out, "; ")
	}
	for _, drop := range []int{-1, 4, 2, 3} { // nothing, then deviceType, modelNumber, version
		if drop >= 0 {
			parts[drop].v = ""
		}
		if t := build(); len(t) < observe.MaxSaysText-1 {
			return t
		}
	}
	return ""
}

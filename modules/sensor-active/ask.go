package sensoractive

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/store"
)

// Reading a printer's firmware (INV-48). Every printer is read by default, once a day, unless an admin turned it off for the device
// (inventory INV-70; reading the firmware is no scan, so the fragile rule does not apply to it): the box asks it the question every
// computer asks before it prints (one IPP Get-Printer-Attributes, sensor-protocol.md 6.5) and keeps its maker, its model
// and its firmware version as the device's own word (observations of source ask, never a kind or a service). Like the UPnP description
// read (INV-47) it is the box asking a device on its own network about itself, not a scan: not bound to the scan window (INV-3's
// exception), governed by the network listener's switch, and stopped by network discovery off for the box (the policy's scanning_off). Its gate, read every round and again for
// each device right before the job:
//
//   - this module and the network listener are on, an inventory that knows the rules and a worker that said ipp;
//   - the inventory's AskPolicy allows it: every refusal of the scope (box, ignored, excluded, no or a non-local address, network scan
//     turned off, address in doubt), network discovery off for the box, no card, set to never, the admin's switch off, not a printer;
//   - at most askPerHour questions an hour for the whole box (counted from the probe log), one a day per device; a failure waits a day,
//     the third in a row a week.
//
// Every question writes a probe row (shape ipp) and every batch one audit row. Nothing of the answer is logged.

const (
	askPerHour   = 60
	askDayFloor  = 24 * time.Hour
	askRefresh   = 24 * time.Hour // a device's firmware is read once a day (decision of 19/12), never more
	askBackoff   = 24 * time.Hour
	askPause     = 7 * 24 * time.Hour
	askMaxFails  = 3
	askJobBudget = time.Duration(sensorlink.MaxIPPSeconds) * time.Second
	// askStated is the confidence of what a device states about itself in its answer (as its SNMP answer: snmpStated); its rank is the
	// inventory's (below SNMP, above an announcement).
	askStated = snmpStated
)

// AskInventory is the part of the inventory the printer reads need; the Inventory of Config implements it on the box (the cmd/vedette
// adapter). An Inventory without it never asks a device about itself.
type AskInventory interface {
	// AskCandidates is every device whose firmware the box may read with reader ("ipp"), with its card and address.
	AskCandidates(ctx context.Context, reader string) ([]AskCandidate, error)
	// AskPolicy decides whether the box may ask the device with reader now. An allowed decision with no card is a device a person added
	// by hand: the read learns its card.
	AskPolicy(ctx context.Context, assetID, reader string) (UPnPDecision, error)
	// LearnCard gives a device added by hand with no card the card the ARP table gave its address when it answered at ip; an error when
	// the inventory refuses it (the answer is then not the device's and nothing of it is kept).
	LearnCard(ctx context.Context, assetID string, ip netip.Addr, mac string) error
}

// AskCandidate is a device whose firmware the box may read; MAC "" for a device added by hand whose card the read learns.
type AskCandidate struct {
	ID, MAC string
	IP      netip.Addr
}

// askState is the Service's own part of the printer reads.
type askState struct {
	ipp    IPPReader
	askInv AskInventory
	askMu  sync.Mutex // one round at a time
}

// askGate says whether a printer may be asked at all now: the module on, the network listener on, an inventory that knows the rules and
// a worker path.
func (s *Service) askGate() bool {
	return !s.off.Load() && s.askInv != nil && s.ipp != nil && (s.discovery == nil || s.discovery())
}

// askRow is a device's state of the printer reads, with the device's card and address of the round.
type askRow struct {
	id, mac           string
	ip                netip.Addr
	failures          int
	asked             bool // a row exists
	lastAt, outcome   sql.NullString
	nextAt, answered  sql.NullString
	firmware, refused sql.NullString
}

// AskRound asks the printers whose question is due: at most what is left of the hour's askPerHour and sensorlink.MaxIPPTargets, never
// asked first and then the oldest question, each one's policy read again right before the job. It is the job "ask-round" (every minute,
// any time of day: INV-3's exception). A refusal is kept on the device's row and counted once per change.
func (s *Service) AskRound(ctx context.Context) error {
	s.askMu.Lock()
	defer s.askMu.Unlock()
	if !s.askGate() || !s.ipp.IPPReady() {
		return nil
	}
	now := s.clock().UTC()
	var used int
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sa_probe WHERE shape = 'ipp' AND time >= ? AND result NOT LIKE 'not sent%'`, store.FormatTS(now.Add(-time.Hour))).Scan(&used); err != nil {
		return fmt.Errorf("sensoractive: count IPP requests: %w", err)
	}
	room := min(askPerHour-used, sensorlink.MaxIPPTargets)
	if room <= 0 {
		return nil
	}
	cands, err := s.askInv.AskCandidates(ctx, "ipp")
	if err != nil || len(cands) == 0 {
		return err
	}
	due, err := s.askDue(ctx, cands, now)
	if err != nil {
		return err
	}
	var targets []sensorlink.IPPTarget
	var rows []askRow
	for _, r := range due {
		if len(targets) >= room {
			break
		}
		if slices.ContainsFunc(targets, func(t sensorlink.IPPTarget) bool { return t.IP == r.ip.String() }) {
			continue // two devices at one address: this one waits for a later round
		}
		d, err := s.askInv.AskPolicy(ctx, r.id, "ipp")
		if err != nil {
			return err
		}
		reason := d.Reason
		if d.Allowed && (d.MAC != r.mac || d.IP != r.ip) {
			reason = "moved"
		}
		if !d.Allowed || reason == "moved" {
			s.refusedAsk(ctx, r, reason)
			continue
		}
		targets = append(targets, sensorlink.IPPTarget{IP: r.ip.String(), MAC: r.mac, Learn: r.mac == ""})
		rows = append(rows, r)
	}
	if len(targets) == 0 {
		return nil
	}
	return s.ippJob(ctx, targets, rows)
}

// askDue is the candidates whose question is due now, never asked first, then the oldest question: not within a day of the last one,
// not backing off after a failure, not within askRefresh of an answer.
func (s *Service) askDue(ctx context.Context, cands []AskCandidate, now time.Time) ([]askRow, error) {
	state := map[string]askRow{}
	q, err := s.db.Reader().QueryContext(ctx, `SELECT asset_id, failures, last_at, outcome, next_at, answered_at, firmware, refused FROM sa_ask WHERE reader = 'ipp'`)
	if err != nil {
		return nil, fmt.Errorf("sensoractive: read the printer reads: %w", err)
	}
	for q.Next() {
		var r askRow
		if err := q.Scan(&r.id, &r.failures, &r.lastAt, &r.outcome, &r.nextAt, &r.answered, &r.firmware, &r.refused); err != nil {
			_ = q.Close()
			return nil, fmt.Errorf("sensoractive: read the printer reads: %w", err)
		}
		r.asked = true
		state[r.id] = r
	}
	if err := errors.Join(q.Err(), q.Close()); err != nil {
		return nil, fmt.Errorf("sensoractive: read the printer reads: %w", err)
	}
	ts, day, refresh := store.FormatTS(now), store.FormatTS(now.Add(-askDayFloor)), store.FormatTS(now.Add(-askRefresh))
	var out []askRow
	for _, c := range cands {
		r := state[c.ID]
		r.id, r.mac, r.ip = c.ID, c.MAC, c.IP
		switch {
		case !r.lastAt.Valid:
		case r.nextAt.Valid && r.nextAt.String > ts: // backing off after a failure
			continue
		case r.lastAt.String > day:
			continue
		case answeredOutcome(r.outcome.String) && r.lastAt.String > refresh:
			continue
		}
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b askRow) int {
		if a.lastAt.Valid != b.lastAt.Valid {
			if !a.lastAt.Valid {
				return -1
			}
			return 1
		}
		return strings.Compare(a.lastAt.String, b.lastAt.String)
	})
	return out, nil
}

// answeredOutcome says the printer answered the question (with a firmware version or without one).
func answeredOutcome(o string) bool {
	return o == sensorlink.IPPOK || o == sensorlink.IPPNoFirmware || o == sensorlink.IPPAmbiguous
}

// refusedAsk keeps the inventory's refusal on the device's row (a row is made for it), counted once per change: the log says when the
// reason a device is not asked changes, never once a minute.
func (s *Service) refusedAsk(ctx context.Context, r askRow, reason string) {
	if reason == "" || r.refused.String == reason {
		return
	}
	reason = clipRunes(strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || c == '_' {
			return c
		}
		return '_'
	}, reason), 24)
	err := s.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO sa_ask (asset_id, reader, refused) VALUES (?1, 'ipp', ?2)
			ON CONFLICT (asset_id) DO UPDATE SET refused = excluded.refused`, r.id, reason)
		return err
	})
	if err != nil {
		s.log.WarnContext(ctx, "sensoractive: a printer's refusal was not kept", "device", r.id, "error", err)
		return
	}
	s.log.InfoContext(ctx, "sensoractive: a printer's firmware is not read", "device", r.id, "reason", reason)
}

// askWait is how long a device waits after its fails-th failure in a row: a day, a week from the third.
func askWait(fails int) time.Duration {
	if fails >= askMaxFails {
		return askPause
	}
	return askBackoff
}

// ippJob writes one probe row a target, sends the job and keeps what came back. As upnpJob: the device's day, its back-off and the
// hour's count are used up when the job is handed to the worker (in the transaction of the probe rows each device is marked asked now
// with a provisional failure); only a job no worker could take (ErrIPPUnavailable) sent nothing, and then each device's state is put
// back. After the job each target is kept on its own: an answer core refuses, a write that fails or an observation the inventory
// rejects for one printer is logged, and the others are still kept.
func (s *Service) ippJob(ctx context.Context, targets []sensorlink.IPPTarget, rows []askRow) error {
	wctx := store.Detach(ctx)
	ids := make([]int64, len(targets))
	start := s.clock().UTC()
	if err := s.db.Write(ctx, func(tx *sql.Tx) error {
		for i, t := range targets {
			res, err := tx.ExecContext(ctx, `INSERT INTO sa_probe (time, run_id, shape, rate, hosts, flags, targets, result) VALUES (?, NULL, 'ipp', 1, 1, 'POST ipp port 631', ?, 'started')`,
				store.FormatTS(start), t.IP)
			if err != nil {
				return err
			}
			if ids[i], err = res.LastInsertId(); err != nil {
				return err
			}
			r := rows[i]
			if _, err := tx.ExecContext(ctx, `INSERT INTO sa_ask (asset_id, reader, last_at, outcome, failures, next_at, refused) VALUES (?1, 'ipp', ?2, 'error', ?3, ?4, NULL)
				ON CONFLICT (asset_id) DO UPDATE SET last_at = excluded.last_at, outcome = excluded.outcome, failures = excluded.failures, next_at = excluded.next_at, refused = NULL`,
				r.id, store.FormatTS(start), r.failures+1, store.FormatTS(start.Add(askWait(r.failures+1)))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("sensoractive: probe log: %w", err)
	}
	jctx, cancel := context.WithTimeout(ctx, askJobBudget+30*time.Second)
	defer cancel()
	answers, err := s.ipp.RunIPP(jctx, sensorlink.IPPJob{Targets: targets})
	if errors.Is(err, ErrIPPUnavailable) { // never handed to a worker: nothing was sent
		for _, id := range ids {
			s.finishProbe(wctx, id, "not sent: "+err.Error())
		}
		return s.db.Write(wctx, func(tx *sql.Tx) error {
			for _, r := range rows {
				if !r.asked {
					if _, err := tx.ExecContext(wctx, `DELETE FROM sa_ask WHERE asset_id = ?`, r.id); err != nil {
						return err
					}
					continue
				}
				if _, err := tx.ExecContext(wctx, `UPDATE sa_ask SET last_at = ?2, outcome = ?3, failures = ?4, next_at = ?5, refused = ?6 WHERE asset_id = ?1`,
					r.id, r.lastAt, r.outcome, r.failures, r.nextAt, r.refused); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err != nil { // handed over: the requests may have gone out
		s.log.WarnContext(ctx, "sensoractive: a printer read ended without a result core took; its printers count as asked", "error", err)
		answers = nil
	}
	now := s.clock().UTC()
	var words []string
	for i, t := range targets {
		r := rows[i]
		a := sensorlink.IPPAnswer{Target: t.IP, Outcome: sensorlink.IPPError}
		note := "error: the job ended before this printer's answer"
		if err != nil {
			note = "error: " + err.Error()
		}
		if j := slices.IndexFunc(answers, func(a sensorlink.IPPAnswer) bool { return a.Target == t.IP }); j >= 0 {
			a = CheckIPPAnswer(answers[j])
			note = a.Outcome
			if a.TLS {
				note += " (ipps)"
			}
		}
		if t.Learn && answeredOutcome(a.Outcome) {
			// a device added by hand: the card its address answered from becomes its own, else nothing of the answer is kept
			if a.MAC == "" {
				a = sensorlink.IPPAnswer{Target: t.IP, Outcome: sensorlink.IPPError}
			} else if err := s.askInv.LearnCard(wctx, r.id, r.ip, a.MAC); err != nil {
				s.log.WarnContext(wctx, "sensoractive: the card a printer added by hand answered from was not taken; its answer is not kept", "device", r.id, "error", err)
				a = sensorlink.IPPAnswer{Target: t.IP, Outcome: sensorlink.IPPMACMoved}
			} else {
				note += " (card " + a.MAC + " learned)"
			}
		}
		s.finishProbe(wctx, ids[i], note)
		if err := s.askAnswered(wctx, r, a, now); err != nil {
			s.log.WarnContext(wctx, "sensoractive: the state of a printer read was not kept", "device", r.id, "error", err)
		}
		words = append(words, t.IP+" "+a.Outcome)
		if obs := askObservations(r.id, a); len(obs) > 0 && s.obs != nil {
			if err := s.obs.Record(wctx, obs); err != nil {
				s.log.WarnContext(wctx, "sensoractive: what a printer stated was not kept", "device", r.id, "error", err)
			}
		}
	}
	if s.audit != nil {
		detail := fmt.Sprintf("%d printers asked for their maker, model and firmware (IPP): %s", len(words), strings.Join(words, ", "))
		if err := s.db.Write(wctx, func(tx *sql.Tx) error {
			return s.auditTx(wctx, tx, "system", "inventory.ask_read", "-", detail)
		}); err != nil {
			s.log.WarnContext(wctx, "sensoractive: the audit row of a printer read was not written", "error", err)
		}
	}
	return nil
}

// askAnswered records the end of one question: an answer clears the failures and keeps when it answered and the firmware it stated; a
// failure counts and backs off a day, a week after askMaxFails in a row.
func (s *Service) askAnswered(ctx context.Context, r askRow, a sensorlink.IPPAnswer, now time.Time) error {
	ts := store.FormatTS(now)
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		var err error
		if answeredOutcome(a.Outcome) {
			_, err = tx.ExecContext(ctx, `UPDATE sa_ask SET last_at = ?2, outcome = ?3, failures = 0, next_at = NULL, answered_at = ?2, firmware = NULLIF(?4, '') WHERE asset_id = ?1`,
				r.id, ts, a.Outcome, a.Firmware)
		} else {
			fails := r.failures + 1
			_, err = tx.ExecContext(ctx, `UPDATE sa_ask SET last_at = ?2, outcome = ?3, failures = ?4, next_at = ?5 WHERE asset_id = ?1`,
				r.id, ts, a.Outcome, fails, store.FormatTS(now.Add(askWait(fails))))
		}
		return err
	})
}

// CheckIPPAnswer is core's check of one printer's answer before anything of it is kept: every value again (sensorlink.CleanIPPAnswer),
// and an ok answer whose firmware does not read as its maker's own firmware ("<maker> <model> firmware <version>", productid
// ReadOwnFirmware: the maker named, a version the generic reader understands) is no_firmware (its maker and model stay).
func CheckIPPAnswer(a sensorlink.IPPAnswer) sensorlink.IPPAnswer {
	a = sensorlink.CleanIPPAnswer(a)
	if a.Outcome == sensorlink.IPPOK {
		if _, ok := askStatement(a); !ok {
			a.Outcome, a.Firmware = sensorlink.IPPNoFirmware, ""
		}
	}
	return a
}

// askStatement is the OS text an ok answer states: "<maker> <model> firmware <version>", the version the matcher reads (without a build
// tag, sensorlink.IPPMatchVersion). With a maker it must read as that maker's own firmware; without one (the printer gave no device-id)
// the inventory reads it against the maker the device's record has, and no other.
func askStatement(a sensorlink.IPPAnswer) (string, bool) {
	v := sensorlink.IPPMatchVersion(a.Firmware)
	if v == "" {
		return "", false
	}
	head := strings.TrimSpace(strings.Join(slices.DeleteFunc([]string{a.Maker, a.Model}, func(x string) bool { return x == "" }), " "))
	if head == "" {
		return "", false
	}
	text := head + " firmware " + v
	if a.Maker != "" {
		if _, ok := productid.ReadOwnFirmware(a.Maker, text); !ok {
			return "", false
		}
	} else if _, ok := productid.ReadFirmware(text); !ok {
		return "", false
	}
	return text, true
}

// askObservations is what an answer tells the inventory: its maker, its model and the OS text of its firmware, as the device's own word
// (source ask, on the device the box asked). Only an answer with a firmware version (ok) states anything: an answer without one, or a
// failure, writes nothing. Never a kind, never a service.
func askObservations(id string, a sensorlink.IPPAnswer) []observe.Observation {
	if a.Outcome != sensorlink.IPPOK {
		return nil
	}
	text, ok := askStatement(a)
	if !ok {
		return nil
	}
	hint := observe.AssetHint{Device: id}
	var out []observe.Observation
	add := func(f observe.Field, v string) {
		if v != "" {
			out = append(out, observe.Observation{AssetHint: hint, Field: f, Value: v, Source: observe.Ask, Confidence: askStated})
		}
	}
	add(observe.Vendor, a.Maker)
	add(observe.Model, a.Model)
	add(observe.OS, text)
	return out
}

// askNext is when a device whose last question was at lastAt (next_at: the back-off's end) is read again: a day after the last
// question (askDayFloor, askRefresh), the back-off's end when later, and when the hour's limit is full, not before the oldest request
// of the hour leaves it. Zero when that cannot be promised: never asked, no read can go now (the gate, a worker not ready to send) or
// the read is already due (it goes at the next round, within a minute): never a time in the past.
func (s *Service) askNext(ctx context.Context, lastAt, nextAt sql.NullString) time.Time {
	last, err := time.Parse(time.RFC3339Nano, lastAt.String)
	if !lastAt.Valid || err != nil || !s.askGate() || !s.ipp.IPPReady() {
		return time.Time{}
	}
	now := s.clock().UTC()
	next := last.Add(max(askDayFloor, askRefresh)).UTC()
	if wait, err := time.Parse(time.RFC3339Nano, nextAt.String); nextAt.Valid && err == nil && wait.After(next) {
		next = wait.UTC()
	}
	var used int
	var oldest sql.NullString
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*), min(time) FROM sa_probe WHERE shape = 'ipp' AND time >= ? AND result NOT LIKE 'not sent%'`,
		store.FormatTS(now.Add(-time.Hour))).Scan(&used, &oldest); err == nil && used >= askPerHour {
		if o, err := time.Parse(time.RFC3339Nano, oldest.String); oldest.Valid && err == nil && o.Add(time.Hour).After(next) {
			next = o.Add(time.Hour).UTC()
		}
	}
	if !next.After(now) {
		return time.Time{}
	}
	return next
}

// AskFact is what the module says of the questions to one device (the inventory's ask row).
type AskFact struct {
	State      string // waiting, working, no_version, not_answering
	AnsweredAt time.Time
	Said       string // the firmware as it last stated it
	// NextAt is when the device is read again (askNext): a day after the last question, later while a failure backs off or the hour's
	// limit is full; zero when no time can be promised (never asked, due now, off the worker's networks, no worker ready to send).
	NextAt time.Time
}

// AskOf reads a device's printer-read state: waiting before the first question went out (never asked, or not sent because another card
// holds the address, until the third time), working when its last answer stated a firmware version, no_version when it answered without
// one or with an answer no version can be read from (askAnsweredUnreadable: a sign-in, no IPP there), not_on_link when the last
// question was not sent because the address is not on the worker's own networks, not_answering when the last question went out and
// got no answer (a timeout, a refused connection, another error), the first one too: a printer that was asked never reads "not read yet" as if it had
// not been. While a question is in flight (askInFlight) the row says what it said before the question, with no next time. Whether the
// inventory lets it be asked at all is the inventory's row (AskPolicy), not this.
func (s *Service) AskOf(ctx context.Context, id string) (AskFact, error) {
	var outcome, answered, firmware, lastAt, nextAt sql.NullString
	var fails int
	err := s.db.Reader().QueryRowContext(ctx, `SELECT outcome, answered_at, firmware, failures, last_at, next_at FROM sa_ask WHERE asset_id = ?`, id).
		Scan(&outcome, &answered, &firmware, &fails, &lastAt, &nextAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AskFact{State: "waiting"}, nil
	}
	if err != nil {
		return AskFact{}, fmt.Errorf("sensoractive: read a printer read: %w", err)
	}
	f := AskFact{Said: firmware.String}
	if answered.Valid {
		f.AnsweredAt, _ = time.Parse(time.RFC3339Nano, answered.String)
	}
	if outcome.String != sensorlink.IPPOffLink { // never sent while its address is off the worker's networks: no time to promise
		f.NextAt = s.askNext(ctx, lastAt, nextAt)
	}
	if flying, prev := s.askInFlight(ctx, id, lastAt); flying {
		// the provisional failure ippJob wrote is no outcome yet: the state of the question before it (its probe row's result; the
		// provisional write counted this question as a failure), no time to promise
		f.NextAt = time.Time{}
		f.State = askStateOf(prev, answered.Valid, max(fails-1, 0))
		return f, nil
	}
	f.State = askStateOf(sql.NullString{String: outcome.String, Valid: outcome.Valid}, answered.Valid, fails)
	return f, nil
}

// askStateOf is the state of a printer read whose last question ended with outcome (invalid: none went out yet), answered once or not,
// after fails failures in a row.
func askStateOf(outcome sql.NullString, answered bool, fails int) string {
	switch o := outcome.String; {
	case o == sensorlink.IPPOK:
		return "working"
	case o == sensorlink.IPPNoFirmware || o == sensorlink.IPPAmbiguous || askAnsweredUnreadable(o):
		return "no_version" // it answered: with no version, or an answer the box cannot read one from (a sign-in, no IPP there)
	case o == sensorlink.IPPOffLink: // never sent: the printer is not on a network of the worker's own cards
		return "not_on_link"
	case !outcome.Valid, o == sensorlink.IPPMACMoved && !answered && fails < askMaxFails: // never sent yet
		return "waiting"
	}
	return "not_answering" // it was asked and did not answer (a timeout, the connection refused, any other error)
}

// askAnsweredUnreadable says the printer answered the question with something other than an IPP answer the box reads a version from:
// it wants a sign-in, has no IPP printer at the standard path, answered another HTTP status or a redirect, or an answer that is no
// IPP, an IPP error, too big or unreadable (no_version, grey). Only no answer at all (a timeout, a refused connection, any other error)
// is not_answering.
func askAnsweredUnreadable(o string) bool {
	switch o {
	case sensorlink.IPPAuth, sensorlink.IPPNotFound, sensorlink.IPPHTTPStatus, sensorlink.IPPRedirect, sensorlink.IPPNotIPP,
		sensorlink.IPPStatus, sensorlink.IPPTooBig, sensorlink.IPPParse:
		return true
	}
	return false
}

// askInFlight says the question asked device id at lastAt is still with the worker: the probe row of that time and the device's address
// says started and the job's time is not over (a row a restart left started is not in flight once that time has passed). prev is the
// outcome of the question before it, from the device's previous probe row at that address (invalid: none went out before). A device
// whose address changed during the flight reads its provisional outcome until the answer lands (at most the job's time).
func (s *Service) askInFlight(ctx context.Context, id string, lastAt sql.NullString) (bool, sql.NullString) {
	last, err := time.Parse(time.RFC3339Nano, lastAt.String)
	if !lastAt.Valid || err != nil || s.clock().Sub(last) > askJobBudget+30*time.Second {
		return false, sql.NullString{}
	}
	a, err := s.inv.Asset(ctx, id)
	if err != nil || !a.IP.IsValid() {
		return false, sql.NullString{}
	}
	var n int
	err = s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sa_probe WHERE shape = 'ipp' AND time = ? AND targets = ? AND result = 'started'`,
		lastAt.String, a.IP.String()).Scan(&n)
	if err != nil || n == 0 {
		return false, sql.NullString{}
	}
	var prev string
	// a probe row's result is the outcome, then " (ipps)", " (card … learned)" or ": " and the error; a job no worker took is "not sent"
	err = s.db.Reader().QueryRowContext(ctx, `SELECT result FROM sa_probe WHERE shape = 'ipp' AND targets = ? AND time < ? AND result <> 'started'
		AND result NOT LIKE 'not sent%' ORDER BY time DESC LIMIT 1`, a.IP.String(), lastAt.String).Scan(&prev)
	words := strings.FieldsFunc(prev, func(r rune) bool { return r == ' ' || r == ':' })
	if err != nil || len(words) == 0 {
		return true, sql.NullString{}
	}
	return true, sql.NullString{String: words[0], Valid: true}
}

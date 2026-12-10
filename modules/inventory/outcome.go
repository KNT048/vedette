package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/knt048/vedette/core/outcome"
	"github.com/knt048/vedette/core/store"
)

// MatchOutcome is a person's write run so that it says what came of it for the findings of the devices it changed (Config.MatchOutcome,
// findings' Settle through cmd/vedette): devices are the devices the person acts on (read before the write); write runs the change
// and returns the devices it asked findings to match again (its events). Inventory never imports findings: the binary supplies it.
type MatchOutcome func(ctx context.Context, actor string, devices []string, write func(ctx context.Context) ([]string, error)) (outcome.Outcome, error)

// askedKey marks the context of a write whose outcome is asked for: announceTx and publish note there, once the transaction commits,
// the devices whose events ask findings to match them again.
type askedKey struct{}

type askedDevices struct {
	mu  sync.Mutex
	ids []string
}

// matchAsked is the device an event asks findings to match again, "" when none: a software change and inventory.match.changed always,
// a device discovered or updated when what the matcher reads of it changed (AssetEvent.Match; the findings.match reader's rule).
func matchAsked(e Event) string {
	switch e.Name {
	case EventSoftwareChanged, EventMatchChanged:
	case EventAssetDiscovered, EventAssetUpdated:
		if a, ok := e.Data.(AssetEvent); !ok || !a.Match {
			return ""
		}
	default:
		return ""
	}
	switch d := e.Data.(type) {
	case AssetEvent:
		return d.AssetID
	case MatchEvent:
		return d.AssetID
	}
	return ""
}

// noteAsked records, once tx commits, the devices events ask findings to match again in the outcome ctx asks for (withOutcome).
func (s *Service) noteAsked(ctx context.Context, tx *sql.Tx, events []Event) {
	a, ok := ctx.Value(askedKey{}).(*askedDevices)
	if !ok {
		return
	}
	var ids []string
	for _, e := range events {
		if id := matchAsked(e); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	s.db.AfterCommit(tx, func() {
		a.mu.Lock()
		a.ids = append(a.ids, ids...)
		a.mu.Unlock()
	})
}

// ownWrite is the software history a person's request wrote (withOutcome): the id ranges of inv_software_event its transactions
// added, each read inside its own transaction (write), so a sensor's or agent's rows committed meanwhile are never taken as the
// person's.
type ownWrite struct {
	mu     sync.Mutex
	ranges [][2]int64 // after [0], up to [1]
}

type ownKey struct{}

func (o *ownWrite) add(from, to int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ranges = append(o.ranges, [2]int64{from, to})
}

func (o *ownWrite) has(id int64) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, r := range o.ranges {
		if id > r[0] && id <= r[1] {
			return true
		}
	}
	return false
}

// lastSoftwareEvent is the last row of the software history as tx sees it.
func lastSoftwareEvent(ctx context.Context, tx *sql.Tx) (int64, error) {
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(id), 0) FROM inv_software_event`).Scan(&id); err != nil {
		return 0, fmt.Errorf("inventory: read software history: %w", err)
	}
	return id, nil
}

// noteOwn records, once tx commits, the software history rows tx wrote from from on, when ctx belongs to a person's request
// (withOutcome); the rows of one transaction are one block of ids (one writer).
func (s *Service) noteOwn(ctx context.Context, tx *sql.Tx, from int64) {
	own, ok := ctx.Value(ownKey{}).(*ownWrite)
	if !ok {
		return
	}
	to, err := lastSoftwareEvent(ctx, tx)
	if err != nil || to <= from {
		return
	}
	s.db.AfterCommit(tx, func() { own.add(from, to) })
}

// withOutcome runs do, a person's write, through Config.MatchOutcome: what came of it for the findings of devices (the devices the
// person acts on) and of every device its events ask findings to match. nil when no MatchOutcome is set (the outcome is absent). Its
// error is the write's, or a read before it (nothing was written): once the write is saved, MatchOutcome answers an outcome.
func (s *Service) withOutcome(ctx context.Context, actor string, devices []string, do func(ctx context.Context) error) (*outcome.Outcome, error) {
	if s.matchOutcome == nil {
		return nil, do(ctx)
	}
	ctx = context.WithValue(ctx, ownKey{}, &ownWrite{})
	o, err := s.matchOutcome(ctx, actor, devices, func(ctx context.Context) ([]string, error) {
		a := &askedDevices{}
		if err := do(context.WithValue(ctx, askedKey{}, a)); err != nil {
			return nil, err
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		return slices.Clone(a.ids), nil
	})
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// boxDevice is the id of the box's own device.
func (s *Service) boxDevice(ctx context.Context) (string, error) {
	var id string
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE is_box = 1`).Scan(&id); err != nil {
		return "", fmt.Errorf("inventory: find the box: %w", err)
	}
	return id, nil
}

// OthersChangedSoftware says whether the software history of devices has a change since a time that is not actor's request: a
// sensor's, an agent's, another person's; the outcome of actor's write then covers more than it (findings' OthersChanged). Inside the
// request (withOutcome) its own rows are known by the id ranges its transactions wrote, whoever the rows name (the lines a write
// settles carry no actor); read later, a row is actor's when actor wrote a row at the same instant (a write stamps its rows with one
// time). Only the software history counts: a sensor's change of a device's OS or model during the request is not told.
func (s *Service) OthersChangedSoftware(ctx context.Context, devices []string, since time.Time, actor string) (bool, error) {
	if len(devices) == 0 {
		return false, nil
	}
	ids, err := json.Marshal(devices)
	if err != nil {
		return false, fmt.Errorf("inventory: devices: %w", err)
	}
	if own, ok := ctx.Value(ownKey{}).(*ownWrite); ok {
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT id FROM inv_software_event WHERE asset_id IN (SELECT value FROM json_each(?)) AND ts >= ?`,
			string(ids), store.FormatTS(since))
		if err != nil {
			return false, fmt.Errorf("inventory: read software history: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return false, fmt.Errorf("inventory: read software history: %w", err)
			}
			if !own.has(id) {
				return true, nil
			}
		}
		return false, rows.Err()
	}
	var n int
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM inv_software_event WHERE asset_id IN (SELECT value FROM json_each(?1)) AND ts >= ?2
		AND ifnull(actor, '') <> ?3 AND ts NOT IN (SELECT ts FROM inv_software_event WHERE asset_id IN (SELECT value FROM json_each(?1))
			AND ts >= ?2 AND actor = ?3)`, string(ids), store.FormatTS(since), actor).Scan(&n); err != nil {
		return false, fmt.Errorf("inventory: read software history: %w", err)
	}
	return n > 0, nil
}

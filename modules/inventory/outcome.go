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

// ownWrite is the software history a person's write added (withOutcome): its rows are the write's own, not someone else's change.
type ownWrite struct{ from, to int64 } // inv_software_event ids: after from, up to to

type ownKey struct{}

func (s *Service) lastSoftwareEvent(ctx context.Context) (int64, error) {
	var id int64
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT coalesce(max(id), 0) FROM inv_software_event`).Scan(&id); err != nil {
		return 0, fmt.Errorf("inventory: read software history: %w", err)
	}
	return id, nil
}

// withOutcome runs do, a person's write, through Config.MatchOutcome: what came of it for the findings of devices (the devices the
// person acts on) and of every device its events ask findings to match. nil when no MatchOutcome is set (the outcome is absent). Its
// error is the write's, or a read before it (nothing was written): once the write is saved, MatchOutcome answers an outcome.
func (s *Service) withOutcome(ctx context.Context, actor string, devices []string, do func(ctx context.Context) error) (*outcome.Outcome, error) {
	if s.matchOutcome == nil {
		return nil, do(ctx)
	}
	own := &ownWrite{}
	ctx = context.WithValue(ctx, ownKey{}, own)
	o, err := s.matchOutcome(ctx, actor, devices, func(ctx context.Context) ([]string, error) {
		var err error
		if own.from, err = s.lastSoftwareEvent(ctx); err != nil {
			return nil, err
		}
		a := &askedDevices{}
		if err := do(context.WithValue(ctx, askedKey{}, a)); err != nil {
			return nil, err
		}
		// the write is saved: a failed read here only leaves its own rows unknown (read as the person's by their time)
		if own.to, err = s.lastSoftwareEvent(ctx); err != nil {
			own.to = 0
			s.log.WarnContext(ctx, "inventory: reading the software history after a person's change failed", "error", err)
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

// OthersChangedSoftware says whether the software history of devices has a change since a time that is not actor's (a sensor's, an
// agent's, another person's): the outcome of actor's write then covers more than it (findings' OthersChanged). Inside the write's
// outcome (withOutcome) the write's own rows are known by their ids; read later, a row is actor's when actor wrote a row at the same
// instant (a write stamps its rows with one time, the lines it settles too).
func (s *Service) OthersChangedSoftware(ctx context.Context, devices []string, since time.Time, actor string) (bool, error) {
	if len(devices) == 0 {
		return false, nil
	}
	ids, err := json.Marshal(devices)
	if err != nil {
		return false, fmt.Errorf("inventory: devices: %w", err)
	}
	q := `SELECT count(*) FROM inv_software_event WHERE asset_id IN (SELECT value FROM json_each(?1)) AND ts >= ?2
		AND ifnull(actor, '') <> ?3 AND ts NOT IN (SELECT ts FROM inv_software_event WHERE asset_id IN (SELECT value FROM json_each(?1))
			AND ts >= ?2 AND actor = ?3)`
	args := []any{string(ids), store.FormatTS(since), actor}
	if own, ok := ctx.Value(ownKey{}).(*ownWrite); ok && own.to > 0 {
		q = `SELECT count(*) FROM inv_software_event WHERE asset_id IN (SELECT value FROM json_each(?1)) AND ts >= ?2 AND NOT (id > ?3 AND id <= ?4)`
		args = []any{string(ids), store.FormatTS(since), own.from, own.to}
	}
	var n int
	if err := s.db.Reader().QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		return false, fmt.Errorf("inventory: read software history: %w", err)
	}
	return n > 0, nil
}

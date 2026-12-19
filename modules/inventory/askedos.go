package inventory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// askSpan is how long before a device's newest answer to the box's question (source ask, INV-69) an older one still counts: of the
// firmware versions the device stated within it, the lowest is the one matching reads. A printer is asked at most once a day and again a
// week later, so two reads are inside it; a real upgrade counts once the older version has not been stated for askSpan.
const askSpan = 15 * 24 * time.Hour

// readAsked reads the firmware a device stated in answer to the box's question (INV-70): the "os" observations of source ask, each read
// as the firmware of the device's own maker and model (productid DeriveStatement: never a row of network-os.json, never another model),
// and for each product the lowest version stated within askSpan of the newest answer. No card check: the box asked the device at its
// own address, after checking the address is the job's card (sensor-active INV-48); the statement is still the device's own word, never
// verified (findings reads it as stated). A forged higher version closes nothing while the real one was stated within askSpan; a forged
// lower version opens findings, the side Vedette errs on.
func readAsked(ctx context.Context, q querier, id string) ([]announced, error) {
	maker, model, err := makerModel(ctx, q, id)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT value, seen_at FROM inv_observation WHERE asset_id = ? AND field = 'os' AND source = 'ask'
		ORDER BY ifnull(first_seen, seen_at), id`, id)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the asked OS: %w", err)
	}
	var list []announced
	newest := ""
	for rows.Next() {
		var a announced
		if err := rows.Scan(&a.value, &a.seenAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the asked OS: %w", err)
		}
		st, ok := productid.DeriveStatement(maker, model, a.value)
		if !ok {
			continue
		}
		a.st = st
		list = append(list, a)
		newest = max(newest, a.seenAt)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the asked OS: %w", err)
	}
	if newest == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, newest)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the asked OS: %w", err)
	}
	from := store.FormatTS(t.Add(-askSpan))
	lowest := map[string]announced{}
	for _, a := range list {
		if a.seenAt >= from {
			lowerOf(lowest, a)
		}
	}
	out := make([]announced, 0, len(lowest))
	for _, g := range slices.Sorted(maps.Keys(lowest)) {
		out = append(out, lowest[g])
	}
	return out, nil
}

// askedOS is readAsked as the matcher reads it (MatchDevice.AskedOS).
func askedOS(ctx context.Context, q querier, id string) ([]AnnouncedOS, error) {
	list, err := readAsked(ctx, q, id)
	if err != nil {
		return nil, err
	}
	var out []AnnouncedOS
	for _, a := range list {
		out = append(out, AnnouncedOS{OS: a.value, At: a.seenAt})
	}
	return out, nil
}

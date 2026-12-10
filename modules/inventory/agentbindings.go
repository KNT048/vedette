package inventory

import (
	"context"
	"errors"
	"fmt"
)

// AgentBindings implements observe.AgentDevices: every agent bound to a device (inv_asset.agent_key, unique) with the device's id, in
// one read of the partial index on agent_key. agent-intake reads it once per agents list to say which device each node reads, instead
// of one AgentDevice call per device. Read only.
func (s *Service) AgentBindings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT agent_key, id FROM inv_asset WHERE agent_key IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("inventory: read agent bindings: %w", err)
	}
	out := map[string]string{}
	for rows.Next() {
		var key, id string
		if err := rows.Scan(&key, &id); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read agent bindings: %w", err)
		}
		out[key] = id
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read agent bindings: %w", err)
	}
	return out, nil
}

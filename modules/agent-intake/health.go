package agentintake

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/orgtime"
)

const (
	// serverLate is how long past its usual interval a server's agent is silent before it is told.
	serverLate = time.Hour
	// computerQuiet is how long a computer (or a device of unknown kind) is silent before it is told: a laptop sleeps for days.
	computerQuiet = 14 * 24 * time.Hour
	// healthWarmup is the longest the box has to be up before a silence counts: a box that was off has heard no agent.
	healthWarmup = 4 * time.Hour
)

// serverDevices is the inventory's answer to "which devices are servers" (ids and addresses); without it every agent counts as a
// computer.
type serverDevices interface {
	ServerDevices(ctx context.Context) (map[string]bool, error)
}

// HealthChecks returns the module's checks for the system log.
func (s *Service) HealthChecks() []health.Check {
	return []health.Check{
		{Name: ModuleID + "/agents", Area: health.AreaAgents, Module: ModuleID, Codes: []health.Code{"agent.quiet"}, Run: s.checkAgents, Ended: s.agentEnded},
		{Name: ModuleID + "/wazuh", Area: health.AreaAgents, Module: ModuleID, Codes: []health.Code{"wazuh.down", "wazuh.refused"}, Run: s.checkWazuhDown},
	}
}

// quietAgent is one agent as the check judges it.
type quietAgent struct {
	id, name, device string
	server           bool
	last             time.Time
	rhythm           time.Duration
}

func (s *Service) checkAgents(ctx context.Context) ([]health.Problem, bool, error) {
	nodes, err := s.Nodes(ctx)
	if err != nil {
		return nil, false, err
	}
	var servers map[string]bool
	if sd, ok := s.cfg.Approver.(serverDevices); ok {
		if servers, err = sd.ServerDevices(ctx); err != nil {
			return nil, false, err
		}
	}
	var agents []quietAgent
	for _, n := range nodes {
		if n.State == StateQuiet {
			agents = append(agents, quietAgent{id: "node:" + n.ID, name: n.Host, device: n.DeviceID, server: servers[n.DeviceID], last: n.LastSeen, rhythm: n.Rhythm})
		}
	}
	now := s.now()
	wazuh, down, err := s.wazuhAgents(ctx, servers)
	if err != nil {
		return nil, false, err
	}
	var out []health.Problem
	for _, a := range wazuh {
		switch {
		case down: // the server is the problem (wazuh.down): nothing says what its agents do
			out = append(out, health.Problem{Code: "agent.quiet", ObjectID: a.id, Unknown: true})
		case now.Sub(a.last) > quietCalls*a.rhythm:
			agents = append(agents, a)
		}
	}
	up := now.Sub(s.started)
	for _, a := range agents {
		need, level := computerQuiet, health.Low
		if a.server {
			need, level = max(quietCalls*a.rhythm, a.rhythm+serverLate), health.High
		}
		if now.Sub(a.last) <= need {
			continue
		}
		if up < min(need, healthWarmup) {
			out = append(out, health.Problem{Code: "agent.quiet", ObjectID: a.id, Unknown: true})
			continue
		}
		p := health.Problem{Code: "agent.quiet", ObjectID: a.id, Object: a.name, Level: level, Link: "/devices/setup",
			Detail: "Nothing since " + orgtime.StampZone(a.last, orgtime.At(ctx, s.cfg.Zone)) + "."}
		if a.device != "" {
			p.Devices = []health.Device{{ID: a.device, Name: a.name}}
		}
		out = append(out, p)
	}
	return out, true, nil
}

// wazuhAgents are the agents the saved Wazuh connection delivered, and whether that server cannot be read now.
func (s *Service) wazuhAgents(ctx context.Context, servers map[string]bool) ([]quietAgent, bool, error) {
	w, err := s.loadWazuh(ctx, s.db.Reader())
	if err != nil || w == nil {
		return nil, false, err
	}
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT agent_id, ip, seen_at FROM intake_wazuh_agent WHERE generation = ? ORDER BY agent_id`, w.generation)
	if err != nil {
		return nil, false, fmt.Errorf("agentintake: read wazuh agents: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []quietAgent
	for rows.Next() {
		var id, ip, seen string
		if err := rows.Scan(&id, &ip, &seen); err != nil {
			return nil, false, fmt.Errorf("agentintake: read wazuh agents: %w", err)
		}
		last, err := time.Parse(time.RFC3339Nano, seen)
		if err != nil {
			return nil, false, fmt.Errorf("agentintake: read wazuh agents: %w", err)
		}
		out = append(out, quietAgent{id: "wazuh:" + id, name: "Wazuh agent " + id + " (" + ip + ")", server: servers[ip], last: last, rhythm: time.Duration(w.IntervalMinutes) * time.Minute})
	}
	return out, w.Status == "error", rows.Err()
}

// agentEnded tells an agent that reports again from a record that was removed or replaced.
func (s *Service) agentEnded(ctx context.Context, _ health.Code, id string) (health.EndReason, error) {
	if node, ok := strings.CutPrefix(id, "node:"); ok {
		nodes, err := s.Nodes(ctx)
		if err != nil {
			return "", err
		}
		for _, n := range nodes {
			if n.ID == node {
				if n.State == StateReplaced {
					return health.EndReplaced, nil
				}
				return health.EndRecovered, nil
			}
		}
		return health.EndRemoved, nil
	}
	agent, _ := strings.CutPrefix(id, "wazuh:")
	var found int
	err := s.db.Reader().QueryRowContext(ctx, `SELECT 1 FROM intake_wazuh_agent WHERE agent_id = ?`, agent).Scan(&found)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return health.EndRemoved, nil
	case err != nil:
		return "", fmt.Errorf("agentintake: read wazuh agent: %w", err)
	}
	return health.EndRecovered, nil
}

// checkWazuhDown reports a Wazuh server whose last pull failed. A password that cannot be opened is secret.lost's to tell.
func (s *Service) checkWazuhDown(ctx context.Context) ([]health.Problem, bool, error) {
	w, err := s.loadWazuh(ctx, s.db.Reader())
	if err != nil {
		return nil, false, err
	}
	if w == nil || w.Status != "error" {
		return nil, true, nil
	}
	if w.Error == wazuhLostMsg {
		return []health.Problem{{Code: "wazuh.down", Unknown: true}}, true, nil
	}
	name := w.URL
	if u, err := url.Parse(w.URL); err == nil && u.Host != "" {
		name = u.Host
	}
	if w.Error == wazuhRefusedMsg { // nothing to wait for: the account is wrong until a person changes it
		return []health.Problem{{Code: "wazuh.refused", Object: name, Link: "/devices/setup"}}, true, nil
	}
	return []health.Problem{{Code: "wazuh.down", Object: name, Detail: w.Error, Link: "/devices/setup"}}, true, nil
}

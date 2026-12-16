package agentintake

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
)

const (
	// replaceSilence is the least a node must have been silent to be taken for dead (a node told to call rarely waits three of its
	// calls instead, tryReplaceDead); replaceCooldown is how long a node that replaced another, or was replaced by it, is left alone.
	replaceSilence  = 24 * time.Hour
	replaceCooldown = 7 * 24 * time.Hour
	auditReplaced   = "inventory.agent_replaced"
)

// runSinceSQL is the run_since a call leaves (SQL, inside the UPDATE that records the call, ?1 = now): the run of calls goes on while the
// gap since the last call is at most three of the node's own call intervals, and starts again at this call after a longer one (a box
// that was down, a machine that was off). Computed from the row as it is when written.
const runSinceSQL = `CASE WHEN run_since IS NULL OR (julianday(?1) - julianday(ifnull(last_call_at, last_seen))) * 86400 > 3 * max(call_every_s, ifnull(call_gap_s, 0))
	THEN ?1 ELSE run_since END`

// replaceDeadAgent runs when node n delivered a result with an interfaces answer, bound to (ip, mac): a machine that enrolled again
// under another token has two nodes, the old one dead and still holding the device (the inventory binds a device to the first node
// that read it and releases it only when that node is deleted, a day-90 prune away). The device is bound to n in the inventory and
// then the dead node is deleted, in that order, so the device is never left bound to a node that is gone.
//
// A node m is the dead agent of n's machine when all hold:
//   - the same host_identifier and platform, and the same bound_mac, a burned-in card (locally administered bit clear). The card is the
//     node's own claim; only the TCP address of its reports is verified, so m must also be bound to n's verified address ip (a token
//     holder cannot take over another machine's device by claiming its card from his own address, and the inventory moves only a
//     device at that address);
//   - n has called without a break since run_since (nodes.run_since: a break is a gap of more than three of its intervals, a box
//     downtime or a machine that was off), that is at least max(24 h, 3 x m's call interval) ago, and m has not called since run_since:
//     m was silent the whole time the box saw n calling, judged on last_call_at (last_seen is moved forward by Prune after a downtime).
//     After a downtime every node is silent and the first to call again starts a new run, so a slower live agent is never taken for dead;
//   - neither m nor n took part in a replacement in the last 7 days (replaced_at: no loop between agents that keep enrolling).
//
// Two agents that both call are both alive: nothing happens, however long they run.
//
// A failure is logged, never returned: the report it came with is more important, and the next report tries again.
func (s *Service) replaceDeadAgent(ctx context.Context, n nodeRow, ip netip.Addr, mac string) {
	if err := s.tryReplaceDead(ctx, n, ip, mac); err != nil {
		s.cfg.Log.WarnContext(ctx, "agent-intake: replacing a dead agent failed", "node", n.id, "error", err.Error())
	}
}

type deadCandidate struct {
	id       string
	lastCall time.Time
	silent   time.Duration // how long it must have been silent (max of replaceSilence and three of its call intervals)
}

func (s *Service) tryReplaceDead(ctx context.Context, n nodeRow, ip netip.Addr, mac string) error {
	rep, ok := s.cfg.Approver.(observe.AgentReplacer)
	if !ok || !ip.IsValid() || !burnedIn(mac) || n.hostID == "" || n.platform == "" {
		return nil
	}
	now := s.now()
	var runSince, replacedAt sql.NullString
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT run_since, replaced_at FROM intake_osquery_nodes WHERE id = ?`, n.id).Scan(&runSince, &replacedAt); err != nil {
		return fmt.Errorf("agentintake: read the node's run: %w", err)
	}
	run, _ := time.Parse(time.RFC3339Nano, runSince.String)
	if !runSince.Valid || run.IsZero() || recent(replacedAt, now) {
		return nil
	}
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id, last_call_at, call_every_s, replaced_at FROM intake_osquery_nodes
		WHERE id <> ?1 AND host_identifier = ?2 AND platform = ?3 AND lower(bound_mac) = ?4 AND bound_ip = ?5 AND last_call_at IS NOT NULL ORDER BY enrolled_at`,
		n.id, n.hostID, n.platform, strings.ToLower(mac), ip.String())
	if err != nil {
		return fmt.Errorf("agentintake: read the nodes of the machine: %w", err)
	}
	var dead []deadCandidate
	for rows.Next() {
		var c deadCandidate
		var call string
		var every int64
		var done sql.NullString
		if err := rows.Scan(&c.id, &call, &every, &done); err != nil {
			_ = rows.Close()
			return fmt.Errorf("agentintake: read a node of the machine: %w", err)
		}
		c.lastCall, _ = time.Parse(time.RFC3339Nano, call)
		c.silent = max(replaceSilence, 3*time.Duration(every)*time.Second)
		if !c.lastCall.IsZero() && !recent(done, now) && c.lastCall.Before(run) && now.Sub(run) >= c.silent {
			dead = append(dead, c)
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return fmt.Errorf("agentintake: read the nodes of the machine: %w", err)
	}
	for _, m := range dead {
		moved, err := rep.ReplaceAgent(store.Detach(ctx), nodeAgent(m.id), nodeAgent(n.id), ip)
		if err != nil {
			return err
		}
		if !moved { // no device reads that node, or the device of n is another row: nothing of the old node is left to take over
			continue
		}
		return s.deleteReplaced(ctx, rep, n, m, ip)
	}
	return nil
}

// recent says the time in v (a stored timestamp, NULL when none) is within replaceCooldown of now.
func recent(v sql.NullString, now time.Time) bool {
	t, err := time.Parse(time.RFC3339Nano, v.String)
	return v.Valid && err == nil && now.Sub(t) < replaceCooldown
}

// deleteReplaced deletes the dead node m, whose device now reads n, marks n as having replaced one and writes the audit line, in one
// transaction. A node that called since it was read (not silent any more) is kept, and its device is given back to it.
func (s *Service) deleteReplaced(ctx context.Context, rep observe.AgentReplacer, n nodeRow, m deadCandidate, ip netip.Addr) error {
	now := s.now()
	deleted := false
	err := s.db.Write(ctx, func(tx *sql.Tx) error {
		var token string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM intake_agent_tokens WHERE id = ?`, n.tokenID).Scan(&token); err != nil {
			return fmt.Errorf("agentintake: read the token: %w", err)
		}
		r, err := tx.ExecContext(ctx, `DELETE FROM intake_osquery_nodes WHERE id = ? AND last_call_at <= ?`, m.id, store.FormatTS(now.Add(-m.silent)))
		if err != nil {
			return fmt.Errorf("agentintake: delete the replaced node: %w", err)
		}
		if c, _ := r.RowsAffected(); c == 0 {
			return nil
		}
		deleted = true
		if _, err := tx.ExecContext(ctx, `UPDATE intake_osquery_nodes SET replaced_at = ? WHERE id = ?`, store.FormatTS(now), n.id); err != nil {
			return fmt.Errorf("agentintake: mark the replacement: %w", err)
		}
		return s.auditTx(ctx, tx, systemActor, auditReplaced, n.hostID,
			fmt.Sprintf("%s enrolled again with token %q; its earlier agent, silent for %s, was replaced.", n.hostID, token, silentFor(now.Sub(m.lastCall))))
	})
	if err != nil || deleted {
		if err != nil { // the device already reads n and m is still listed; the next report tries the deletion again
			return err
		}
		return nil
	}
	// m called between the rebind and the delete: it is alive and must not lose its device.
	if _, err := rep.ReplaceAgent(store.Detach(ctx), nodeAgent(n.id), nodeAgent(m.id), ip); err != nil {
		return fmt.Errorf("agentintake: give the device back: %w", err)
	}
	return nil
}

// burnedIn says mac is a card's own address: six hex pairs with the locally administered bit clear (a private address is one a device
// picks for itself, so it names no machine).
func burnedIn(mac string) bool {
	if len(mac) != 17 {
		return false
	}
	first, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && first&0x02 == 0
}

// silentFor says how long a replaced agent was silent, in whole days (at least one: the rule needs 24 hours), so the audit line needs
// no time zone.
func silentFor(d time.Duration) string {
	days := int(d / (24 * time.Hour))
	if days <= 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", days)
}

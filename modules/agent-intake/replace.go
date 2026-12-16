package agentintake

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
)

const (
	// replaceSilence is the least a node must have been silent to be taken for dead (a node told to call rarely waits three of its
	// calls instead, replaceDead); replaceCooldown is how long after a replacement on a host name no other one is made there.
	replaceSilence  = 24 * time.Hour
	replaceCooldown = 7 * 24 * time.Hour
	auditReplaced   = "inventory.agent_replaced"
)

// replaceDeadAgent runs when node n delivered a result with an interfaces answer, bound to (ip, mac): a machine that enrolled again
// under another token has two nodes, the old one dead and still holding the device (the inventory binds a device to the first node
// that read it and releases it only when that node is deleted, a day-90 prune away). The dead node is deleted and its device is bound
// to n in the inventory, in that order, so the device is never left bound to a node that is gone.
//
// A node m is the dead agent of n's machine when all hold: the same host_identifier and platform; the same bound_mac, a burned-in card
// (the card and the TCP address of the node's own reports, so it cannot be claimed from another address; a locally administered card
// is a private address that any machine may pick); m's last real call (last_call_at: last_seen is shifted forward by Prune after a
// box downtime) is at least max(24 h, 3 of its call intervals) ago; n's call before this one came at least that long after m's last
// call (the box was running while m kept silent: a box that was down for days has every node silent, and the first to call again must
// not delete the others); and no replacement was made on this host name in the last 7 days (two agents that keep enrolling cannot
// replace each other in a loop). Two live agents of one machine (a clone, two tokens) both call, so neither is ever dead.
//
// A failure is logged, never returned: the report it came with is more important, and the next report tries again.
func (s *Service) replaceDeadAgent(ctx context.Context, n nodeRow, ip netip.Addr, mac string) {
	if err := s.tryReplaceDead(ctx, n, ip, mac); err != nil {
		s.cfg.Log.WarnContext(ctx, "agent-intake: replacing a dead agent failed", "node", n.id, "error", err.Error())
	}
}

type deadCandidate struct {
	id, token string
	lastCall  time.Time
	every     time.Duration
	silent    time.Duration // how long it must have been silent (max of replaceSilence and three of its call intervals)
}

func (s *Service) tryReplaceDead(ctx context.Context, n nodeRow, ip netip.Addr, mac string) error {
	rep, ok := s.cfg.Approver.(observe.AgentReplacer)
	if !ok || !ip.IsValid() || !burnedIn(mac) || n.hostID == "" || n.platform == "" {
		return nil
	}
	now := s.now()
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id, token_id, ifnull(last_call_at, last_seen), call_every_s FROM intake_osquery_nodes
		WHERE id <> ?1 AND host_identifier = ?2 AND platform = ?3 AND lower(bound_mac) = ?4 ORDER BY enrolled_at`, n.id, n.hostID, n.platform, strings.ToLower(mac))
	if err != nil {
		return fmt.Errorf("agentintake: read the nodes of the machine: %w", err)
	}
	var dead []deadCandidate
	for rows.Next() {
		var c deadCandidate
		var call string
		var every int64
		if err := rows.Scan(&c.id, &c.token, &call, &every); err != nil {
			_ = rows.Close()
			return fmt.Errorf("agentintake: read a node of the machine: %w", err)
		}
		c.lastCall, _ = time.Parse(time.RFC3339Nano, call)
		c.every = time.Duration(every) * time.Second
		if c.lastCall.IsZero() {
			continue
		}
		c.silent = max(replaceSilence, 3*c.every)
		if now.Sub(c.lastCall) >= c.silent && n.lastCall.Sub(c.lastCall) >= c.silent {
			dead = append(dead, c)
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return fmt.Errorf("agentintake: read the nodes of the machine: %w", err)
	}
	if len(dead) == 0 {
		return nil
	}
	recent, err := audit.Find(ctx, s.db.Reader(), []string{auditReplaced}, n.hostID, store.FormatTS(now.Add(-replaceCooldown)), store.FormatTS(now), 1)
	if err != nil || len(recent) > 0 {
		return err
	}
	for _, m := range dead {
		moved, err := rep.ReplaceAgent(store.Detach(ctx), nodeAgent(m.id), nodeAgent(n.id))
		if err != nil {
			return err
		}
		if !moved { // no device reads that node, or the device of n is another row: nothing of the old node is left to take over
			continue
		}
		return s.deleteReplaced(ctx, n, m)
	}
	return nil
}

// deleteReplaced deletes the dead node m, whose device now reads n, and writes the audit line, in one transaction. A node that called
// since it was read (not silent any more) is kept.
func (s *Service) deleteReplaced(ctx context.Context, n nodeRow, m deadCandidate) error {
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		var token string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM intake_agent_tokens WHERE id = ?`, n.tokenID).Scan(&token); err != nil {
			return fmt.Errorf("agentintake: read the token: %w", err)
		}
		r, err := tx.ExecContext(ctx, `DELETE FROM intake_osquery_nodes WHERE id = ? AND ifnull(last_call_at, last_seen) <= ?`, m.id, store.FormatTS(s.now().Add(-m.silent)))
		if err != nil {
			return fmt.Errorf("agentintake: delete the replaced node: %w", err)
		}
		if c, _ := r.RowsAffected(); c == 0 {
			return nil
		}
		return s.auditTx(ctx, tx, systemActor, auditReplaced, n.hostID,
			fmt.Sprintf("%s enrolled again with token %q; its earlier agent, silent since %s, was replaced.", n.hostID, token, m.lastCall.UTC().Format("2006-01-02 15:04 UTC")))
	})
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

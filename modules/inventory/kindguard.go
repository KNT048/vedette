package inventory

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/knt048/vedette/content/devicetypes"
)

// The kind guard: two rows that state different kinds of device are two machines, whatever name or model they share. Only a kind
// somebody stated counts: a person's (manual, declared), an agent's or SNMP's. A kind a scan or the passive sensor guessed never
// blocks (a phone-like guess on a firewall a person named). It applies to the signals that read names and models (the name and model
// suggestions, the same-OS and added-address suggestions, and the join rule sameMachine), never to a MAC, an agent, a chassis or LLDP
// join: a card or an agent is stronger than any kind.

// statedKindSources are the sources whose kind is stated, not guessed.
const statedKindSources = `('manual', 'declared', 'agent', 'snmp')`

// kindGroups maps a device type to the group two rows must share to be one machine: a NAS is a "server" to its agent and "storage" to
// SNMP, and firewalls, routers and access points are one family of gear; every other category stands alone.
var kindGroups = func() map[string]string {
	merged := map[string]string{"server": "computer", "storage": "computer", "security": "network", "wireless": "network"}
	out := map[string]string{}
	for _, t := range devicetypes.Types() {
		g := t.Category
		if m, ok := merged[g]; ok {
			g = m
		}
		if t.ID != devicetypes.Unknown {
			out[t.ID] = g
		}
	}
	return out
}()

// kindGroupOf is the group of a stated kind; "" for an empty, unknown or invalid one (no kind stated).
func kindGroupOf(kind string) string { return kindGroups[strings.ToLower(strings.TrimSpace(kind))] }

// statedKindGroup is the group of the kind a row states: the winning one among the stated sources. "" when none does.
func statedKindGroup(list []obs) string {
	var kinds []obs
	for _, o := range list {
		if o.field == "kind" && statedKind(o.source) {
			kinds = append(kinds, o)
		}
	}
	if w, ok := winners(kinds)["kind"]; ok {
		return kindGroupOf(w.value)
	}
	return ""
}

func statedKind(source string) bool {
	switch source {
	case "manual", "declared", "agent", "snmp":
		return true
	}
	return false
}

// statedKindOf reads the stated kind group of one row.
func statedKindOf(ctx context.Context, q querier, id string) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, field, value, source, confidence, seen_at FROM inv_observation WHERE asset_id = ? AND field = 'kind' AND source IN `+statedKindSources, id)
	if err != nil {
		return "", fmt.Errorf("inventory: read observations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var list []obs
	for rows.Next() {
		var o obs
		if err := rows.Scan(&o.id, &o.field, &o.value, &o.source, &o.confidence, &o.seenAt); err != nil {
			return "", fmt.Errorf("inventory: read observations: %w", err)
		}
		list = append(list, o)
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("inventory: read observations: %w", err)
	}
	return statedKindGroup(list), nil
}

// kindsClash reports two rows whose stated kinds are in different groups. A row that states none never clashes.
func kindsClash(a, b string) bool { return a != "" && b != "" && a != b }

// phoneName is a name only a phone or tablet carries out of the box ("iPhone", "Galaxy-S22", "Pixel-7", "android-3f2a").
var phoneName = regexp.MustCompile(`^(iphone|ipad|ipod|android|galaxy|pixel)(-.*)?$`)

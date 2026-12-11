package exposure

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// PublicIssueRow is one issue of a public target that names a CVE, as the findings read model takes it (the binary hands it to
// findings' PublicSource; this module imports no findings). Unlike ExploitedIssueView it carries every state and no list decides
// which are shown: findings applies its own exploited rule to the CVEs.
type PublicIssueRow struct {
	ID            string
	Target        PublicTargetRow
	ServiceID     string // "" when the issue is bound to no service
	Host          string
	Port          int // 0 when none
	Engine        IssueEngine
	CVEs          []string
	Title         string
	Basis         string
	Backport      bool
	QoD           *int
	Strong        bool
	CPE           string // the CPE base the matcher compared; "" when the issue does not keep it
	Product       string
	Version       string
	Fix           *IssueFix // nil when the issue does not keep it
	FixedIn       string
	State         string // IssueOpen, IssueHandled or IssueGone
	Resolution    Resolution
	ResolvedBy    string
	ResolvedAt    time.Time
	Note          string
	AcceptedUntil time.Time // 00:00 UTC of the last day
	FirstSeen     time.Time
	OpenedAt      time.Time
	LastSeen      time.Time
}

// PublicTargetRow is the target a public issue is of.
type PublicTargetRow struct {
	ID, Value, Kind string
	Parent          string // the domain target a discovered name sits under; "" for one a person added
	ParentValue     string
}

// PublicIssues returns every issue that names a CVE, of every target, in every state, in one read with no limit: findings counts
// the public targets' findings from them at every computation. Its fields are the ones ExploitedIssues states (the basis, its strong
// rule, a WordPress component's site as the host), and what findings needs to key the fix of an issue as a LAN line of the same
// product is keyed. A row that cannot be read is left out with a warning: one bad row never takes the lists down.
func (s *Service) PublicIssues(ctx context.Context) ([]PublicIssueRow, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT i.id, i.target_id, t.value, t.kind, coalesce(t.parent_id, ''), coalesce(p.value, ''),
		coalesce(i.service_id, ''), coalesce(v.ip, ''), v.port, i.engine, i.key, i.title, i.severity, i.cves, i.detail, i.state,
		coalesce(i.resolution, ''), coalesce(i.resolved_by, ''), coalesce(i.resolved_at, ''), coalesce(i.note, ''), coalesce(i.accepted_until, ''),
		i.first_seen, coalesce(i.opened_at, i.first_seen), i.last_seen
		FROM exp_issue i JOIN exp_target t ON t.id = i.target_id LEFT JOIN exp_target p ON p.id = t.parent_id LEFT JOIN exp_service v ON v.id = i.service_id
		WHERE i.cves != '[]' ORDER BY i.id`)
	if err != nil {
		return nil, fmt.Errorf("exposure: public issues: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []PublicIssueRow{}
	for rows.Next() {
		var r PublicIssueRow
		var ip, key, severity, cves, detail, resolved, until, first, opened, last string
		var port sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Target.ID, &r.Target.Value, &r.Target.Kind, &r.Target.Parent, &r.Target.ParentValue, &r.ServiceID, &ip, &port,
			&r.Engine, &key, &r.Title, &severity, &cves, &detail, &r.State, &r.Resolution, &r.ResolvedBy, &resolved, &r.Note, &until,
			&first, &opened, &last); err != nil {
			return nil, fmt.Errorf("exposure: public issues: %w", err)
		}
		var d storedDetail
		if json.Unmarshal([]byte(cves), &r.CVEs) != nil || json.Unmarshal([]byte(detail), &d) != nil {
			s.cfg.Log.WarnContext(ctx, "exposure: a public issue with an unreadable row is left out", "issue", r.ID)
			continue
		}
		var bad bool
		parse := func(raw string) time.Time {
			if raw == "" {
				return time.Time{}
			}
			t, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				t, err = time.Parse(time.DateOnly, raw)
			}
			bad = bad || err != nil
			return t
		}
		r.ResolvedAt, r.AcceptedUntil, r.FirstSeen, r.OpenedAt, r.LastSeen = parse(resolved), parse(until), parse(first), parse(opened), parse(last)
		if bad {
			s.cfg.Log.WarnContext(ctx, "exposure: a public issue with an unreadable time is left out", "issue", r.ID)
			continue
		}
		r.Host = cmp.Or(ip, r.Target.Value)
		if port.Valid {
			r.Port = int(port.Int64)
		} else if h, p, ok := wpSiteOf(r.Engine, key); ok { // a WordPress component's CVE is its site's, bound to no service (INV-50)
			r.Host = h
			if p != nil {
				r.Port = *p
			}
		}
		r.Basis, r.Backport, r.QoD = issueBasis(r.Engine, d, severity)
		r.Strong = strongBasis(r.Basis, r.Backport, r.QoD)
		if m := d.Match; m != nil {
			r.CPE, r.Product, r.Version, r.FixedIn, r.Fix = m.CPE, m.Product, m.Version, m.FixedIn, m.Fix
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("exposure: public issues: %w", err)
	}
	return out, nil
}

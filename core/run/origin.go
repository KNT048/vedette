package run

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"

	"github.com/knt048/vedette/core/audit"
)

// keepOrigin stores on run id the origin in ctx, of the person asking for it; a context without one leaves the run as it is.
func keepOrigin(ctx context.Context, tx *sql.Tx, id string) error {
	o, ok := audit.OriginFrom(ctx)
	if !ok {
		return nil
	}
	ip := ""
	if o.IP.IsValid() {
		ip = o.IP.String()
	}
	_, err := tx.ExecContext(ctx, `UPDATE core_run SET origin_ip = NULLIF(?, ''), origin_via = NULLIF(?, ''), origin_session = NULLIF(?, '') WHERE id = ?`,
		ip, string(o.Via), o.Session, id)
	if err != nil {
		return fmt.Errorf("run: keep origin: %w", err)
	}
	return nil
}

// originContext is ctx with the origin run id was asked from; via system for a run the box started itself. A person's run
// without a stored origin (queued by an older build) gets none. A read that fails gets none either: the run goes on.
func (m *Manager) originContext(ctx context.Context, id string) context.Context {
	var by string
	var ip, via, session sql.NullString
	err := m.cfg.DB.Reader().QueryRowContext(ctx, `SELECT requested_by, origin_ip, origin_via, origin_session FROM core_run WHERE id = ?`, id).
		Scan(&by, &ip, &via, &session)
	switch {
	case err != nil:
		m.cfg.Log.WarnContext(ctx, "runs: could not read where a run was asked from", "run", id, "error", err)
		return ctx
	case via.Valid:
		addr, _ := netip.ParseAddr(ip.String) // none stored: the zero Addr
		return audit.WithOrigin(ctx, audit.Origin{IP: addr, Via: audit.Via(via.String), Session: session.String})
	case by == System:
		return audit.WithOrigin(ctx, audit.Origin{Via: audit.ViaSystem})
	}
	return ctx
}

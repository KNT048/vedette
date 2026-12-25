package run_test

import (
	"context"
	"database/sql"
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/run"
)

// A run keeps the origin of the person who asked, and works as the box itself when the box started it.
func TestARunKeepsTheOriginOfWhoAsked(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	seen := make(chan audit.Origin, 2)
	p := b.process(nil, run.Kind{Module: "scan", Name: "sweep", Lane: "nmap", Run: func(ctx context.Context, _ *run.Exec) (run.Result, error) {
		o, _ := audit.OriginFrom(ctx)
		seen <- o
		return run.Result{}, nil
	}})
	p.start(t)
	asked := audit.Origin{IP: netip.MustParseAddr("192.0.2.5"), Via: audit.ViaWeb, Session: "ses-1"}
	for _, c := range []struct {
		by   string
		want audit.Origin
	}{{"ann@example.com", asked}, {run.System, audit.Origin{Via: audit.ViaSystem}}} {
		s := spec("scan", "sweep", "Sweep")
		s.RequestedBy = c.by
		id, err := p.Create(audit.WithOrigin(t.Context(), asked), s)
		if err != nil {
			t.Fatal(err)
		}
		p.waitEnded(t, id)
		if got := <-seen; got != c.want {
			t.Errorf("run of %s works with origin %+v, want %+v", c.by, got, c.want)
		}
	}
}

// Stopping the runs of a module turned off is tried again while the database refuses it.
func TestStoppingTheRunsOfATurnedOffModuleIsRetried(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := &gate{}
	p := b.process(g, newGated().kind("scan", "sweep", "nmap", false))
	s := spec("scan", "sweep", "Sweep")
	s.WaitingFor = "the scan window"
	id := create(t, p, s)
	write := func(q string) {
		if err := b.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), q)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	write(`CREATE TRIGGER refuse BEFORE UPDATE ON core_run BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	g.setScan(false)
	p.ModuleChanged("scan", false)
	write(`DROP TRIGGER refuse`)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for b.get(p, id).Status != run.Stopped {
		select {
		case <-tick.C:
		case <-t.Context().Done():
			t.Fatal("the run was never stopped")
		}
	}
	p.Close()
}

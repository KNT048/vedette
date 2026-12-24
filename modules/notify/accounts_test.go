package notify_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/modules/notify"
)

// Incidents about accounts name addresses and people: only an administrator reads or handles them.
func TestAccountIncidentsAreForAdministratorsOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ids, err := e.svc.HealthSink().Open(t.Context(), []health.Alert{
		{EpisodeID: "ep-signin", Code: "signin.failures", ObjectID: "203.0.113.5", Object: "203.0.113.5", Level: health.High, Title: "Many failed sign-ins", Link: "/settings/audit"},
		{EpisodeID: "ep-disk", Code: "disk.low", Level: health.High, Title: "The disk is nearly full", Link: "/settings/system"},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	signin := ids[0]
	as := func(role routes.Role) context.Context {
		return server.WithPrincipal(t.Context(), server.Principal{Email: "p@acme.example", Role: role})
	}
	read := func(ctx context.Context) (listed bool, detail error, open int, counted int) {
		t.Helper()
		list, err := e.svc.Incidents(ctx)
		if err != nil {
			t.Fatal(err)
		}
		listed = slices.ContainsFunc(list, func(i notify.Incident) bool { return i.ID == signin })
		_, detail = e.svc.IncidentDetail(ctx, signin)
		if open, _, err = e.svc.OpenIncidents(ctx); err != nil {
			t.Fatal(err)
		}
		kinds, err := e.svc.KindCounts(ctx, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range kinds {
			counted += k.Incidents
		}
		return listed, detail, open, counted
	}
	if listed, detail, open, counted := read(as(routes.Admin)); !listed || detail != nil || open != 2 || counted != 2 {
		t.Fatalf("administrator: %v, %v, %d open, %d counted", listed, detail, open, counted)
	}
	for _, role := range []routes.Role{routes.Viewer, routes.Operator, ""} {
		ctx := t.Context()
		if role != "" {
			ctx = as(role)
		}
		if listed, detail, open, counted := read(ctx); listed || detail == nil || open != 1 || counted != 1 {
			t.Fatalf("%q: %v, %v, %d open, %d counted", role, listed, detail, open, counted)
		}
		if _, err := e.svc.HandleIncident(ctx, "p@acme.example", signin, notify.StatusResolved, ""); err == nil {
			t.Fatalf("%q resolved it", role)
		}
		if _, err := e.svc.HandleIncidents(ctx, "p@acme.example", []string{signin}, notify.StatusResolved, ""); err == nil {
			t.Fatalf("%q resolved it in bulk", role)
		}
		if _, err := e.svc.AlertTarget(ctx, signin); err == nil {
			t.Fatalf("%q was led to it", role)
		}
	}
	period, err := e.svc.IncidentsIn(as(routes.Admin), e.clock.Now().Add(-time.Hour), e.clock.Now().Add(time.Hour), 5)
	if err != nil || len(period.Kinds) != 1 || period.Kinds[0].Incidents != 1 {
		t.Fatalf("a report: %+v, %v", period.Kinds, err)
	}
}

package logs

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/logs/story"
)

func apiCode(err error) string {
	var a *apierr.Error
	if errors.As(err, &a) {
		return a.Code
	}
	return fmt.Sprint(err)
}

func TestActivity_ListsFiltersAndShowsTheLineBehindARow(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	e.feed(src, refusedLine("anna", "45.9.1.1"), 2)
	e.advance(time.Second)
	e.feed(src, okLine("anna", "192.168.10.1"), 1) // the firewall's address: a device of the inventory
	e.advance(time.Second)
	e.feed(src, evLine("account_added", "no", "-", "bo", "45.9.1.1"), 1)
	list := func(q ActivityQuery) ActivityView {
		t.Helper()
		if q.Window == "" {
			q.Window = "24h"
		}
		v, err := e.svc.Activity(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	all := list(ActivityQuery{})
	if all.Total != 3 || all.Items[0].Type != "account_added" || !all.Items[0].Weighty || all.Items[0].OK != nil || all.Items[2].Count != 2 || *all.Items[2].OK {
		t.Fatalf("%+v", all)
	}
	in := all.Items[1]
	if in.Device == nil || in.Device.Name != "FW-HQ" || in.SourceName != "SRV" || in.Line == nil || in.Story != nil || in.Reported {
		t.Fatalf("%+v", in)
	}
	for group, want := range map[string]int{"signins": 1, "refused": 1, "changes": 1, "connections": 0} {
		if got := list(ActivityQuery{Type: group}).Total; got != want {
			t.Errorf("%s: %d, want %d", group, got, want)
		}
	}
	for q, want := range map[string]int{"ANNA": 2, "45.9": 2, "fw-hq": 1, "nobody": 0} {
		if got := list(ActivityQuery{Q: q}).Total; got != want {
			t.Errorf("q %q: %d, want %d", q, got, want)
		}
	}
	if v := list(ActivityQuery{Offset: 1, Limit: 1}); v.Total != 3 || len(v.Items) != 1 || v.Items[0].ID != in.ID {
		t.Fatalf("%+v", v)
	}
	if _, err := e.svc.Activity(t.Context(), ActivityQuery{Window: "1y"}); apiCode(err) != "bad_window" {
		t.Fatal(err)
	}

	// the reference gives the line, and only when id, source and time all match
	got, err := e.svc.Lines(t.Context(), *in.Line)
	if err != nil || len(got) != 1 || got[0].Line != okLine("anna", "192.168.10.1") || got[0].SourceName != "SRV" {
		t.Fatalf("%+v %v", got, err)
	}
	f := strings.Split(*in.Line, ".")
	for _, ref := range []string{f[0] + ".ls-other." + f[2], f[0] + "." + f[1] + ".1", "999999." + f[1] + "." + f[2]} {
		if got, err := e.svc.Lines(t.Context(), ref); err != nil || len(got) != 0 {
			t.Fatalf("%s: %+v %v", ref, got, err)
		}
	}
	for _, ref := range []string{"", "1", "x.ls.1", "1.ls.1,", "1..1", strings.Repeat("1.ls.1,", maxRefs) + "1.ls.1"} {
		if _, err := e.svc.Lines(t.Context(), ref); apiCode(err) != "bad_ref" {
			t.Fatalf("%q: %v", ref, err)
		}
	}

	// the steps of a story, however old; a story below medium is not an incident
	if err := e.svc.volumeExec(t.Context(), `UPDATE logs_sec_events SET story = 'st-1'`); err != nil {
		t.Fatal(err)
	}
	e.advance(40 * 24 * time.Hour)
	v := list(ActivityQuery{Story: "st-1"})
	if v.Total != 3 || v.Items[0].Story == nil {
		t.Fatalf("%+v", v)
	}
	if err := e.svc.volumeExec(t.Context(), `INSERT INTO logs_story (id, kind, key, opened_at, last_at, level, rev, state) VALUES ('st-1', 'actor', 'k', '', '', 1, 1, '{}')`); err != nil {
		t.Fatal(err)
	}
	if v := list(ActivityQuery{Story: "st-1"}); v.Items[0].Story != nil {
		t.Fatalf("%+v", v.Items[0])
	}
}

func TestActivity_ThisWasNotUsIsRecordedOnce(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	e.feed(src, okLine("anna", "45.9.1.1"), 1)
	<-e.svc.wake
	row := e.events()[0]
	id := fmt.Sprint(row.ID)
	if err := e.svc.NotUs(t.Context(), "op@acme.example", id); err != nil {
		t.Fatal(err)
	}
	rows := e.events()
	rep := rows[1]
	if len(rows) != 2 || rep.Type != story.RowReport || rep.Report != row.ID || rep.Account != "anna" || rep.From != row.From || rep.SourceID != src.ID || rep.LineLast != row.LineLast {
		t.Fatalf("%+v", rows)
	}
	if len(e.svc.wake) != 1 {
		t.Fatal("the stories are not woken")
	}
	if n := count(t, e.cfg, `SELECT count(*) FROM core_audit WHERE action = 'logs.activity_not_us'`); n != 1 {
		t.Fatalf("%d audit rows", n)
	}
	v, err := e.svc.Activity(t.Context(), ActivityQuery{Window: "24h"})
	if err != nil || v.Total != 1 || !v.Items[0].Reported {
		t.Fatalf("%+v %v", v, err)
	}
	if err := e.svc.NotUs(t.Context(), "op@acme.example", id); apiCode(err) != "already_reported" {
		t.Fatal(err)
	}
	for _, bad := range []string{fmt.Sprint(rep.ID), "999", "x"} {
		if err := e.svc.NotUs(t.Context(), "op@acme.example", bad); apiCode(err) != "not_found" {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}

func TestKnown_RememberedListedAndForgotten(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a := netip.MustParseAddr("2001:db8:1:2::1")
	must(e.svc.remember(ctx, "op@acme.example", knownSignin, src.ID, `OFFICE\Anna`, a, story.LevelNone))
	must(e.svc.remember(ctx, "op@acme.example", knownSignin, src.ID, `OFFICE\Anna`, a, story.LevelNone))
	must(e.svc.remember(ctx, "op@acme.example", knownScan, src.ID, "", netip.MustParseAddr("192.168.10.1"), story.LevelNone))
	known := func(kind, who, addr string) bool {
		t.Helper()
		y, err := e.svc.isKnown(ctx, kind, src.ID, who, netip.MustParseAddr(addr))
		must(err)
		return y
	}
	if !known(knownSignin, "anna", "2001:db8:1:2::9") || known(knownSignin, "bo", "2001:db8:1:2::9") || known(knownSignin, "anna", "45.9.1.1") || !known(knownScan, "", "192.168.10.1") {
		t.Fatal("wrong answer")
	}
	must(e.svc.remember(ctx, "op@acme.example", knownSignin, src.ID, "bo", netip.Addr{}, story.LevelNone))
	if y, err := e.svc.isKnown(ctx, knownSignin, src.ID, "bo", netip.Addr{}); err != nil || !y || known(knownSignin, "bo", "45.9.1.1") {
		t.Fatal("any address is asked for by no address", y, err)
	}
	items, err := e.svc.Known(ctx)
	must(err)
	if len(items) != 3 {
		t.Fatalf("%+v", items)
	}
	for _, k := range items {
		if k.Kind == knownScan && (k.Device == nil || k.Account != nil) || k.Account != nil && *k.Account == "bo" && (k.Address != nil || k.SourceName != "SRV") {
			t.Fatalf("%+v", k)
		}
	}
	must(e.svc.ForgetKnown(ctx, "op@acme.example", items[0].ID))
	if err := e.svc.ForgetKnown(ctx, "op@acme.example", items[0].ID); apiCode(err) != "not_found" {
		t.Fatal(err)
	}
	e.advance(KnownKeep + time.Second)
	items, err = e.svc.Known(ctx)
	must(err)
	if len(items) != 0 {
		t.Fatalf("%+v", items)
	}
	_, err = e.svc.Purge(ctx)
	must(err)
	if n := count(t, e.cfg, `SELECT count(*) FROM logs_known`); n != 0 {
		t.Fatalf("%d rows", n)
	}
}

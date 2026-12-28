package main

import (
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/logs"
	"github.com/knt048/vedette/modules/notify"
)

// The AI reads stored lines of the logs module through aiLogs: masked, with a reference that names each of them.
func TestAILogsReadsMaskedLines(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	box := aiLogs(s.d)
	if why, err := box.Ready(ctx); err != nil || why != "The Logs module is off." {
		t.Fatalf("logs off: %q %v", why, err)
	}
	s.setModule("logs", true)
	if _, err := s.d.Inventory.AddDevice(ctx, "it@acme.example", inventory.AddInput{CatalogID: "fortigate", Name: "fw-hq", IP: "192.168.30.1"}); err != nil {
		t.Fatal(err)
	}
	svc := logsService(*s.d)
	src, err := svc.AddSource(ctx, "admin@acme.example", logs.Input{Kind: "fortigate", Name: "FW-HQ", SenderIP: "192.168.30.1", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Second)
	if res, err := svc.Ingest(ctx, []logs.Line{{SourceID: src.ID, At: at, Text: "app: connect password=Zq7Lmp4Xv done"}}); err != nil || res.Stored != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	sources, err := box.Sources(ctx)
	if err != nil || len(sources) != 1 || sources[0].ID != src.ID || sources[0].Lines24h != 1 {
		t.Fatalf("sources = %+v %v", sources, err)
	}
	got, err := box.Lines(ctx, ai.LogQuery{From: at.Add(-time.Minute), To: time.Now(), Person: true})
	if err != nil || len(got.Lines) != 1 {
		t.Fatalf("lines = %+v %v", got, err)
	}
	if l := got.Lines[0]; l.Ref == "" || l.Source != "FW-HQ" || strings.Contains(l.Text, "Zq7Lmp4Xv") {
		t.Fatalf("line = %+v", l)
	}
	counts, err := box.Count(ctx, ai.LogQuery{From: at.Add(-time.Minute), To: time.Now()}, "source")
	if err != nil || counts.Total != 1 || len(counts.Rows) != 1 || counts.Rows[0] != (ai.LogCount{Key: "FW-HQ", N: 1}) {
		t.Fatalf("count = %+v %v", counts, err)
	}
}

// A look is told what else the box called: the incidents that are no stories, and none while Alerts is off.
func TestAILogsKnowsTheOtherIncidentsOfTheBox(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	box, since := aiLogs(s.d), time.Now().Add(-time.Hour)
	s.setModule(notify.ModuleID, true)
	if _, _, err := newNotify(s.d).OpenIncident(t.Context(), notify.IncidentInput{Kind: notify.IncidentBadAddress, Source: "cam1", Target: "198.51.100.9",
		Severity: notify.High, Title: "cam1 connected to 198.51.100.9", Link: "/logs"}); err != nil {
		t.Fatal(err)
	}
	got, err := box.Others(t.Context(), since, 20)
	if err != nil || len(got) != 1 || got[0].Title != "cam1 connected to 198.51.100.9" || got[0].Level != "high" || !got[0].Open || got[0].First.IsZero() {
		t.Fatalf("others = %+v %v", got, err)
	}
	s.setModule(notify.ModuleID, false)
	if got, err := box.Others(t.Context(), since, 20); err != nil || len(got) != 0 {
		t.Fatalf("Alerts off: %+v %v", got, err)
	}
}

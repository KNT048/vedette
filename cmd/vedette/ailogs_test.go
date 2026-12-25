package main

import (
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/logs"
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

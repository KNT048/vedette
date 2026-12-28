package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/logs"
)

// What read_box says of the logs is kinds of line and counts (S-AI-5): the sample line of a kind never reaches it.
func TestAskReadsKindsAndCountsOfTheLogsNotLines(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	// the logs module off: the area says so
	if _, on, err := askLogs(ctx, s.d); err != nil || on {
		t.Fatalf("logs off: on=%v err=%v", on, err)
	}
	s.setModule("ai", true)
	s.setModule("logs", true)
	if _, err := s.d.Inventory.AddDevice(ctx, "it@acme.example", inventory.AddInput{CatalogID: "fortigate", Name: "fw-hq", IP: "192.168.30.1"}); err != nil {
		t.Fatal(err)
	}
	svc := logsService(*s.d)
	src, err := svc.AddSource(ctx, "admin@acme.example", logs.Input{Kind: "fortigate", Name: "FW-HQ", SenderIP: "192.168.30.1", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	const mark = "SAMPLELINEMARK"
	if res, err := svc.Ingest(ctx, []logs.Line{{SourceID: src.ID, At: time.Now().Add(-time.Second), Text: "type=traffic srcip=10.0.0.1 " + mark}}); err != nil || res.Stored != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	area, on, err := askLogs(ctx, s.d)
	if err != nil || !on || !strings.Contains(area.Note, "1 lines in all") {
		t.Fatalf("area = %+v on=%v err=%v", area, on, err)
	}
	if raw, _ := json.Marshal(area); strings.Contains(string(raw), mark) {
		t.Fatalf("the area carries a line: %s", raw)
	}
}

// The box's own device row reaches ai marked, so Ask and Explain name it apart in their citations.
func TestAIReadsMarkTheBoxItself(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	box, err := s.d.Inventory.EnsureBox(ctx, inventory.BoxInfo{Hostname: "vedette", IP: "192.168.10.2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.d.Inventory.AddDevice(ctx, "it@acme.example", inventory.AddInput{CatalogID: "fortigate", Name: "fw-hq", IP: "192.168.30.1"}); err != nil {
		t.Fatal(err)
	}
	if got, err := aiBoxID(s.d.Inventory)(ctx); err != nil || got != box {
		t.Fatalf("box id = %q %v, want %q", got, err, box)
	}
	rows, err := aiAsk{inv: s.d.Inventory}.Assets(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows = %+v %v", rows, err)
	}
	for _, r := range rows {
		if r.IsBox != (r.ID == box) {
			t.Fatalf("row %+v", r)
		}
	}
}

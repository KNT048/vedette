package ai

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"
)

// A run of a log job (JobSpec.LogRun): its ledger is ai_log_run, it carries no document and little memory.

// watchSpec is a background run of the watch without lookups.
func watchSpec() JobSpec {
	return JobSpec{Job: JobLogDigest, Actor: "system", LogRun: true, Task: "Read the lines.", Question: "What is there?",
		Data: []DataBlock{Untrusted(SourceLogLines, "lines", "L1 14:00:01 FW-HQ: a line")}, MaxTokens: 100, Summary: "Looked"}
}

func (e *engine) count(table string) int {
	e.t.Helper()
	var n int
	if err := e.cfg.DB.Reader().QueryRowContext(context.Background(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestARunOfALogJobAsksNoQuestionOfTheLedger(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	if _, err := e.RunJob(context.Background(), watchSpec()); err != nil {
		t.Fatal(err)
	}
	if n := e.count("ai_asked"); n != 0 {
		t.Fatalf("%d rows in ai_asked", n)
	}
	other := watchSpec()
	other.LogRun = false
	if _, err := e.RunJob(context.Background(), other); err == nil {
		t.Fatal("another background call without a question ran")
	}
}

func TestARunOfALogJobCarriesNoDocumentAndLittleMemory(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	ctx := context.Background()
	for i := range 12 {
		if _, err := e.AddMemory(ctx, "admin@acme.example", "note "+strings.Repeat(string(rune('a'+i)), 280)+" end"); err != nil {
			t.Fatal(err)
		}
	}
	id := e.snap.Load().profiles[0].ID
	if _, err := e.SetIndexProfile(ctx, "admin@acme.example", &id); err != nil {
		t.Fatal(err)
	}
	doc := "What is there? The lines of the firewall are read by the runbook."
	if _, err := e.AddDoc(ctx, "admin@acme.example", KnowledgeUpload{Name: "runbook.md", Size: len(doc), Content: base64.StdEncoding.EncodeToString([]byte(doc)), Jobs: []string{"log-digest"}}); err != nil {
		t.Fatal(err)
	}
	e.indexing.Wait()
	// the same call that is no log run carries both
	other := watchSpec()
	other.LogRun, other.Actor = false, "op@acme.example"
	if res, err := e.RunJob(ctx, other); err != nil || len(res.Documents) != 1 || !strings.Contains(sent(e.requests()[0]), "aaaa") {
		t.Fatalf("a person's call: %v, documents %v", err, res.Documents)
	}
	e.play(reply{text: "ok"})
	res, err := e.RunJob(ctx, watchSpec())
	if err != nil {
		t.Fatal(err)
	}
	got := sent(e.requests()[0])
	if strings.Contains(got, "runbook") || len(res.Documents) != 0 {
		t.Errorf("a document went with it: %v", res.Documents)
	}
	_, mem, ok := strings.Cut(got, "kind=memory")
	mem, _, _ = strings.Cut(mem, "<<<END-DATA")
	if !ok || utf8.RuneCountInString(mem) > 2100 || strings.Contains(mem, "aaaa") || !strings.Contains(mem, "llll") {
		t.Errorf("memory of %d characters, newest kept: %v", utf8.RuneCountInString(mem), strings.Contains(mem, "llll"))
	}
}

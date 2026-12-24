package main

import (
	"context"
	"database/sql"
	"log/slog"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/health/capture"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/modreg"
)

// ran collects the jobs a run of which has ended.
type ran struct {
	mu   sync.Mutex
	keys map[string]bool
}

func (r *ran) Record(_ context.Context, run jobs.Run) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[run.Module+"/"+run.Job] = true
	return nil
}

func (r *ran) has(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keys[key]
}

// Every job of a box with every module on ends by itself, or says on the Job that it does not (LongLived): one that does not
// say so is told as stuck once its limit passes, on every box. Not driven here: honeypot/run, which needs the host; the chat
// listeners end at once on a box with no chat channel (all four say it).
func TestEveryJobThatDoesNotEndSaysSo(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	s := newStackWith(t, func(d *deps) { d.DataDir, d.SyslogPort = t.TempDir(), port })
	var changes []modreg.Change
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, m := range s.d.Reg.List() {
			if !s.d.Reg.Enabled(m.ID) {
				ch, err := s.d.Reg.Enable(ctx, tx, "admin@acme.example", m.ID, true)
				if err != nil {
					return err
				}
				changes = append(changes, ch)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, ch := range changes {
		s.d.Reg.Publish(ch)
	}
	// Nothing leaves the machine: no update check, no shared feed, no threat source.
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Seed(ctx); err != nil { // the built-in sources, to switch them off
		t.Fatal(err)
	}
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_source SET enabled = 0`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('core_privacy',
			'{"update_check":false,"community_share":false,"community_feed":false}', '2026-01-01T00:00:00.000Z', 'system')
			ON CONFLICT (key) DO UPDATE SET value = excluded.value`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	done := &ran{keys: map[string]bool{}}
	sched := jobs.New(slog.New(slog.DiscardHandler), allOn{}, time.Now, jobs.WithRecorder(done))
	declared := map[string]string{}
	var keys []string
	add := func(j jobs.Job) {
		key := j.Module + "/" + j.Name
		keys, declared[key] = append(keys, key), j.LongLived
		if err := sched.Add(j); err != nil {
			t.Fatal(err)
		}
	}
	for _, w := range wiredModules() {
		if w.Jobs == nil {
			continue
		}
		for _, j := range w.Jobs(*s.d) {
			add(j)
		}
	}
	add(audit.NewWatch(s.d.DB, nil).Job())
	add(capture.New().Job(s.d.DB, slog.New(slog.DiscardHandler)))
	if len(keys) < 50 {
		t.Fatalf("%d jobs: the box is not whole", len(keys))
	}

	run, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); sched.Run(run) }()
	defer func() { stop(); <-stopped }()

	wait, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	look := time.NewTicker(50 * time.Millisecond)
	defer look.Stop()
	for {
		going := slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return declared[k] != "" || done.has(k) })
		if len(going) == 0 {
			break
		}
		select {
		case <-look.C:
		case <-wait.Done():
			t.Fatalf("still running and not declared LongLived: %v", going)
		}
	}
	// The ones that say so and that this box can drive do run on: the test sees a run that does not end.
	running := map[string]bool{}
	for _, r := range sched.Running() {
		running[r.Module+"/"+r.Job] = r.Limit == 0
	}
	for _, key := range []string{"logs/purge", "logs/syslog", "logs/siem", "findings/research"} {
		if !running[key] || done.has(key) {
			t.Errorf("%s is declared LongLived: running %v, a run ended %v", key, running[key], done.has(key))
		}
	}
}

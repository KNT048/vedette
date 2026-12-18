package main

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/jobs"
)

// moduleGate is a jobs.Gate with fixed answers.
type moduleGate struct {
	mu sync.Mutex
	on map[string]bool
}

func (g *moduleGate) Enabled(id string) bool { g.mu.Lock(); defer g.mu.Unlock(); return g.on[id] }

// A retention job keeps its promise whether or not its module is on: attacker addresses, typed bait credentials and probe records
// are deleted when they are older than the stated retention, also on a box where the module has been switched off.
func TestRetentionOfAnOffModuleStillRuns(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	// older than a year before the scheduler's clock inside synctest (which starts in 2000)
	const old = "1990-01-01T00:00:00.000Z"
	s.exec(`INSERT INTO hp_hits (id, ts, kind, service, label, port, src_ip, excerpt, trap_ip, trap_hostname, conn_key) VALUES ('h-old', ?, 'service', 'ssh', 'ssh login', 22, '203.0.113.9', 'root', '192.168.10.241', 'decoy', ?)`,
		old, "0000000000000000000000000000000000000000000000000000000000000001")
	s.exec(`INSERT INTO sa_probe (time, shape, rate, hosts, flags, targets, result) VALUES (?, 'sweep', 10, 1, '-sn', '10.0.0.1', 'ok')`, old)
	all := append(honeypotJobs(*s.d), sensorActiveJobs(*s.d)...)

	// the cheapest layer: the scheduler skips a job that is not Housekeeping while its module is off
	for _, j := range all {
		if (j.Name == "prune" || j.Name == "prune-probes") && !j.Housekeeping {
			t.Errorf("%s/%s deletes data past its retention but stops while the module is off (not Housekeeping)", j.Module, j.Name)
		}
	}

	// the effect: with both modules off, two days of scheduler time later the old rows are still there
	synctest.Test(t, func(t *testing.T) {
		sch := jobs.New(slog.New(slog.DiscardHandler), &moduleGate{on: map[string]bool{}}, nil)
		for _, j := range all {
			if err := sch.Add(j); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); sch.Run(ctx) }()
		synctest.Wait()
		<-time.After(48 * time.Hour)
		synctest.Wait()
		cancel()
		<-done
	})
	if n := s.count(`SELECT count(*) FROM hp_hits WHERE id = 'h-old'`); n != 0 {
		t.Errorf("a honeypot hit from 1990 survived two days of scheduler ticks with the module off")
	}
	if n := s.count(`SELECT count(*) FROM sa_probe WHERE time = ?`, old); n != 0 {
		t.Errorf("a probe record from 1990 survived two days of scheduler ticks with the module off")
	}
}

// retentionJobException lists the wired jobs that delete by an age but must stop with their module, as "module/job": the reason is
// the reader's answer to "why is this not Housekeeping". A job that deletes data older than a retention the product states is
// Housekeeping (the promise holds on a box where the module is off); one that deletes by the silence of a source is not, because
// while the module is off every source is silent by construction.
var retentionJobException = map[string]string{
	"inventory/agent-software-prune": "deletes the software an agent stopped reporting, by the silence of the agent; with the module off nothing is observed, so counting it would delete every list",
	"inventory/passive-kind-prune":   "deletes the type a device announced, by the silence of the device; with the module off nothing is heard, so counting it would take every announced type",
	"agent-intake/node-prune":        "deletes nodes by the silence of the machine; with the module off every node is silent, so counting it would cut every enrolled machine",
}

// Every wired job that prunes, purges or enforces a retention is Housekeeping, unless it is listed with the reason.
func TestWiredRetentionJobsAreHousekeeping(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seen := map[string]bool{}
	for _, w := range wiredModules() {
		if w.Jobs == nil {
			continue
		}
		for _, j := range w.Jobs(*s.d) {
			if j.Module == "core" { // core is never off: its jobs always run
				continue
			}
			key := j.Module + "/" + j.Name
			n := strings.ToLower(j.Name)
			if !strings.Contains(n, "prune") && !strings.Contains(n, "purge") && !strings.Contains(n, "retention") {
				continue
			}
			seen[key] = true
			if reason, ok := retentionJobException[key]; ok {
				if reason == "" || j.Housekeeping {
					t.Errorf("%s is listed as an exception but %s", key, map[bool]string{true: "is Housekeeping: remove it from the list", false: "has no reason"}[j.Housekeeping])
				}
				continue
			}
			if !j.Housekeeping {
				t.Errorf("%s deletes by age but stops while its module is off: make it Housekeeping (and state the retention in the module's CONTRACT), or list it in retentionJobException with the reason", key)
			}
		}
	}
	for k := range retentionJobException {
		if !seen[k] {
			t.Errorf("retentionJobException lists %s, which is not a wired job", k)
		}
	}
}

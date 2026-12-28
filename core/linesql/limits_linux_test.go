//go:build linux

package linesql_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec" //nolint:depguard // test support: starts the test child with fixed argv, no shell; SYS-1 is about the product
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linesql"
	"github.com/knt048/vedette/core/linesql/linesqltest"
)

// The limits are on the child while it waits for its input: before the first byte is read.
func TestLimitsAreSetBeforeTheInputIsRead(t *testing.T) {
	exe := linesqltest.BuildChild(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := osexec.CommandContext(ctx, exe, linesql.Subcommand) //nolint:gosec // the test child
	cmd.Env = []string{}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc := func(file string) string {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", cmd.Process.Pid, file)) //nolint:gosec // the test child's own files
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(b)), " ")
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for !strings.Contains(proc("limits"), "Max open files 0 0") { // the last limit it sets
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("no file limit:", proc("limits"))
		}
	}
	limits := proc("limits")
	for _, want := range []string{"Max cpu time 10 10", "Max file size 0 0", "Max core file size 0 0"} {
		if !strings.Contains(limits, want) {
			t.Errorf("no %q in %s", want, limits)
		}
	}
	if strings.Contains(limits, "Max address space unlimited") {
		t.Error("the address space is not limited")
	}
	if got := proc("oom_score_adj"); got != "1000" {
		t.Error("oom_score_adj", got)
	}
	if !strings.Contains(proc("status"), "NoNewPrivs: 1") {
		t.Error("no_new_privs is not set")
	}
	_ = stdin.Close()
	var exit *osexec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != linesql.ExitInput {
		t.Fatal(err)
	}
}

func TestWithoutItsLimitsTheChildReadsNothing(t *testing.T) {
	exe := linesqltest.BuildChild(t, "-X github.com/knt048/vedette/core/linesql.limitASText=none")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := osexec.CommandContext(ctx, exe, linesql.Subcommand) //nolint:gosec // the test child
	out, err := cmd.Output()
	var exit *osexec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != linesql.ExitSetup || len(out) != 0 {
		t.Fatalf("%v %q", err, out)
	}
	if _, err := run(t, "SELECT 1", nil); !errors.Is(err, linesql.ErrCrashed) {
		t.Fatal(err)
	}
}

func TestCPULimitKillsTheChild(t *testing.T) {
	linesqltest.BuildChild(t, "-X github.com/knt048/vedette/core/linesql.limitCPUText=2",
		"-X github.com/knt048/vedette/core/linesql.queryText=1h")
	start := time.Now()
	_, err := run(t, "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT max(x) FROM r", nil)
	if !errors.Is(err, linesql.ErrLimit) || time.Since(start) > 10*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

// A child without room for the engine's own heap limit dies of the address-space limit, and that is a limit too.
func TestAddressSpaceLimit(t *testing.T) {
	linesqltest.BuildChild(t, "-X github.com/knt048/vedette/core/linesql.limitASText=48")
	rows := make([]linesql.Row, 40_000)
	for i := range rows {
		rows[i] = line(i+1, time.Duration(i)*time.Second, "GATE", strings.Repeat("a", 500))
	}
	if _, err := run(t, "SELECT text FROM lines ORDER BY text || n DESC", rows); !errors.Is(err, linesql.ErrLimit) {
		t.Fatal(err)
	}
}

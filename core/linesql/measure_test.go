package linesql_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	osexec "os/exec" //nolint:depguard // test support: starts the test child with fixed argv, no shell; SYS-1 is about the product
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linesql"
	"github.com/knt048/vedette/core/linesql/linesqltest"
)

// TestMeasure prints the time and memory of typical queries over the largest table. Run it by hand:
// LINESQL_MEASURE=1 go test -run TestMeasure -v ./core/linesql (LINESQL_ROOM=N: with N MiB of address space).
func TestMeasure(t *testing.T) {
	if os.Getenv("LINESQL_MEASURE") == "" {
		t.Skip("set LINESQL_MEASURE=1")
	}
	var flags []string
	if room := os.Getenv("LINESQL_ROOM"); room != "" {
		flags = append(flags, "-X github.com/knt048/vedette/core/linesql.limitASText="+room)
	}
	exe := linesqltest.BuildChild(t, flags...)
	rows := make([]linesql.Row, linesql.MaxLines)
	for i := range rows {
		s := fmt.Sprintf(`date=2026-12-24 type="traffic" action="%s" user="user%d" srcip=10.0.%d.%d dstip=203.0.113.%d sentbyte=%d msg="`,
			[]string{"accept", "deny", "login"}[i%3], i%500, i%7, i%250, i%90, i*37%100000)
		rows[i] = line(i+1, time.Duration(i)*12*time.Second, "GATE", s+strings.Repeat("x", 499-len(s))+`"`)
	}
	for name, q := range map[string]string{
		"kinds":        "SELECT kind(text), count(*) FROM lines GROUP BY 1 ORDER BY 2 DESC",
		"interval":     "WITH g AS (SELECT kv(text,'srcip') a, t - lag(t) OVER (PARTITION BY kv(text,'srcip') ORDER BY t) d FROM lines) SELECT a, count(*), avg(d), min(d), max(d) FROM g GROUP BY a ORDER BY 2 DESC",
		"night bytes":  "SELECT CAST(strftime('%H', at) AS INT) < 6 AS night, sum(CAST(kv(text,'sentbyte') AS INT)) FROM lines GROUP BY 1",
		"5 min window": "WITH w AS (SELECT kv(text,'srcip') a, ndistinct(kv(text,'dstip')) OVER (PARTITION BY kv(text,'srcip') ORDER BY t RANGE BETWEEN 300 PRECEDING AND CURRENT ROW) k FROM lines) SELECT a, max(k) FROM w GROUP BY a ORDER BY 2 DESC",
		"before each":  "SELECT a.n, b.n FROM lines a JOIN lines b ON b.t BETWEEN a.t-60 AND a.t-1 AND kv(b.text,'user') = kv(a.text,'user') WHERE kv(a.text,'action') = 'login' LIMIT 50",
		"sort all":     "SELECT n, text FROM lines ORDER BY text DESC",
		"rx group":     "SELECT rx(text, 'user=\"([^\"]+)\"') u, min(at), count(*) FROM lines GROUP BY u ORDER BY 2",
		"group text":   "SELECT text, count(*) FROM lines GROUP BY text ORDER BY 2 DESC",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := osexec.CommandContext(ctx, exe, linesql.Subcommand) //nolint:gosec // the test child
		cmd.Env, cmd.Stdin = []string{}, bytes.NewReader(linesql.Stdin(q, slices.Clone(rows)))
		start := time.Now()
		out, err := cmd.Output()
		took := time.Since(start)
		cancel()
		rss := cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss
		if runtime.GOOS == "linux" {
			rss <<= 10 // Linux counts KiB, macOS bytes
		}
		cpu := cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()
		t.Logf("%-13s %6d ms, CPU %6d ms, max RSS %4d MiB, %v %.150q", name, took.Milliseconds(), cpu.Milliseconds(), rss>>20, err, out)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := linesql.Run(ctx, "SELECT 1", nil)
	t.Logf("empty query through Run: %v, %v", time.Since(start), err)
}

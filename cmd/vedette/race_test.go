package main

import "testing"

// skipUnderRace skips a test that checks data through the database at volume in one goroutine. The SQLite driver is Go translated
// from C, so the race detector instruments every memory access of the database, while such a test gives the detector no
// concurrency to look at. It still runs on every pull request, which tests without -race. Only the two tests that cost the most
// under -race skip it: about 48 s each, run alone with two CPUs, which twice over (-count=2) would take this package, already
// the slowest of the daily run, past 60 % of its time limit.
func skipUnderRace(t *testing.T) {
	t.Helper()
	if underRace {
		t.Skip("data volume through the database in one goroutine: runs without -race on every pull request")
	}
}

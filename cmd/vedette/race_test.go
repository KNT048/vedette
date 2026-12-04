package main

import "testing"

// skipUnderRace skips a test that checks data through the database at volume in one goroutine. The SQLite driver is Go translated
// from C, so the race detector instruments every memory access of the database and such a test runs about 15 times slower (one went
// from 6 s to 109 s), while it gives the detector no concurrency to look at. It still runs on every pull request, which tests without
// -race; the daily -race run keeps the tests that exercise goroutines.
func skipUnderRace(t *testing.T) {
	t.Helper()
	if underRace {
		t.Skip("data volume through the database in one goroutine: runs without -race on every pull request")
	}
}

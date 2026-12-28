package logs

import (
	"database/sql"
	"fmt"
	"testing"
	"time"
)

// The 20 log ids and 26 actions of the FortiGate profile (data/profiles/fortigate.json): every bounded signature it can make.
var (
	allFgIDs     = []string{"0000000013", "0000000020", "0001000014", "0100032001", "0100032002", "0100032003", "0100040704", "0100044546", "0100044547", "0101037138", "0101039426", "0101039947", "0102043008", "0102043009", "0211008192", "0316013056", "0317013312", "0419016384", "1059028704", "1059028705"}
	allFgActions = []string{"", "accept", "deny", "close", "timeout", "start", "ip-conn", "client-rst", "server-rst", "dropped", "blocked", "passthrough", "monitored", "reset", "detected", "login", "logout", "ssl-login-fail", "tunnel-up", "tunnel-down", "perf-stats", "pass", "block", "Add", "Edit", "Delete", "Move"}
)

// allBoundedFortiLines is one line for every bounded FortiGate signature: 20 ids x (26 actions + none) = 540.
func allBoundedFortiLines() []string {
	var out []string
	for _, id := range allFgIDs {
		for _, a := range allFgActions {
			if a == "" {
				out = append(out, fmt.Sprintf(`logid="%s" type="event"`, id))
			} else {
				out = append(out, fmt.Sprintf(`logid="%s" type="event" action="%s"`, id, a))
			}
		}
	}
	return out
}

// The largest bounded vocabulary is 540 signatures, and the bucket quota for bounded rows is at least that (so each has its own row).
func TestBoundedVocabularyFitsTheQuotas(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	seen := map[string]bool{}
	for _, l := range allBoundedFortiLines() {
		r := e.svc.sigs.Of("fortigate", l)
		if !r.Bounded {
			t.Fatalf("not bounded: %s -> %+v", l, r)
		}
		seen[r.Signature] = true
	}
	if len(seen) != 540 || MaxBoundedPerBucket < len(seen) || MaxBoundedPerDay < len(seen) {
		t.Fatalf("%d bounded FortiGate signatures, bucket quota %d, day quota %d", len(seen), MaxBoundedPerBucket, MaxBoundedPerDay)
	}
}

// M-4: the digest takes items round-robin across the sources: one source's flood of bounded signatures does not hide another source's
// realLine event.
func TestContract_INV6_DigestIsRoundRobinAcrossSources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := e.warmSource("fortigate", "192.168.10.1")
	b, err := e.svc.AddSource(t.Context(), "admin@acme.example", Input{Kind: "fortigate", Name: "FW-B", SenderIP: "192.168.10.2", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	*e.clock = t0
	e.history(b, 3)
	*e.clock = t0.Add(3*24*time.Hour + 2*time.Hour)
	all := allBoundedFortiLines()
	ingestAll(e, a, 60, func(i int) string { return all[i+30] }, 1) // 60 bounded new of A (rarest first: same count, ties by newest)
	e.feed(b, realNew, 1)
	d := e.digest()
	if len(d.New) != DigestMax {
		t.Fatalf("%d items", len(d.New))
	}
	pos := -1
	for i, n := range d.New {
		if n.SourceID == b.ID {
			pos = i
		}
	}
	if pos < 0 || pos > 1 {
		t.Fatalf("the realLine event of source B is at position %d of the digest", pos)
	}
}

// detailsOf answers as one lookup per signature did: over more than one chunk of signatures, the newest non-empty destination and
// sample of each win, a signature with no row is the zero detail, and a day older than the counters kept is not read.
func TestDetailsOfIsOneLookupPerSignature(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := e.svc.now()
	dayOf := func(back int) string { return now.UTC().Add(-time.Duration(back) * day).Format("2006-01-02") }
	first := now.UTC().Format("2006-01-02T15:04:05.000Z")
	var sigs []string
	if err := e.vol.Write(t.Context(), func(tx *sql.Tx) error {
		for i := range 2*detailChunk + 5 {
			sig := fmt.Sprintf("sig%04d", i)
			sigs = append(sigs, sig)
			for back, row := range [][2]string{{"", "today"}, {"203.0.113.1", ""}, {"203.0.113.2", "older"}, {"", ""}} { // back 0..3
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO logs_signature_daily (day, source_id, signature, dest, count, first_seen, sample, mined) VALUES (?, 'ls-1', ?, ?, 1, ?, ?, 1)`,
					dayOf(back), sig, row[0], first, row[1]); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO logs_signature_daily (day, source_id, signature, dest, count, first_seen, sample, mined) VALUES (?, 'ls-1', 'sig-old', '198.51.100.9', 1, ?, 'gone', 1)`,
			dayOf(BaselineDays+3), first)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.detailsOf(t.Context(), "ls-1", append(sigs, "sig-none", "sig-old", sigs[0]), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range sigs {
		if d := got[sig]; d.dest != "203.0.113.1" || d.sample != "today" {
			t.Fatalf("%s: %+v, want the newest non-empty destination and sample", sig, d)
		}
		if one, err := e.svc.detailOf(t.Context(), "ls-1", sig, now); err != nil || one != got[sig] {
			t.Fatalf("%s: detailOf %+v %v, detailsOf %+v", sig, one, err, got[sig])
		}
	}
	if got["sig-none"] != (detail{}) || got["sig-old"] != (detail{}) {
		t.Fatalf("no row in the counters kept: %+v %+v", got["sig-none"], got["sig-old"])
	}
}

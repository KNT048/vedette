package audit_test

import (
	"context"
	"database/sql"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// A row of guesses stays one report until six hours pass without a failure, counts what was turned away while blocked, and
// counts an IPv6 /64 as one address.
func TestFailedSignInsAreOneReportWhileTheyGoOn(t *testing.T) {
	t.Parallel()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations})
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	w := audit.NewWatch(db, func() time.Time { return now })
	var refused map[string][]time.Time
	w.Refused = func(time.Time) map[string][]time.Time { return refused }
	a := audit.New(func() time.Time { return now })
	fail := func(ip string, times int) {
		t.Helper()
		if err := db.Write(t.Context(), func(tx *sql.Tx) error {
			for range times {
				ctx := audit.WithOrigin(t.Context(), audit.Origin{IP: netip.MustParseAddr(ip)})
				if err := a.Append(ctx, tx, audit.Entry{User: "unknown", Action: "auth.login_failed", Target: "x", Detail: "unknown email"}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	run := func() (told, held []string) {
		t.Helper()
		for _, c := range w.HealthChecks() {
			if c.Name != "core/signin_failures" {
				continue
			}
			p, known, err := c.Run(context.Background())
			if err != nil || !known {
				t.Fatal(known, err)
			}
			for _, x := range p {
				if x.Unknown {
					held = append(held, x.ObjectID)
				} else {
					told = append(told, x.ObjectID)
				}
			}
			if c.Ended != nil {
				if r, err := c.Ended(context.Background(), "signin.failures", ""); err != nil || r != health.EndQuiet {
					t.Fatalf("it ends as %q, %v", r, err)
				}
			} else {
				t.Fatal("it ends as recovered")
			}
		}
		return told, held
	}

	// Five guesses are recorded, then the box turns the address away.
	fail("203.0.113.5", 5)
	refused = map[string][]time.Time{"203.0.113.5": {now, now, now, now, now}}
	if told, _ := run(); strings.Join(told, " ") != "203.0.113.5" {
		t.Fatalf("guesses turned away: %v", told)
	}
	refused = nil
	// Addresses of one /64.
	for _, ip := range []string{"2001:db8:0:1::1", "2001:db8:0:1::2"} {
		fail(ip, 5)
	}
	if told, _ := run(); !strings.Contains(strings.Join(told, " "), "2001:db8:0:1::/64") {
		t.Fatalf("one /64: %v", told)
	}
	now = now.Add(5 * time.Hour)
	if told, held := run(); len(told) != 0 || len(held) != 2 {
		t.Fatalf("a pause: told %v, held %v", told, held)
	}
	now = now.Add(2 * time.Hour)
	if told, held := run(); len(told)+len(held) != 0 {
		t.Fatalf("six quiet hours: told %v, held %v", told, held)
	}
}

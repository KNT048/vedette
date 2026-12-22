package logs

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Each connection counts on its own day, one older than seven days on none, and the mirror port's are counted apart from the logs'.
func TestIocDaysCountsEachDayAndTheMirrorPortApart(t *testing.T) {
	t.Parallel()
	e, src, _, _ := iocEnv(t)
	now := e.svc.now()
	for i, h := range []struct {
		ago time.Duration
		via string
	}{{time.Hour, "span_dns"}, {23 * time.Hour, "syslog:FW-HQ"}, {25 * time.Hour, "span_flow"}, {167 * time.Hour, "syslog:FW-HQ"}, {169 * time.Hour, "span_dns"}} {
		if err := e.vol.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `INSERT INTO logs_ioc_hits (id, ts, src_ip, dest, dest_kind, seen_via, feeds, confidence, source_id)
				VALUES (?, ?, '192.168.10.9', '203.0.113.9', 'ip', ?, '[]', 0.9, ?)`, fmt.Sprint("d", i), store.FormatTS(now.Add(-h.ago)), h.via, src.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	all, mirror, err := e.svc.IocDays(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	if all != [7]int{1, 0, 0, 0, 0, 1, 2} || mirror != [7]int{0, 0, 0, 0, 0, 1, 1} {
		t.Fatalf("all %v, mirror %v", all, mirror)
	}
}

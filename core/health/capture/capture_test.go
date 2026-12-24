package capture_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health/capture"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
)

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func setup(t *testing.T) (*store.DB, *capture.Capture, *slog.Logger) {
	t.Helper()
	db := storetest.NewMigrated(t, "core", "../../../modules/core/migrations/sqlite")
	c := capture.New()
	return db, c, slog.New(c.Wrap(slog.DiscardHandler))
}

type line struct {
	module, level, message, err string
	count                       int
}

func lines(t *testing.T, db *store.DB) []line {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), `SELECT module, level, message, error, count FROM core_health_line ORDER BY message`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []line
	for rows.Next() {
		var l line
		if err := rows.Scan(&l.module, &l.level, &l.message, &l.err, &l.count); err != nil {
			t.Fatal(err)
		}
		out = append(out, l)
	}
	return out
}

func flush(t *testing.T, c *capture.Capture, db *store.DB, at time.Time) {
	t.Helper()
	if err := c.Flush(context.Background(), db, at); err != nil {
		t.Fatal(err)
	}
}

func TestLinesAreFolded(t *testing.T) {
	t.Parallel()
	db, c, log := setup(t)
	log.Info("an ordinary day")
	for i := range 3 {
		log.With("module", "feeds").Warn("pull failed", "error", fmt.Errorf("try %d", i))
	}
	for port := range 4 {
		log.Error(fmt.Sprintf("TLS handshake error from 192.0.2.1:%d", 5000+port)) //nolint:sloglint // lines that differ in a number are what is tested
	}
	flush(t, c, db, t0)
	log.With("module", "feeds").Warn("pull failed", "error", errors.New("again"))
	flush(t, c, db, t0.Add(time.Minute))
	got := lines(t, db)
	want := []line{{"core", "error", "TLS handshake error from 192.0.2.1:5000", "", 4}, {"feeds", "warn", "pull failed", "again", 4}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("lines = %v, want %v", got, want)
	}
}

func TestSecretsAreNeverStored(t *testing.T) {
	t.Parallel()
	db, c, log := setup(t)
	canaries := map[string]string{ //nolint:gosec // G101: made-up values that must not be stored
		"email":     "canary.person@acme.example",
		"query":     "QUERYCANARY",
		"userinfo":  "USERCANARY",
		"webhook":   "XXXXCANARYXXXXCANARYXXXX",
		"approve":   "APPROVECANARY",
		"bearer":    "BEARERCANARY123",
		"password":  "hunter2CANARY",
		"community": "COMMCANARY",
		"mcp":       "vmcp_0123456789abcdef0123456789abcdef",
		"apikey":    "sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8t",
		"key":       "MIICANARYPEMBODY",
	}
	text := fmt.Sprintf(`Get "https://admin:%s@hooks.example.com/services/T00/%s?q=%s": refused for %s; Authorization: Bearer %s password=%s {"community":"%s"} token %s key %s
-----BEGIN PRIVATE KEY-----
%s
-----END PRIVATE KEY----- link https://box.example/response/approve/%s`,
		canaries["userinfo"], canaries["webhook"], canaries["query"], canaries["email"], canaries["bearer"], canaries["password"], canaries["community"],
		canaries["mcp"], canaries["apikey"], canaries["key"], canaries["approve"])
	log.Error(text, "error", errors.New(text)) //nolint:sloglint // a secret inside the message is what is tested
	log.With("error", text).Warn("with attrs")
	flush(t, c, db, t0)
	got := fmt.Sprint(lines(t, db))
	for name, canary := range canaries {
		if strings.Contains(got, canary) {
			t.Errorf("%s was stored: %s", name, got)
		}
	}
	if !strings.Contains(got, "hooks.example.com") {
		t.Errorf("the host is kept: %s", got)
	}
}

func TestOrdinaryWordsStay(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"open /var/lib/vedette/data/vedette.db: no space left on device",
		"run run-abcdefgh234567abcdefgh234567 of device a-abcdefgh234567abcdefgh2345 failed",
		"findings/community-feed: signature: refused, status code: 403",
	} {
		if got := capture.Scrub(s); got != s {
			t.Errorf("Scrub(%q) = %q", s, got)
		}
	}
}

func TestTheTableIsBounded(t *testing.T) {
	t.Parallel()
	db, c, log := setup(t)
	log.Warn("old line")
	flush(t, c, db, t0)
	flush(t, c, db, t0.Add(capture.Keep+100*24*time.Hour))
	if got := lines(t, db); len(got) != 0 {
		t.Fatalf("old lines stay: %v", got)
	}
}

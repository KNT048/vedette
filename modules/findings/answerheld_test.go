package findings

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

const (
	cveHTTPD      = "CVE-2025-55753"
	cveHTTPDOther = "CVE-2025-59775"
)

// httpdHeldWorld is the shape of a real held finding: a Rocky Linux 9 device whose agent reports HTTP Server 2.4.62 (Red Hat's build,
// package 0:2.4.62-13.el9_8.9), a finding of a CVE whose NVD range [2.4.30, 2.4.66) holds the version, found when the version decided
// it, and the distribution's data on now and silent for the CVE: the match asks the pair (no_range_data, distro_not_listed) and holds the
// finding (no_proof). outside: the CVE is outside the reporting window. match is the pass over every device (pass) or the device's own
// match. It returns the finding's id.
func httpdHeldWorld(t *testing.T, pass, outside bool) (e *env, id string, match func()) {
	t.Helper()
	e = newEnv(t)
	httpd := Software{ID: "s-h", Display: "HTTP Server", Vendor: "Apache", Product: "HTTP Server", Version: "2.4.62", Source: "agent",
		Packaged: true, PkgVersion: "0:2.4.62-13.el9_8.9", PkgSource: "httpd", PkgOrigin: PkgOriginDistribution}
	e.inv.match = map[string]Asset{"a-1": {ID: "a-1", Name: "web-01", OS: silRocky, AgentOS: silRocky, Software: []Software{httpd}}}
	e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("web-01"), IP: "192.0.2.41", Kind: "server", Approved: true}}
	v := Vuln{CVE: cveHTTPD, NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(-1, -1, 0), OutsideWindow: outside,
		DistroOn: map[string]bool{DistroRHEL: true},
		Affected: []Affected{{CPE: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "2.4.30", EndExcl: "2.4.66"}}}}
	other := v // another CVE of the line, inside the window, asked the same way: another pair
	other.CVE, other.OutsideWindow = cveHTTPDOther, false
	e.feeds.vulns = []Vuln{v, other}
	match = func() {
		t.Helper()
		var err error
		if pass {
			_, err = e.svc.Reconcile(t.Context())
		} else {
			_, err = e.svc.OnMatchChanged(t.Context(), "a-1")
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	at := store.FormatTS(*e.clock)
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { // found when the version alone decided it
		_, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_finding (id, asset_id, cve, software_id, detected, basis, verified, range_origin,
matched_version, fix_kind, fix_key, state, urgency, urgency_at, first_seen, last_seen, updated_at) VALUES ('f-h', 'a-1', ?2, 's-h', 1,
'device_version', 'no', 'nvd', '2.4.62', 'unknown', 'apache|http server|unknown|', 'open', 5, ?1, ?1, ?1, ?1)`, at, cveHTTPD)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	match()
	if f := e.only(t); f.State != StateOpen || f.held() == "" {
		t.Fatalf("setup: not held: %+v", f)
	}
	if q := httpdQuestion(t, e); q.ID == "" || q.Detail.Version != "2.4.62" {
		t.Fatalf("setup: no question of the pair: %+v", q)
	}
	e.advance(time.Hour)
	return e, "f-h", match
}

// httpdQuestion is a-1's question of cveHTTPD on line s-h (zero when none).
func httpdQuestion(t *testing.T, e *env) Question {
	t.Helper()
	return httpdQuestionOf(t, e, cveHTTPD)
}

// httpdQuestionOf is a-1's question of cve on line s-h (zero when none).
func httpdQuestionOf(t *testing.T, e *env, cve string) Question {
	t.Helper()
	qs, err := questionsOf(t.Context(), e.db.Reader(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range qs {
		if q.CVE == cve && q.SoftwareID == "s-h" {
			return q
		}
	}
	return Question{}
}

// A person's answer to a held finding's question decides it at once, the way the page sends it (Settle: the write, then the devices it
// changed matched within the wait), not only at the next hourly pass. "Not affected" closes it as their handling; Ignore questions, the
// AI's proposal and another pair's answer leave it held; taking the answer back opens it held again. The state then holds through
// several passes (no flip between held and closed). On the shape of a real case, the CVE inside and outside the window, both match paths
// before the answer.
func TestHeld_AnAnswerThroughThePageDecidesTheHeldFindingAtOnce(t *testing.T) {
	t.Parallel()
	settle := func(t *testing.T, e *env, write func(ctx context.Context) error) {
		t.Helper()
		if _, err := e.svc.settled(t.Context(), "qa@example.com", nil, []string{httpdQuestion(t, e).ID}, nil, write); err != nil {
			t.Fatal(err)
		}
	}
	answer := func(t *testing.T, e *env) {
		q := httpdQuestion(t, e)
		settle(t, e, func(ctx context.Context) error {
			_, err := e.svc.AnswerQuestion(ctx, q.ID, AnswerNotAffected, "", "qa@example.com")
			return err
		})
	}
	for _, c := range []struct {
		name   string
		act    func(*testing.T, *env)
		closed bool
	}{
		{"a person's not affected", answer, true},
		{"the line's questions ignored", func(t *testing.T, e *env) {
			settle(t, e, func(ctx context.Context) error {
				_, err := e.svc.IgnoreQuestions(ctx, "a-1", "s-h", nil, "", "qa@example.com")
				return err
			})
		}, false},
		{"the AI's proposal taken", func(t *testing.T, e *env) {
			id := httpdQuestion(t, e).ID
			settle(t, e, func(ctx context.Context) error {
				return e.db.Write(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `UPDATE fnd_question SET answer = 'not_affected', answered_by = 'qa@example.com', answered_at = ?,
answered_how = 'proposal' WHERE id = ?`, store.FormatTS(*e.clock), id)
					return err
				})
			})
		}, false},
		{"another pair's question answered", func(t *testing.T, e *env) {
			q := httpdQuestionOf(t, e, cveHTTPDOther)
			settle(t, e, func(ctx context.Context) error {
				_, err := e.svc.AnswerQuestion(ctx, q.ID, AnswerNotAffected, "", "qa@example.com")
				return err
			})
		}, false},
		{"then the line moves to another version", func(t *testing.T, e *env) {
			answer(t, e)
			if f := e.only(t); f.State != StateHandled {
				t.Fatalf("the answer did not close it: %+v", f)
			}
			httpd := e.inv.match["a-1"].Software[0]
			httpd.Version, httpd.PkgVersion = "2.4.63", "0:2.4.63-1.el9"
			e.device(Asset{ID: "a-1", Name: "web-01", OS: silRocky, AgentOS: silRocky, Software: []Software{httpd}})
			e.advance(time.Hour)
			if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"then taken back", func(t *testing.T, e *env) {
			answer(t, e)
			if f := e.only(t); f.State != StateHandled {
				t.Fatalf("the answer did not close it: %+v", f)
			}
			e.advance(time.Hour)
			id := httpdQuestion(t, e).ID
			settle(t, e, func(ctx context.Context) error { return e.svc.UnanswerQuestion(ctx, id, "qa@example.com") })
		}, false},
	} {
		for _, pass := range []bool{true, false} {
			for _, outside := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/pass=%v/outside=%v", c.name, pass, outside), func(t *testing.T) {
					t.Parallel()
					e, id, match := httpdHeldWorld(t, pass, outside)
					c.act(t, e)
					check := func(when string) {
						t.Helper()
						f := e.only(t)
						switch {
						case c.closed && (f.ID != id || f.State != StateHandled || f.Via != ViaPerson || f.ResolvedBy != "qa@example.com" || f.Detected):
							t.Fatalf("%s: want closed as the person's answer, got %s %s by %q detected=%v held=%q", when, f.State, f.Via, f.ResolvedBy,
								f.Detected, f.held())
						case !c.closed && (f.State != StateOpen || f.held() == ""):
							t.Fatalf("%s: want held, got %s %s by %q held=%q", when, f.State, f.Via, f.ResolvedBy, f.held())
						}
					}
					check("right after the answer")
					for i := range 3 {
						e.advance(time.Hour)
						match()
						check(fmt.Sprintf("pass %d after", i+1))
					}
				})
			}
		}
	}
}

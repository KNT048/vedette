package findings

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/winrel"
)

// followedFeeds is fakeFeeds with a journal the test writes, as the binary's feeds have one: with it the display reads keep what they
// share.
type followedFeeds struct {
	*fakeFeeds
	mu  sync.Mutex
	log [][]string // what each pull changed: the CVEs, nil for all
	// exploited, when set, is asked before Exploited answers
	exploited func(ctx context.Context) error
	reads     int // MatchSet calls: a computation of the kept parts reads the catalogue
}

func (f *followedFeeds) Changed(_ context.Context, since string) (string, bool, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	from, err := strconv.Atoi(since)
	all, cves := err != nil, []string(nil)
	if err == nil {
		for _, pull := range f.log[from:] {
			all, cves = all || pull == nil, append(cves, pull...)
		}
	}
	return strconv.Itoa(len(f.log)), all, cves, nil
}

// pull records a pull that wrote cves (none: every CVE may have changed).
func (f *followedFeeds) pull(cves ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, cves)
}

func (f *followedFeeds) Exploited(ctx context.Context, cves []string) (map[string]bool, error) {
	f.mu.Lock()
	ask := f.exploited
	f.mu.Unlock()
	if ask != nil {
		if err := ask(ctx); err != nil {
			return nil, err
		}
	}
	return f.fakeFeeds.Exploited(ctx, cves)
}

func (f *followedFeeds) askFirst(fn func(ctx context.Context) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exploited = fn
}

func (f *followedFeeds) MatchSet(ctx context.Context, scope MatchScope) ([]Vuln, error) {
	vs, err := f.fakeFeeds.MatchSet(ctx, scope)
	return vs, errors.Join(err, ctx.Err())
}

func keptWorld(t *testing.T, devices []string, cves ...string) (*env, *followedFeeds) {
	t.Helper()
	e, _ := coveredWorld(t, devices, cves...)
	f := &followedFeeds{fakeFeeds: e.feeds}
	f.onMatchSet = func() { f.reads++ }
	e.svc.cfg.Feeds = f
	return e, f
}

// The second page a person opens reads what the first one computed: the catalogue is not read again, and the answer is the same as a
// direct computation's.
func TestDisplayKept_TheNextReadSharesTheComputation(t *testing.T) {
	t.Parallel()
	e, f := keptWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered, cveKEV)
	first, counts := possibleRows(t, e)
	was := f.reads
	again, countsAgain := possibleRows(t, e)
	if f.reads != was {
		t.Errorf("the second read of the possible CVEs read the catalogue %d times, want none", f.reads-was)
	}
	if !reflect.DeepEqual(first, again) || !reflect.DeepEqual(counts, countsAgain) {
		t.Errorf("the kept answer differs from the computed one")
	}
	for _, device := range []string{"", "pc-01", "pc-02"} {
		direct, err := e.svc.possibleItemsOf(t.Context(), device, false) // outside displayTx: never kept
		if err != nil {
			t.Fatal(err)
		}
		var kept []PossibleItem
		if err := e.svc.displayTx(t.Context(), func(ctx context.Context) (err error) {
			kept, err = e.svc.possibleItemsOf(ctx, device, false)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(kept) == 0 || !reflect.DeepEqual(direct, kept) {
			t.Errorf("device %q: %d kept items differ from the %d computed ones", device, len(kept), len(direct))
		}
	}
}

// A page of one device computes and keeps that device alone; KeepDisplay computes the rest.
func TestDisplayKept_OneDeviceNeverComputesTheWholeBox(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered)
	if err := e.svc.displayTx(t.Context(), func(ctx context.Context) error {
		if gs, err := e.svc.lineGroups(ctx, ListFilter{Device: "pc-01"}); err != nil || len(gs) != 1 {
			t.Errorf("one device's blocks: %+v %v", gs, err)
		}
		items, err := e.svc.possibleItemsOf(ctx, "pc-01", false)
		if len(items) != 1 {
			t.Errorf("one device's possible CVEs: %+v", items)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := keptParts(e), []partKey{{partItems, "pc-01"}, {partSteps, "pc-01"}}; !slices.Equal(got, want) {
		t.Errorf("after a read of one device %v are kept, want %v", got, want)
	}
	if err := e.svc.KeepDisplay(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := keptParts(e); len(got) != 4 {
		t.Errorf("KeepDisplay left something to compute: %v are kept, want two parts of each device", got)
	}
}

// keptParts is the parts kept now, by kind and device.
func keptParts(e *env) []partKey {
	e.svc.display.mu.Lock()
	defer e.svc.display.mu.Unlock()
	return slices.SortedFunc(maps.Keys(e.svc.display.parts), func(a, b partKey) int {
		return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.device, b.device))
	})
}

// An answer that went on without something it could not read is its own reader's alone: the next one computes, and gets the whole
// answer. So does the next reader after one that left while the shared value was computed.
func TestDisplayKept_AnIncompleteAnswerIsNotKept(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string]func(cancel context.CancelFunc) error{
		"a read failed once":     func(context.CancelFunc) error { return errors.New("disk I/O error") },
		"the reader went away":   func(cancel context.CancelFunc) error { cancel(); return context.Canceled },
		"it left, the read went": func(cancel context.CancelFunc) error { cancel(); return nil },
	} {
		t.Run("possible CVEs: "+name, func(t *testing.T) {
			t.Parallel()
			e, f := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.askFirst(func(context.Context) error { return fail(cancel) })
			_, _ = e.svc.Possible(ctx, PossibleFilter{}, Page{Limit: PageMax})
			f.askFirst(nil)
			if rows, counts := possibleRows(t, e); rows["pc-01|"+cveCovered].Deferred == nil || counts.Deferred != 1 {
				t.Errorf("the next reader: counts %+v, want the CVE under the finding's update", counts)
			}
		})
	}
	t.Run("fix steps: the reader went away", func(t *testing.T) {
		t.Parallel()
		e, f := keptWorld(t, []string{"pc-01"}, cveAnchor)
		// a second finding of the line, fixed later, that the first one's release does not clear: the step needs the ranges
		cpe := "cpe:2.3:a:quillfeather:mail:*:*:*:*:*:*:*:*"
		f.vulns = append(f.vulns, Vuln{CVE: "CVE-2024-77001", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{{CPE: cpe, Range: VersionRange{EndExcl: "115.10.0"}},
			{CPE: cpe, Range: VersionRange{StartIncl: "115.11.0", EndExcl: "115.14.0"}}}})
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		step := func(ctx context.Context) (string, error) {
			c, err := e.svc.ByFix(ctx, ListFilter{}, Page{Limit: PageMax})
			if err != nil || len(c.Items) == 0 || c.Items[0].Fix.Version == nil {
				return "", err
			}
			return *c.Items[0].Fix.Version, nil
		}
		var direct string
		gs, err := e.svc.lineGroups(t.Context(), ListFilter{})
		if err != nil || len(gs) < 2 {
			t.Fatalf("groups %+v %v: want two fixes of one line", gs, err)
		}
		direct = gs[0].StepFix.Version
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		was := f.onMatchSet
		f.onMatchSet = cancel
		_, _ = step(ctx)
		f.onMatchSet = was
		if got, err := step(t.Context()); err != nil || got != direct {
			t.Errorf("the next reader is told to update to %q (%v), want %q", got, err, direct)
		}
	})
}

// keptOnly is a service with nothing but its clock and a display read under way: what part keeps, without a database.
func keptOnly() (*Service, *displayView) {
	s, v := &Service{now: time.Now}, &displayView{}
	s.display.parts, s.display.building, s.display.views = map[partKey]*displayPart{}, map[partKey]chan struct{}{}, map[*displayView]bool{v: true}
	return s, v
}

// stepOf is a part whose one step is name: what the tests of part compute.
func stepOf(name string) func(context.Context) (*displayPart, error) {
	return func(context.Context) (*displayPart, error) {
		return &displayPart{steps: map[[2]string]blockStep{{}: {step: name}}}, nil
	}
}

func stepName(p *displayPart) string {
	if p == nil {
		return ""
	}
	return p.steps[[2]string{}].step
}

// A renewal does not make the readers wait: they get the part that is there until the new one is.
func TestDisplayPart_RenewalServesTheOldPartMeanwhile(t *testing.T) {
	t.Parallel()
	s, v := keptOnly()
	k, now := partKey{partSteps, "pc-01"}, time.Now()
	s.now = func() time.Time { return now }
	if p, err := s.part(t.Context(), v, k, stepOf("old")); stepName(p) != "old" || err != nil {
		t.Fatal(stepName(p), err)
	}
	now = now.Add(displayRenew)
	p, err := s.part(context.WithValue(t.Context(), renewCtx{}, true), v, k, func(ctx context.Context) (*displayPart, error) {
		if p, err := s.part(t.Context(), v, k, stepOf("the reader's own")); stepName(p) != "old" || err != nil { //nolint:contextcheck // another reader, not the renewal
			t.Errorf("a reader during the renewal: %q %v, want the old part at once", stepName(p), err)
		}
		return stepOf("new")(ctx)
	})
	if stepName(p) != "new" || err != nil {
		t.Fatal(stepName(p), err)
	}
	if p, _ := s.part(t.Context(), v, k, stepOf("again")); stepName(p) != "new" {
		t.Errorf("after the renewal: %q, want the new part", stepName(p))
	}
}

// What a part rests on retires it, and nothing else does: the parts of the other devices, or those that read nothing of what changed,
// stay. Not parallel: the Windows releases are the process's, and another test's would retire parts here.
func TestDisplayKept_AChangeRetiresWhatItConcerns(t *testing.T) {
	const cveOther = "CVE-2024-77009" // of no question or finding
	exec := func(e *env, q string, args ...any) {
		if err := e.db.Write(e.t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(e.t.Context(), q, args...); return err }); err != nil {
			e.t.Fatal(err)
		}
	}
	reading := func(e *env) { // an AI reading of the covered CVE
		st := LineStatement{Key: strings.Repeat("a", 64), CVE: cveCovered, Product: "quillfeather|mail", Line: "115", RecordHash: strings.Repeat("b", 64),
			PageHash: strings.Repeat("c", 64), Status: StatementUnsure, Model: "m", Profile: "p", AskedBy: SystemUser, AskedAt: t0, SeenAt: t0}
		if err := e.db.Write(e.t.Context(), func(tx *sql.Tx) error { return storeStatement(e.t.Context(), tx, st) }); err != nil {
			e.t.Fatal(err)
		}
	}
	items := func(ds ...string) (out []partKey) {
		for _, d := range ds {
			out = append(out, partKey{partItems, d})
		}
		return out
	}
	steps := func(ds ...string) (out []partKey) {
		for _, d := range ds {
			out = append(out, partKey{partSteps, d})
		}
		return out
	}
	of := func(ds ...string) []partKey { return append(items(ds...), steps(ds...)...) }
	named := func(publisher, name string) identityRow {
		return identityRow{Publisher: publisher, Name: name, Kind: "ai", Choice: ChoiceNone, Model: "m", By: SystemUser, At: t0}
	}
	must := func(e *env, err error) {
		if err != nil {
			e.t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name   string
		before func(e *env) // run before the parts are kept
		change func(e *env, f *followedFeeds)
		want   []partKey // what the change retires
	}{
		{"a person handles a finding of a device", nil, func(e *env, _ *followedFeeds) {
			if _, _, err := e.svc.Handle(e.t.Context(), []string{anchorID(e.t.(*testing.T), e, "pc-01")}, ResolutionAccepted, "Waits for the next window.", dayOf(t0).AddDate(0, 1, 0), "ana@example.com"); err != nil {
				e.t.Fatal(err)
			}
		}, of("pc-01")},
		{"a question of a device changed", nil, func(e *env, _ *followedFeeds) {
			exec(e, `UPDATE fnd_question SET asked_at = asked_at WHERE asset_id = 'pc-02'`)
		}, of("pc-02")},
		{"a check of a CVE", nil, func(e *env, _ *followedFeeds) {
			exec(e, `INSERT INTO fnd_possible_check (check_key, cve, product_key, line, version, evidence_hash, decided_by, verdict, reason, checked_by, checked_at)
VALUES (?, ?, 'quillfeather|mail', '115', '115.9.0', ?, 'structured', 'unsure', 'a test', 'system', '2026-12-01T00:00:00.000Z')`, strings.Repeat("d", 64), cveCovered, strings.Repeat("e", 64))
		}, items("pc-01", "pc-02")},
		{"an AI reading of a CVE", nil, func(e *env, _ *followedFeeds) { reading(e) }, items("pc-01", "pc-02")},
		{"the research of a kept reading", func(e *env) { reading(e) }, func(e *env, _ *followedFeeds) {
			exec(e, `INSERT INTO fnd_line_research (statement_key, layer, quote_check, tokens, detail) VALUES (?, 'quick', 'none', 0, '{}')`, strings.Repeat("a", 64))
		}, items("pc-01", "pc-02")},
		{"a pull of other CVEs", nil, func(_ *env, f *followedFeeds) { f.pull(cveOther) }, nil},
		{"a pull of a CVE a part asked about", nil, func(_ *env, f *followedFeeds) { f.pull(cveOther, cveCovered) }, items("pc-01", "pc-02")},
		{"a pull that may have changed every CVE", nil, func(_ *env, f *followedFeeds) { f.pull() }, of("pc-01", "pc-02")},
		{"a device changed", nil, func(e *env, _ *followedFeeds) {
			NewFindingHandlers(e.t.Context(), e.svc, e.inv, e.svc.cfg.Feeds, nil).DevicesChanged(e.t.Context(), "pc-01")
		}, of("pc-01")},
		{"a write beside the service, whose rows no one can name", nil, func(e *env, _ *followedFeeds) {
			var file string
			must(e, e.db.Reader().QueryRowContext(e.t.Context(), `SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&file))
			other, err := sql.Open("sqlite", file)
			must(e, err)
			_, err = other.ExecContext(e.t.Context(), `DELETE FROM fnd_finding`)
			must(e, errors.Join(err, other.Close()))
			must(e, e.db.Write(e.t.Context(), func(*sql.Tx) error { return nil })) // the service's next write sees it
		}, of("pc-01", "pc-02")},
		{"any device may have changed", nil, func(e *env, _ *followedFeeds) {
			NewFindingHandlers(e.t.Context(), e.svc, e.inv, e.svc.cfg.Feeds, nil).DevicesChanged(e.t.Context())
		}, of("pc-01", "pc-02")},
		{"a device ignored", nil, func(e *env, _ *followedFeeds) {
			e.inv.mu.Lock()
			defer e.inv.mu.Unlock()
			e.inv.ignored = map[string]bool{"pc-02": true}
		}, of("pc-02")},
		// the possible CVEs read the device's lines (the release its update names); the steps of one fix read nothing of it
		{"any identity changed", nil, func(e *env, _ *followedFeeds) { e.svc.idCache.drop() }, items("pc-01", "pc-02")},
		{"the name of their software identified", nil, func(e *env, _ *followedFeeds) {
			must(e, e.svc.storeIdentities(e.t.Context(), []identityRow{named("quillfeather", "mail")}))
		}, items("pc-01", "pc-02")},
		{"the name of software neither runs identified", nil, func(e *env, _ *followedFeeds) {
			must(e, e.svc.storeIdentities(e.t.Context(), []identityRow{named("quillfeather", "calendar")}))
		}, nil},
		{"an answer about their software tagged", nil, func(e *env, _ *followedFeeds) {
			must(e, e.svc.tagIdentities(e.t.Context(), []identityRow{named("quillfeather", "mail")}))
		}, nil},
		{"their product linked", nil, func(e *env, _ *followedFeeds) {
			must(e, e.svc.storeFirst(e.t.Context(), []firstRow{{key: firstKey{productKey(quillAt("", "")), "115"}, outcome: FirstLinked, vendor: "quillfeather", name: "mail", at: t0}}))
		}, items("pc-01", "pc-02")},
		{"a product neither runs linked", nil, func(e *env, _ *followedFeeds) {
			must(e, e.svc.storeFirst(e.t.Context(), []firstRow{{key: firstKey{"quillfeather|calendar", "2"}, outcome: FirstLinked, vendor: "quillfeather", name: "calendar", at: t0}}))
		}, nil},
		{"a Windows release learned", nil, func(e *env, _ *followedFeeds) {
			e.t.Cleanup(func() { winrel.LearnUpdates(nil) })
			winrel.LearnUpdates([]winrel.Update{{Build: 26100, Rev: 9999, KB: "KB5099999", Day: t0.Add(-24 * time.Hour)}})
		}, items("pc-01", "pc-02")},
		{"nothing", nil, func(*env, *followedFeeds) {}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := keptWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered)
			if c.before != nil {
				c.before(e)
			}
			if err := e.svc.KeepDisplay(t.Context()); err != nil {
				t.Fatal(err)
			}
			had := keptParts(e)
			if want := of("pc-01", "pc-02"); !slices.Equal(had, want) {
				t.Fatalf("kept before the change: %v, want %v", had, want)
			}
			c.change(e, f)
			if v := e.svc.openView(t.Context()); v == nil { // the next read
				t.Fatal("no view")
			}
			left := keptParts(e)
			var gone []partKey
			for _, k := range had {
				if !slices.Contains(left, k) {
					gone = append(gone, k)
				}
			}
			if !slices.Equal(gone, c.want) {
				t.Errorf("retired %v, want %v", gone, c.want)
			}
		})
	}
}

// The step of a fix block is chosen by the versions that fix its CVEs: a pull that moves one retires the step, though no match has run
// since.
func TestDisplayKept_AFixStepFollowsTheVersionsThatFixItsCVEs(t *testing.T) {
	t.Parallel()
	e, f := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	fixedIn := func(cve string, rs ...VersionRange) {
		for i := range f.vulns {
			if f.vulns[i].CVE == cve {
				f.vulns[i].Affected = nil
				for _, r := range rs {
					f.vulns[i].Affected = append(f.vulns[i].Affected, Affected{CPE: "cpe:2.3:a:quillfeather:mail:*:*:*:*:*:*:*:*", Range: r})
				}
			}
		}
		f.pull(cve)
	}
	steps := func(tx func(context.Context, func(context.Context) error) error) (out []string) {
		t.Helper()
		if err := tx(t.Context(), func(ctx context.Context) error {
			gs, err := e.svc.lineGroups(ctx, ListFilter{})
			for _, g := range gs {
				out = append(out, g.Key+" in "+g.StepFix.Version)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	fixedIn(cveCovered, VersionRange{EndExcl: "115.20.0"})
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	was := steps(e.svc.displayTx)
	fixedIn(cveAnchor, VersionRange{EndExcl: "115.12.0"}, VersionRange{StartIncl: "115.13.0", EndExcl: "115.22.0"}) // the release that fixed the other is affected
	now := steps(e.svc.readTx)
	if slices.Equal(was, now) {
		t.Fatalf("the steps are %v before and after: this test proves nothing", was)
	}
	if shown := steps(e.svc.displayTx); !slices.Equal(shown, now) {
		t.Errorf("the page shows %v, want %v", shown, now)
	}
}

// What requests ask for keeps nothing of its own: a device that does not exist, or has no question, has no part; and a part no read is
// served any more goes with the next renewal.
func TestDisplayKept_OnlyPartsInUseStay(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	for i := range 20 {
		if _, err := e.svc.Possible(t.Context(), PossibleFilter{Device: "no-such-device-" + strconv.Itoa(i)}, Page{Limit: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if got := keptParts(e); len(got) != 0 {
		t.Errorf("%v kept for devices that do not exist", got)
	}
	if err := e.svc.displayTx(t.Context(), func(ctx context.Context) error { // the blocks of an ignored device: no renewal computes them
		_, err := e.svc.lineGroups(ctx, ListFilter{Device: "pc-01"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.svc.display.parts[partKey{partIgnoredSteps, "pc-01"}] = e.svc.display.parts[partKey{partSteps, "pc-01"}]
	e.advance(displayMax)
	if err := e.svc.KeepDisplay(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, want := keptParts(e), []partKey{{partItems, "pc-01"}, {partSteps, "pc-01"}}; !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
}

// A part older than displayMax is not served, whatever changed.
func TestDisplayKept_AnOldPartIsComputedAgain(t *testing.T) {
	t.Parallel()
	e, f := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	possibleRows(t, e)
	was := f.reads
	e.advance(displayMax)
	possibleRows(t, e)
	if f.reads == was {
		t.Error("the next read used the part kept before")
	}
}

// partsNotRead are the tables of this module no kept derivation reads, with why: a new table is classified here or in partTables
// before it ships.
var partsNotRead = map[string]string{
	"fnd_coverage_run":       "the passes' counts, for the coverage page",
	"fnd_device_check":       "when a device was last matched, shown beside the lists",
	"fnd_finding_event":      "a finding's history; its state is its own row",
	"fnd_first_check":        "names the first-match check linked: read through the identities (identityCache.drop)",
	"fnd_identity":           "names the AI identified: read through the identities (identityCache.drop)",
	"fnd_identity_confirmed": "names a person confirmed: read through the identities (identityCache.drop)",
	"fnd_overview_kept":      "Home's answer of the last run",
	"fnd_reach_run":          "the audit of the exploited list, no device's data",
	"fnd_reads_kept":         "the lists' answers of the last run",
	"fnd_verdict":            "the decided pairs, for the coverage",
	"fnd_version_skip":       "the version questions a person skipped, read with each list",
}

func TestDisplayPartsCoverTheTables(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rows, err := e.db.Reader().QueryContext(t.Context(), `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'fnd\_%' ESCAPE '\'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		seen[n] = true
		if _, read := partTables[n]; read == (partsNotRead[n] != "") {
			t.Errorf("%s is in partTables: %v, and in partsNotRead: %v; say whether the kept parts read it", n, read, !read)
		}
	}
	for n := range partTables {
		if !seen[n] {
			t.Errorf("partTables names %s, which is no table", n)
		}
	}
}

// A person ignores a device: its rows are gone at the next read, before any event is handled.
func TestDisplayKept_AnIgnoredDeviceLeavesAtOnce(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered)
	if rows, _ := possibleRows(t, e); len(rows) != 2 {
		t.Fatalf("%d rows, want one a device", len(rows))
	}
	e.inv.mu.Lock()
	e.inv.ignored = map[string]bool{"pc-02": true}
	e.inv.mu.Unlock()
	if rows, _ := possibleRows(t, e); len(rows) != 1 {
		t.Errorf("%d rows after a device was ignored, want 1", len(rows))
	}
}

// A page that opened its read before a person's write must not leave its older answer for the reads after the write: a read whose
// transaction began before the state moved keeps nothing, and one inside such a read keeps nothing either.
func TestDisplayKept_AnOlderTransactionKeepsNothing(t *testing.T) {
	t.Parallel()
	for name, inside := range map[string]bool{"a page's read": false, "a page's read inside an earlier one": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, _ := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
			accept := acceptance(t, e)
			older := func(ctx context.Context) error {
				items, err := e.svc.possibleItemsOf(ctx, "", false)
				if err == nil && (len(items) != 1 || items[0].Deferred == nil) {
					t.Errorf("inside the older read: %+v, want its own state, the CVE still under the finding's update", items)
				}
				return err
			}
			read := e.svc.displayTx
			if inside {
				read = e.svc.readTx
			}
			if err := read(t.Context(), func(ctx context.Context) error {
				if _, err := e.svc.listRows(ctx, ListFilter{}, []string{"pc-01"}); err != nil { // the transaction's snapshot is taken
					return err
				}
				accept()
				if inside {
					return e.svc.displayTx(ctx, older)
				}
				return older(ctx)
			}); err != nil {
				t.Fatal(err)
			}
			if rows, _ := possibleRows(t, e); rows["pc-01|"+cveCovered].Deferred != nil {
				t.Error("after the finding was accepted its update still covers the CVE: the older read's answer was kept for the new state")
			}
		})
	}
}

// A page's read is told of every change from before its transaction begins: a write that lands while the read is being opened, or at any
// step of it, is never lost to the reads after it.
func TestDisplayKept_AWriteWhileAReadOpensIsNotLost(t *testing.T) {
	t.Parallel()
	for n := range 3 { // the write lands when the inventory is asked for the ignored devices the n-th time; the first is the read's opening
		e, _ := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
		e.svc.cfg.Inventory = &writesWhenAsked{Inventory: e.svc.cfg.Inventory, after: n, do: acceptance(t, e)}
		read := func() (deferred bool) {
			if err := e.svc.displayTx(t.Context(), func(ctx context.Context) error {
				items, err := e.svc.possibleItemsOf(ctx, "", false)
				deferred = len(items) == 1 && items[0].Deferred != nil
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return deferred
		}
		if first := read(); n == 0 && first {
			t.Error("the read that was opening shows the state before the write")
		}
		for e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`) > 0 { // one read asks fewer times: the next ones do
			read()
		}
		if read() {
			t.Errorf("the write at the inventory's answer %d: the reads after it show the state before", n+1)
		}
	}
}

// acceptance is a person's write that accepts the risk of pc-01's finding, so its update covers no CVE any more.
func acceptance(t *testing.T, e *env) func() {
	id := anchorID(t, e, "pc-01")
	return func() {
		if _, _, err := e.svc.Handle(t.Context(), []string{id}, ResolutionAccepted, "The vendor fix waits for the next window.", dayOf(t0).AddDate(0, 1, 0), "ana@example.com"); err != nil {
			t.Error(err)
		}
	}
}

// writesWhenAsked is the inventory of a test that writes while it is asked for the ignored devices, once, after that many answers.
type writesWhenAsked struct {
	Inventory
	after int
	do    func()
}

func (w *writesWhenAsked) IgnoredIDs(ctx context.Context) ([]string, error) {
	ids, err := w.Inventory.IgnoredIDs(ctx)
	if w.after--; w.after == -1 {
		w.do()
	}
	return ids, err
}

// The reads that decide what is written never see a kept value.
func TestDisplayKept_DecidingReadsCompute(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	cards, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil || len(cards.Items) != 1 || len(cards.Items[0].Blocks) != 1 {
		t.Fatalf("by device: %+v %v", cards, err)
	}
	b := cards.Items[0].Blocks[0]
	kept := e.svc.display.parts[partKey{partSteps, "pc-01"}].steps
	for k, v := range kept { // a kept value that is wrong
		v.block, v.step = "wrong", "wrong"
		kept[k] = v
	}
	if ids, err := e.svc.FixFindings(t.Context(), "pc-01", "s-pc-01", b.Fix.Key); err != nil || len(ids) != 1 {
		t.Errorf("the findings a person's handle closes: %v %v, want the block's one finding, read from the database", ids, err)
	}
	if shown, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax}); err != nil || shown.Items[0].Blocks[0].Fix.Key != "wrong" {
		t.Errorf("the list did not read the kept value (%v): this test proves nothing", err)
	}
}

// Whether a page could not be read is this process's memory and never kept.
func TestDisplayKept_UnreadPagesShowAtOnce(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	read := func() (out PossibleItem) {
		t.Helper()
		if err := e.svc.displayTx(t.Context(), func(ctx context.Context) error {
			items, err := e.svc.possibleItemsOf(ctx, "", false)
			if err == nil {
				out = items[0]
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	it := read()
	if it.Question.CheckKey == "" || it.Unread {
		t.Fatalf("the item: %+v", it)
	}
	e.svc.markUnread([]string{it.Question.CheckKey}, true, e.svc.now())
	if !read().Unread {
		t.Error("the page that could not be read does not show")
	}
	e.svc.markUnread([]string{it.Question.CheckKey}, false, e.svc.now())
	if read().Unread {
		t.Error("the page read since still shows as unread")
	}
}

// Two devices can hold the same CVE on no software line (the network OS a device states). A finding on one never hides the question of
// the other, whichever way the list is read.
func TestPossible_AFindingHidesOnlyItsOwnDevicesQuestion(t *testing.T) {
	t.Parallel()
	e, _ := coveredWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered)
	had, err := e.svc.findingKeys(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !had[deviceLineKey("pc-01", cveAnchor, "s-pc-01")] || had[deviceLineKey("pc-02", cveAnchor, "s-pc-01")] {
		t.Errorf("finding keys %v: want each on its own device", had)
	}
}

// Readers of one state share one computation; one that leaves stops waiting; a failed computation is no answer for the others.
func TestDisplayPart_ReadersShareOneComputation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, v := keptOnly()
		k := partKey{partSteps, "pc-01"}
		release := make(chan error)
		calls := 0
		slow := func(ctx context.Context) (*displayPart, error) {
			calls++
			if err := <-release; err != nil {
				return nil, err
			}
			return stepOf("shared")(ctx)
		}
		var wg sync.WaitGroup
		got := make([]*displayPart, 3)
		for i := range got {
			wg.Go(func() { got[i], _ = s.part(t.Context(), v, k, slow) })
		}
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := s.part(ctx, v, k, slow); !errors.Is(err, context.Canceled) {
			t.Errorf("a reader that left: %v", err)
		}
		release <- nil
		wg.Wait()
		if calls != 1 || stepName(got[0]) != "shared" || got[1] != got[0] || got[2] != got[0] {
			t.Errorf("%d computations gave %v, want one for all", calls, got)
		}

		failed := errors.New("no")
		k.device = "pc-02"
		wg.Go(func() {
			if _, err := s.part(t.Context(), v, k, slow); !errors.Is(err, failed) {
				t.Errorf("the computing reader: %v, want its failure", err)
			}
		})
		synctest.Wait()
		wg.Go(func() {
			if p, err := s.part(t.Context(), v, k, stepOf("own")); stepName(p) != "own" || err != nil {
				t.Errorf("the waiting reader: %q %v, want its own computation", stepName(p), err)
			}
		})
		synctest.Wait()
		release <- failed
		wg.Wait()
		if p, err := s.part(t.Context(), v, k, stepOf("again")); stepName(p) != "own" || err != nil {
			t.Errorf("after a failure: %q %v, want what the waiting reader computed", stepName(p), err)
		}
	})
}

// A change told while a part is computed: the read keeps nothing of the devices it concerns, and does not wait for another read's.
func TestDisplayPart_AChangeMeanwhileKeepsNothing(t *testing.T) {
	t.Parallel()
	s, v := keptOnly()
	compute := func(name string, c partChange) func(ctx context.Context) (*displayPart, error) {
		return func(ctx context.Context) (*displayPart, error) {
			readsCVEs(ctx, []string{cveAnchor})
			s.display.changed(c)
			return stepOf(name)(ctx)
		}
	}
	for name, c := range map[string]partChange{"its device": {devices: setOf([]string{"pc-01"})}, "its CVE": {cves: setOf([]string{cveAnchor, cveCovered})}} {
		k := partKey{partSteps, "pc-01"}
		if p, err := s.part(t.Context(), v, k, compute(name, c)); stepName(p) != name || err != nil {
			t.Fatal(stepName(p), err)
		}
		if s.display.parts[k] != nil {
			t.Errorf("%s changed while the part was computed, and it was kept", name)
		}
	}
	other := partKey{partSteps, "pc-02"}
	if _, err := s.part(t.Context(), v, other, stepOf("other")); err != nil || s.display.parts[other] == nil {
		t.Errorf("the part of a device no change concerned was not kept (%v)", err)
	}
	s.display.building[partKey{partSteps, "pc-01"}] = make(chan struct{}) // another read computes pc-01, never ending here
	if p, err := s.part(t.Context(), v, partKey{partSteps, "pc-01"}, stepOf("own")); stepName(p) != "own" || err != nil {
		t.Errorf("a read older than a change of the device: %q %v, want its own computation at once", stepName(p), err)
	}
}

// A part another read computed after a change is not served to a read older than the change: one page never mixes two states. And a part
// whose reader left while it was computed is no one's.
func TestDisplayPart_AnOlderReadIsNotServedANewerPart(t *testing.T) {
	t.Parallel()
	s, older := keptOnly()
	k := partKey{partSteps, "pc-01"}
	for name, c := range map[string]partChange{"its device": {devices: setOf([]string{"pc-01"})}, "its CVE": {cves: setOf([]string{cveAnchor})}} {
		s.display.changed(c)
		newer := &displayView{}
		s.display.views[newer] = true
		after := func(ctx context.Context) (*displayPart, error) {
			readsCVEs(ctx, []string{cveAnchor})
			return stepOf("after")(ctx)
		}
		if p, err := s.part(t.Context(), newer, k, after); stepName(p) != "after" || err != nil || s.display.parts[k] == nil {
			t.Fatalf("%s changed: the newer read got %q (%v), kept %v", name, stepName(p), err, s.display.parts[k] != nil)
		}
		if p, err := s.part(t.Context(), older, k, stepOf("before")); stepName(p) != "before" || err != nil {
			t.Errorf("%s changed: the older read got %q (%v), want its own state's", name, stepName(p), err)
		}
	}
	ctx, leave := context.WithCancel(t.Context())
	left := partKey{partSteps, "pc-02"}
	if _, err := s.part(ctx, &displayView{}, left, func(ctx context.Context) (*displayPart, error) { leave(); return stepOf("cut short")(ctx) }); err != nil || s.display.parts[left] != nil {
		t.Errorf("the part of a reader that left was kept (%v)", err)
	}
}

// The lists and Home's overview that are kept in the background do not take an incomplete answer either: the one before stays, and the
// next computation replaces it.
func TestDisplayKept_TheKeptListsRefuseAnIncompleteAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
		*e.clock = time.Now()
		fh := NewFindingHandlers(t.Context(), e.svc, e.inv, f, nil)
		fh.StartKept(t.Context())
		synctest.Wait()
		deferred := func() int {
			t.Helper()
			out, _, err := keptRead[oas.FindingsGetFindingsPossibleOK](t.Context(), fh, keptPossible, possibleArgs{P: Page{Limit: PageMax}})
			if err != nil {
				t.Fatal(err)
			}
			return out.Counts.Deferred
		}
		if n := deferred(); n != 1 {
			t.Fatalf("%d deferred, want 1", n)
		}
		var fails atomic.Int32
		f.askFirst(func(context.Context) error { fails.Add(1); return errors.New("disk I/O error") })
		f.pull() // the device's part is computed again
		e.svc.changed(t.Context())
		<-time.After(overviewQuiet)
		synctest.Wait()
		if n := deferred(); n != 1 || fails.Load() == 0 {
			t.Fatalf("%d deferred after %d failed reads, want the answer kept before", n, fails.Load())
		}
		f.askFirst(nil)
		<-time.After(keptBackoffMax)
		synctest.Wait()
		if n := deferred(); n != 1 {
			t.Fatalf("%d deferred once the read works again, want 1", n)
		}
	})
}

// Whatever happens to the findings, the feeds, the devices and the readings, in whatever order, a read that shows the lists from the
// kept parts gives what a read that computes them from the database gives.
func TestDisplayKept_TheShownAnswerIsAlwaysTheComputedOne(t *testing.T) {
	t.Parallel()
	for seed := range uint64(4) {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			t.Parallel()
			rnd := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // a seeded sequence of test cases
			devices := []string{"pc-01", "pc-02", "pc-03", "pc-04"}
			cves := []string{cveAnchor, cveCovered, cveKEV, cveSignalled, cveLaterFix, cveUnsupported, cveThroughTarget, cveNoEnd, cveEveryVersion, cveListedAbove}
			e, f := keptWorld(t, devices, cves...)
			ctx := t.Context()
			fh := NewFindingHandlers(ctx, e.svc, e.inv, f, nil)
			pick := func(xs []string) string { return xs[rnd.IntN(len(xs))] }
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			question := func() (q Question, ok bool) { // a question a check or a reading could answer
				qs, err := e.svc.openQuestions(ctx, "")
				must(err)
				qs = slices.DeleteFunc(qs, func(q Question) bool { return q.CheckKey == "" || q.Detail.Check == nil })
				if len(qs) == 0 {
					return Question{}, false
				}
				return qs[rnd.IntN(len(qs))], true
			}
			hash := func(n int) string { return strings.Repeat(strconv.FormatInt(int64(n%16), 16), 64) }
			ranged := func(c string) { // c is fixed in another release, and a branch of its own may still hold the first one's
				i := slices.IndexFunc(f.vulns, func(v Vuln) bool { return v.CVE == c })
				cpe, fixed := "cpe:2.3:a:quillfeather:mail:*:*:*:*:*:*:*:*", 10+rnd.IntN(9)
				f.vulns[i].Affected = []Affected{{CPE: cpe, Range: VersionRange{EndExcl: "115." + strconv.Itoa(fixed) + ".0"}}}
				if rnd.IntN(2) == 0 {
					f.vulns[i].Affected = append(f.vulns[i].Affected, Affected{CPE: cpe, Range: VersionRange{StartIncl: "115." + strconv.Itoa(fixed+1) + ".0", EndExcl: "115." + strconv.Itoa(fixed+3) + ".0"}})
				}
			}
			for _, c := range []string{cveCovered, cveLaterFix, cveNoEnd} { // several fixes of one line: which one the line's step names is judged
				ranged(c)
			}
			f.pull()
			if _, err := e.svc.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			moves := []struct {
				name string
				do   func()
			}{
				{"a person decides a finding", func() {
					var id, state string
					if e.db.Reader().QueryRowContext(ctx, `SELECT id, state FROM fnd_finding ORDER BY id LIMIT 1 OFFSET ?`, rnd.IntN(4)).Scan(&id, &state) != nil {
						return
					}
					if state == string(StateOpen) {
						_, _, err := e.svc.Handle(ctx, []string{id}, ResolutionAccepted, "Waits for the next window.", dayOf(e.svc.now()).AddDate(0, 1, 0), "ana@example.com")
						must(err)
						return
					}
					_, err := e.svc.Reopen(ctx, id, "Looked at it again.", "ana@example.com")
					must(err)
				}},
				{"a pull changes a CVE", func() {
					c := pick(cves)
					switch rnd.IntN(8) {
					case 0:
						f.signalled[c] = !f.signalled[c]
					case 1:
						f.unsupported[c] = !f.unsupported[c]
					case 2:
						f.unlisted[c] = !f.unlisted[c]
					default:
						ranged(c)
					}
					f.pull(c)
				}},
				{"a pull changes nothing the box asks about", func() { f.pull("CVE-2024-77009") }},
				{"a device's software moves", func() {
					id := pick(devices)
					e.inv.mu.Lock()
					a := e.inv.match[id]
					a.Software = []Software{quillAt("s-"+id, "115."+strconv.Itoa(8+rnd.IntN(10))+".0")}
					e.inv.match[id] = a
					e.inv.mu.Unlock()
					fh.DevicesChanged(ctx, id)
				}},
				{"a device is matched again", func() { _, err := e.svc.OnMatchChanged(ctx, pick(devices)); must(err) }},
				{"every device is matched again", func() { _, err := e.svc.Reconcile(ctx); must(err) }},
				{"a person ignores a device, or stops", func() {
					id := pick(devices)
					e.inv.mu.Lock()
					defer e.inv.mu.Unlock()
					if e.inv.ignored == nil {
						e.inv.ignored = map[string]bool{}
					}
					if e.inv.ignored[id] {
						delete(e.inv.ignored, id)
					} else {
						e.inv.ignored[id] = true
					}
				}},
				{"a check answers", func() {
					if q, ok := question(); ok {
						c := Check{Key: q.CheckKey, CVE: q.CVE, ID: *q.Detail.Check, DecidedBy: DecidedAI, Verdict: []string{VerdictNotAffected, VerdictAffected}[rnd.IntN(2)],
							Confidence: ConfidenceLikely, Reason: "The page says so.", Quote: "As stated.", Sources: []CheckSource{{URL: "https://example.com/advisory", Status: "ok", Cited: true}},
							Model: "m", Profile: "p", CheckedBy: "ana@example.com", CheckedAt: e.svc.now()}
						must(e.db.Write(ctx, func(tx *sql.Tx) error { return insertCheck(ctx, tx, c) }))
					}
				}},
				{"the AI reads a line", func() {
					if q, ok := question(); ok {
						n := rnd.IntN(1000)
						id := q.Detail.Check
						st := LineStatement{Key: hash(n), CVE: q.CVE, Product: id.Product, Line: id.Line, StatedLine: id.Line, RecordHash: cmpNonEmpty(id.Record, hash(1)), PageHash: hash(n / 16),
							Status: []string{StatementAffected, StatementNotAffected, StatementUnsure}[rnd.IntN(3)], Quote: "As stated.", QuoteFound: true, Model: "m", Profile: "p",
							AskedBy: SystemUser, AskedAt: e.svc.now(), SeenAt: e.svc.now()}
						must(e.db.Write(ctx, func(tx *sql.Tx) error { return storeStatement(ctx, tx, st) }))
					}
				}},
				{"a reading is taken back", func() {
					must(e.db.Write(ctx, func(tx *sql.Tx) error {
						_, err := tx.ExecContext(ctx, `DELETE FROM fnd_line_statement WHERE rowid IN (SELECT rowid FROM fnd_line_statement ORDER BY rowid LIMIT 1)`)
						return err
					}))
				}},
				{"the AI names a program, or does not", func() {
					r := identityRow{Publisher: "quillfeather", Name: pick([]string{"mail", "calendar"}), Kind: "ai", Choice: ChoiceNone, Model: "m", By: SystemUser, At: e.svc.now()}
					if rnd.IntN(3) > 0 {
						r.Choice, r.Fit, r.Vendor, r.Product = ChoiceProduct, MatchExact, "quillfeather", pick([]string{"mail", "mail_server"})
					}
					must(e.svc.storeIdentities(ctx, []identityRow{r}))
				}},
				{"time passes", func() { e.advance(time.Duration(rnd.IntN(90)) * time.Second) }},
			}
			direct := func(ctx context.Context, fn func(ctx context.Context) error) error { return e.svc.readTx(ctx, fn) }
			var history []string
			var last [4]any
			moved := map[int]int{} // how often each answer changed: a move that changes nothing tests nothing
			for range 80 {
				m := moves[rnd.IntN(len(moves))]
				m.do()
				history = append(history, m.name)
				if rnd.IntN(3) == 0 {
					must(e.svc.KeepDisplay(ctx))
				}
				for _, device := range []string{"", pick(devices)} {
					read := func(tx func(context.Context, func(ctx context.Context) error) error) (out [4]any) {
						must(tx(ctx, func(ctx context.Context) error {
							for i, review := range []bool{false, true} {
								items, err := e.svc.possibleItemsOf(ctx, device, review)
								if err != nil {
									return err
								}
								out[i] = items
							}
							for i, ignored := range []bool{false, true} {
								gs, err := e.svc.lineGroups(ctx, ListFilter{Device: device, Ignored: ignored})
								if err != nil {
									return err
								}
								out[2+i] = gs
							}
							return nil
						}))
						return out
					}
					computed, shown := read(direct), read(e.svc.displayTx)
					for i := range computed {
						if device == "" && !reflect.DeepEqual(computed[i], last[i]) {
							moved[i]++
						}
					}
					if device == "" {
						last = computed
					}
					for i, what := range []string{"possible CVEs", "possible CVEs with the older readings' questions", "fix blocks", "fix blocks of ignored devices"} {
						if !reflect.DeepEqual(computed[i], shown[i]) {
							t.Fatalf("device %q, %s: shown\n%+v\ncomputed\n%+v\nafter %s", device, what, shown[i], computed[i], strings.Join(history, "; "))
						}
					}
				}
			}
			if len(keptParts(e)) == 0 || moved[0] < 10 || moved[1] < 10 || moved[2] < 10 || moved[3] < 3 {
				t.Errorf("the answers changed %v times, and %d parts are kept: this test proves little", moved, len(keptParts(e)))
			}
		})
	}
}

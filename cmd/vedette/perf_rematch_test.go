//go:build perf

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

// TestPerfRematchAll matches every device of a copy of a filled box database (VEDETTE_PERF_DB, copied first: the original is never
// written) the way an inventory change does (OnMatchChanged), times each match, and writes to VEDETTE_PERF_DUMP what the matches
// decided: each device's match set (a hash of every entry) and its findings and questions, in a stable order and without the times a
// write stamps. Two builds that decide alike write the same file. VEDETTE_PERF_PASSES runs the pass more than once (the later passes
// find the kept entries warm). VEDETTE_PERF_NOW (unix seconds) starts the clock at that moment, the time the copy was taken, so a
// match reads the copy as on that day (which reading is the latest, whether a feed is fresh) and a run on a later day decides the same.
// Before the match, the stored CVE records another reader read are read again with this build's (RereadStoredRecords), so a change of
// the reader shows in the dump, and the inventory's catalogue pass runs as at the box's start (ReidentifyLines), so a change of how a
// reading or a device's statement is identified shows too. Measurement only.
// perfClock is time.Now with no setting, else a clock that starts at the given unix second and runs on from there.
func perfClock(setting string) (func() time.Time, error) {
	if setting == "" {
		return time.Now, nil
	}
	sec, err := strconv.ParseInt(setting, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("VEDETTE_PERF_NOW %q: want unix seconds: %w", setting, err)
	}
	at, start := time.Unix(sec, 0), time.Now()
	return func() time.Time { return at.Add(time.Since(start)) }, nil
}

func TestPerfRematchAll(t *testing.T) {
	src := os.Getenv("VEDETTE_PERF_DB")
	if src == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	path := filepath.Join(t.TempDir(), "rematch.db")
	copyFile(t, src, path)
	clock, err := perfClock(os.Getenv("VEDETTE_PERF_NOW"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	db, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := migrateAll(ctx, db, wiredModules()); err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	aud := audit.New(nil)
	reg, err := modreg.New(ctx, modreg.Config{DB: db, Audit: aud, Manifests: modules.Manifests, Version: version, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	d := deps{Log: log, DB: db, Reg: reg, Secrets: sec, Audit: aud, Clock: clock, Bus: newTestBus(t, db, log)}
	d.Inventory = newInventory(&d)
	fs, err := feedsService(d)
	if err != nil {
		t.Fatal(err)
	}
	// as buildServices does before findings: the Windows releases the feed stored (newer than core/winrel's table) are known to the
	// match, or a device on such a release reads as an unknown build
	if err := fs.LearnWindowsReleases(ctx); err != nil {
		t.Fatal(err)
	}
	// as the pull does after a reader change: the stored CVE records read again with this build's reader from the copies the box keeps
	// (no download), so a build that reads records differently shows what that does to the findings; a copy whose records were all read
	// by this build's reader is left alone. The releases are learned first, as the box does at start, and again after, as after a pull.
	t0 := time.Now()
	reader, before, reread, skipped, err := fs.RereadStoredRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("re-read: reader=%s; %d stored records read again in %v; readers before: %v; feed off: %v",
		reader, reread, time.Since(t0).Round(time.Second), before, skipped)
	if err := fs.LearnWindowsReleases(ctx); err != nil {
		t.Fatal(err)
	}
	// as the job catalogue-reidentify does at the box's start: the stored lines identified, and the statements the devices made read
	// again, by this build's code (INV-58), so a build that identifies a reading or a statement differently shows it in the dump
	t0 = time.Now()
	if err := d.Inventory.ReidentifyLines(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("catalogue pass: %v", time.Since(t0).Round(time.Millisecond))
	inv := findingsInventory{d.Inventory}
	// the age of a feed is read on the test's clock too: a distribution's data counts as too old after DistroFreshAge, and a copy a few
	// days old would otherwise answer differently from one run to the next
	feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{now: clock}}
	svc, err := findings.NewService(findings.ServiceConfig{DB: db, Audit: aud, Inventory: inv, Feeds: feed, Log: log, Clock: clock, SafeCheck: safeCheckFor})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetChecker(perfChecker{possibleChecker{feeds: fs.Store(), reg: reg, records: &recordCache{}}})
	ids, err := inv.AssetIDs(ctx) // inventory's devices (only inventory reads its tables)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	passes := 1
	if n, err := fmt.Sscan(os.Getenv("VEDETTE_PERF_PASSES"), &passes); n != 1 || err != nil || passes < 1 {
		passes = 1
	}
	for p := range passes {
		var total time.Duration
		var slow []string
		for _, id := range ids {
			t0 := time.Now()
			if _, err := svc.OnMatchChanged(ctx, id); err != nil && !strings.Contains(err.Error(), "unknown") {
				t.Fatalf("pass %d, %s: %v", p+1, id, err)
			}
			took := time.Since(t0)
			total += took
			slow = append(slow, fmt.Sprintf("%s=%dms", id, took.Milliseconds()))
		}
		t.Logf("pass %d: %d devices, %v; %s", p+1, len(ids), total.Round(time.Millisecond), strings.Join(slow, " "))
	}
	out := os.Getenv("VEDETTE_PERF_DUMP")
	if out == "" {
		return
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	w := bufio.NewWriter(f)
	for _, id := range ids { // each device's match set as the next match reads it
		a, ok, err := inv.MatchInput(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue
		}
		pinned := queryStrings(t, db, `SELECT DISTINCT cve FROM fnd_finding WHERE asset_id = ? ORDER BY cve`, id)
		vulns, err := feed.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{a}, pinned))
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(vulns, func(x, y findings.Vuln) int { return strings.Compare(x.CVE, y.CVE) })
		h := sha256.New()
		for _, v := range vulns {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = h.Write(b)
			_, _ = h.Write([]byte{'\n'})
		}
		_, _ = fmt.Fprintf(w, "set %s %d %s\n", id, len(vulns), hex.EncodeToString(h.Sum(nil)))
	}
	// what the matches wrote, without the times a write stamps and without the ids of the rows they created (a new row's id is new)
	dumpRows(t, db, w, "finding", `SELECT asset_id, cve, ifnull(software_id, ''), detected, basis, verified, range_origin, ifnull(matched_version, ''),
fix_kind, ifnull(fix_version, ''), ifnull(fix_ref, ''), fix_key, fix_channel, ifnull(json_remove(evidence, '$.checked_at'), ''), state, ifnull(resolution, ''), ifnull(via, ''),
ifnull(resolved_by, ''), ifnull(from_version, ''), ifnull(to_version, ''), urgency FROM fnd_finding ORDER BY asset_id, cve, ifnull(software_id, '')`)
	dumpRows(t, db, w, "question", `SELECT asset_id, ifnull(software_id, ''), ifnull(cve, ''), kind, ifnull(detail, '') FROM fnd_question
ORDER BY asset_id, ifnull(software_id, ''), ifnull(cve, ''), kind, ifnull(detail, '')`)
	// the pair states the match pass stores (the matches above do not count the coverage): one pass after the rows above are dumped,
	// as the box's first pass after a start, which matches every device in full
	t0, passStart := time.Now(), clock().UTC().Truncate(time.Millisecond)
	if _, err := svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	cov, complete, err := svc.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var rows, devices int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*), count(DISTINCT asset_id) FROM fnd_verdict`).Scan(&rows, &devices); err != nil {
		t.Fatal(err)
	}
	t.Logf("match pass: %v; coverage of %d devices, %d pairs (complete %v); stored pair states: %d rows on %d devices",
		time.Since(t0).Round(time.Millisecond), cov.Devices, cov.Pairs, complete, rows, devices)
	// compared only with the coverage of this pass: one that missed a device records none, and the copy's own last pass is served
	switch {
	case !complete || cov.At.Before(passStart):
		t.Logf("the match pass did not count every device: its stored pair states are not compared with a coverage")
	case rows != cov.Pairs+cov.OutsideWindowPairs:
		t.Errorf("%d stored pair states, the pass counted %d pairs and %d outside the reporting window", rows, cov.Pairs, cov.OutsideWindowPairs)
	}
	logChecks(t, svc, inv, ids)
	dumpRows(t, db, w, "verdict", `SELECT asset_id, software_id, cve, decided_by, affected, cause, detail, gate, gate_cause, gate_by, exploited, no_fix, kernel
FROM fnd_verdict ORDER BY asset_id, software_id, cve`)
	auditPairs(t, svc, db, cov)
	ruleOne(t, inv, ids)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
}

// auditPairs prints, after the match pass, the count checks the findings tests run at the end of every test (findings checkVerdicts):
// the stored undecided pairs whose cause no closed list names, the coverage's installations nothing can judge and the distribution's
// missed pairs, then, from one more pass that matches every device in full with the check on, the related pairs left without a state.
func auditPairs(t *testing.T, svc *findings.Service, db *store.DB, cov findings.Coverage) {
	t.Helper()
	causes := map[string]int{}
	for _, c := range queryStrings(t, db, `SELECT cause FROM fnd_verdict WHERE decided_by = ''`) {
		causes[c]++
	}
	unknown := 0
	for _, c := range slices.Sorted(maps.Keys(causes)) {
		if !findings.StoredCauseKnown(c) {
			unknown += causes[c]
			t.Logf("audit: cause %q on no closed list: %d stored pairs", c, causes[c])
		}
	}
	t.Logf("audit: stored undecided causes on no closed list: %d; undecided by cause: %v", unknown, causes)
	if u, err := json.Marshal(cov.Unjudged); err == nil {
		t.Logf("audit: unjudged %s", u)
	}
	if m, err := json.Marshal(cov.DistroMissed); err == nil {
		t.Logf("audit: distro_missed %s", m)
	}
	t.Logf("audit: coverage pairs %d, outside the reporting window %d (%d CVEs)", cov.Pairs, cov.OutsideWindowPairs, cov.OutsideWindow)
	if id, err := json.Marshal(cov.Identity); err == nil {
		t.Logf("audit: identity %s", id)
	}
	un := svc.UnlinkedNames()
	t.Logf("audit: lines offered for identification: %d %s", len(un), hashOf(un))
	svc.AuditPairs()
	t0 := time.Now()
	if _, err := svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	missing, devices := 0, 0
	for id, pairs := range svc.PairAudit() {
		missing += len(pairs)
		devices++
		t.Logf("audit: device %s: %d related pairs without a state, first %v", id, len(pairs), pairs[:min(len(pairs), 5)])
	}
	t.Logf("audit: related pairs without a state: %d on %d devices (checked in a pass of %v)", missing, devices, time.Since(t0).Round(time.Millisecond))
}

// ruleOne prints the measurement of rule 1 (every statement a device makes about its own system with a version is a stored line),
// after the catalogue pass read every device's statements again: (a) the devices with such a statement no stored line holds, (b) those
// the match stands in a row of its own for (the network OS no line holds), each with its kind, maker, model and statement, never its
// name or address; and (c) the named exceptions with their counts.
func ruleOne(t *testing.T, inv findingsInventory, ids []string) {
	t.Helper()
	var missing, built, modelOnly, guessOnly, agentDistro, cardMaker int
	for _, id := range ids {
		a, ok, err := inv.MatchInput(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue
		}
		kind, maker, model, obs := deviceWords(t, inv, id)
		r := findings.RuleOneOf(a, maker)
		if len(r.Missing) > 0 {
			missing++
			t.Logf("rule 1 (a): %s, maker %q, model %q: statements with a version and no stored line: %q", kind, maker, model, r.Missing)
		}
		if r.BuiltOS {
			built++
			t.Logf("rule 1 (b): %s, maker %q, model %q: the match stands in its network OS row (SNMP %q, announced %v)", kind, maker, model, a.SNMPOS, a.StatedOS)
		}
		var own, card int
		for _, o := range obs {
			switch {
			case o.Field != "vendor":
			case o.Source == "passive" || o.Source == "nmap":
				card++
			default:
				own++
			}
		}
		if own == 0 && card > 0 {
			cardMaker++
		}
		if r.ModelOnly {
			modelOnly++
		}
		if r.GuessOnly {
			guessOnly++
		}
		if r.AgentDistro {
			agentDistro++
		}
	}
	t.Logf("rule 1: (a) devices with a stated system version and no line: %d; (b) devices the match builds an OS row for: %d", missing, built)
	t.Logf("rule 1 (c) named exceptions: model with no stated version %d; only guessed lines %d; maker only from the network card %d; agent machine of a distribution %d",
		modelOnly, guessOnly, cardMaker, agentDistro)
}

// deviceWords is device id's kind, maker and model as inventory reads them, and its observations (never its name or address).
func deviceWords(t *testing.T, inv findingsInventory, id string) (kind, maker, model string, obs []inventory.ObservationRow) {
	t.Helper()
	d, err := inv.inv.Detail(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if v := d.Asset.Vendor; v != nil {
		maker = v.Value
	}
	if m := d.Asset.Model; m != nil {
		model = m.Value
	}
	return d.Asset.Kind, maker, model, d.Observations
}

// logChecks prints each device's check state after the match pass, with its kind, maker and model (never its name or address), so two
// builds' states can be compared device by device.
func logChecks(t *testing.T, svc *findings.Service, inv findingsInventory, ids []string) {
	t.Helper()
	checks, err := svc.DeviceChecks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		c, ok := checks[id]
		if !ok {
			continue
		}
		kind, maker, model, _ := deviceWords(t, inv, id)
		reason := ""
		if c.Reason != nil {
			reason = *c.Reason
		}
		t.Logf("check: %s|%s|%s|%s|%s|%s", id, c.State, reason, kind, maker, model)
	}
}

// hashOf is a short hash of list, to compare two runs' lists without printing their names.
func hashOf(list []string) string {
	h := sha256.Sum256([]byte(strings.Join(list, "\n")))
	return hex.EncodeToString(h[:8])
}

// perfChecker is the possible-findings checker of the measurement: no AI module runs, so nothing is asked of it or held by it.
type perfChecker struct{ possibleChecker }

func (perfChecker) AskStates(context.Context, string, []findings.AskQuery) (map[string]findings.AskState, error) {
	return map[string]findings.AskState{}, nil
}

func (perfChecker) AskHeld(context.Context, string, []string) (map[string]findings.AskState, error) {
	return map[string]findings.AskState{}, nil
}

func dumpRows(t *testing.T, db *store.DB, w io.Writer, kind, q string) {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	vals := make([]sql.NullString, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = v.String
		}
		_, _ = fmt.Fprintf(w, "%s %s\n", kind, strings.Join(parts, "\x1f"))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func queryStrings(t *testing.T, db *store.DB, q string, args ...any) []string {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

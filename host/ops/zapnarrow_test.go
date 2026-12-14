package ops

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
	"github.com/knt048/vedette/host/server/servertest"
)

// The deep-scan settings of a target, as zap.baseline and zap.active take them (args.settings): rule classes turned off (no_dos,
// no_change), web paths to skip (skip_paths) and the gentle speed. Each only narrows what the run does; the host builds every pattern itself from
// validated prefixes, and the disruptive rules run as core asks.

// The rules of the split that request fixed file names (not a page the spider found): ZAP does not apply the context's excludes to
// them, so a run with paths to skip leaves them out.
var zapFixedPathRules = []int{10045, 40028, 40029, 40032, 40034, 40035, 40042}

// The disruptive rules per class: denial of service, and the checks that may change data (with the ones that make the server fetch
// something elsewhere).
var (
	zapDoSRules    = []int{20015, 30001, 30002, 40019, 40020, 40021, 40022, 40044}
	zapChangeRules = []int{7, 40014, 40016, 40017, 90026, 90034}
)

type narrowResult struct {
	Skipped []int `json:"skipped_rules"`
	Cut     bool  `json:"cut_short"`
}

const zapPerson = "exposure:admin@example.com"

type zapAuthz struct {
	*zapWorld
	h *servertest.Harness
}

// newZapAuthz is a host with every command behind its socket.
func newZapAuthz(t *testing.T) *zapAuthz {
	t.Helper()
	w := newZapWorld(t, Deps{})
	w.report = cleanZapReport()
	return &zapAuthz{zapWorld: w, h: servertest.Start(t, w.o.Commands())}
}

func zapReqID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// call sends one command and follows its run to its end.
func (a *zapAuthz) call(cmd string, args any, actor string) (api.Run, error) {
	a.t.Helper()
	run, err := a.h.Client.Run(a.t.Context(), cmd, args, zapReqID(a.t), actor)
	for err == nil && !run.Status.Terminal() {
		select {
		case <-a.t.Context().Done():
			return run, a.t.Context().Err()
		case <-time.After(2 * time.Millisecond):
		}
		run, err = a.h.Client.GetRun(a.t.Context(), run.RunID)
	}
	return run, err
}

// activeWith runs zap.active on an IP with the disruptive rules, plus extra wire args.
func (a *zapAuthz) activeWith(extra map[string]any) (narrowResult, string) {
	a.t.Helper()
	args := map[string]any{"url": "https://" + zapTestIP + ":8443/", "host": zapTestIP, "ip": zapTestIP, "port": 8443, "kind": "ip",
		"disruptive": true}
	for k, v := range extra {
		args[k] = v
	}
	run, err := a.call("zap.active", args, zapPerson)
	if err != nil || run.Status != api.StatusSucceeded {
		a.t.Fatalf("zap.active %v: %+v %v", extra, run, err)
	}
	var r narrowResult
	if err := json.Unmarshal(run.Result, &r); err != nil {
		a.t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return r, a.plan
}

func TestZapArgs_SkipPaths(t *testing.T) {
	t.Parallel()
	page := func(paths ...string) api.ZapBaselineArgs {
		return api.ZapBaselineArgs{URL: "https://" + zapTestIP + ":8443/", Host: zapTestIP, IP: zapTestIP, Port: 8443, Kind: api.ZapKindIP, Settings: &api.ZapSettings{SkipPaths: paths}}
	}
	p, err := zapArgs(page("/admin", "/api/v1/delete", "/a-b_c.d~e%20f!&',;=:@"))
	if err != nil || len(p.skip) != 3 {
		t.Fatalf("valid paths refused: %v", err)
	}
	many := make([]string, api.ZapMaxSkipPaths+1)
	for i := range many {
		many[i] = "/p" + strconv.Itoa(i)
	}
	for name, paths := range map[string][]string{
		"no leading slash":   {"admin"},
		"the page itself":    {"/"},
		"a pattern":          {"/admin.*"},
		"a regex anchor":     {"/admin$"},
		"a query":            {"/a?b=1"},
		"a fragment":         {"/a#b"},
		"a space":            {"/a b"},
		"a backslash":        {`/a\b`},
		"a parenthesis":      {"/a(b)"},
		"a control":          {"/a\nb"},
		"a non-ASCII letter": {"/ä"},
		"a repeat":           {"/a", "/a"},
		"too long":           {"/" + strings.Repeat("a", api.ZapMaxSkipPathLen)},
		"too many":           many,
	} {
		_, err := zapArgs(page(paths...))
		var ae *server.ArgsError
		if !errors.As(err, &ae) || ae.Details[0].Field != "args.settings.skip_paths" {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := zapActiveArgs(api.ZapActiveArgs{ZapBaselineArgs: page(paths...)}); err == nil {
			t.Errorf("%s: zap.active took it", name)
		}
	}
}

// A class turned off leaves each of its rules out of the plan, and the result names the rules this page did not run because of the
// settings (core then closes no issue of theirs with this page). Denial of service off keeps the checks that may change data, and
// the reverse; data change off also keeps form posting off and SQL Injection at strength low. Both off is the plan without the
// disruptive rules.
func TestZapActive_ClassesOffLeaveTheirRules(t *testing.T) {
	t.Parallel()
	a := newZapAuthz(t)
	r, plan := a.activeWith(map[string]any{"settings": map[string]any{"no_dos": true}})
	rules := planRules(t, plan)
	for _, id := range zapDoSRules {
		if _, on := rules[id]; on {
			t.Errorf("denial of service off: rule %d runs", id)
		}
		if !slices.Contains(r.Skipped, id) {
			t.Errorf("denial of service off: rule %d is not in skipped_rules %v", id, r.Skipped)
		}
	}
	for _, id := range zapChangeRules {
		if _, on := rules[id]; !on {
			t.Errorf("denial of service off took rule %d of data change", id)
		}
	}
	if rules[zapSQLi] != "medium" || !strings.Contains(plan, "postForm: true") || r.Cut {
		t.Fatalf("denial of service off changed the rest: SQLi %q, cut %v", rules[zapSQLi], r.Cut)
	}

	r, plan = a.activeWith(map[string]any{"settings": map[string]any{"no_change": true}})
	rules = planRules(t, plan)
	for _, id := range zapChangeRules {
		if _, on := rules[id]; on {
			t.Errorf("data change off: rule %d runs", id)
		}
		if !slices.Contains(r.Skipped, id) {
			t.Errorf("data change off: rule %d is not in skipped_rules %v", id, r.Skipped)
		}
	}
	for _, id := range zapDoSRules {
		if _, on := rules[id]; !on {
			t.Errorf("data change off took rule %d of denial of service", id)
		}
	}
	if rules[zapSQLi] != "low" || strings.Contains(plan, "postForm: true") || !slices.Contains(r.Skipped, zapSQLi) {
		t.Fatalf("data change off: SQLi %q, forms posted %v, skipped %v", rules[zapSQLi], strings.Contains(plan, "postForm: true"), r.Skipped)
	}

	_, plan = a.activeWith(map[string]any{"settings": map[string]any{"no_dos": true, "no_change": true}})
	if plan != zapActivePlan(zapActivePage(t, api.ZapKindIP), false) {
		t.Error("both classes off is not the plan without the disruptive rules")
	}
	// without the disruptive rules a class off changes nothing and skips nothing
	p := zapActivePage(t, api.ZapKindIP)
	if zapPlanActive(p, zapActiveOpts{noDoS: true, noChange: true}) != zapActivePlan(p, false) || len(zapSkippedRules(p, zapActiveOpts{noDoS: true, noChange: true})) != 0 {
		t.Error("a class off changed a run without the disruptive rules")
	}
}

// Web paths to skip: the active plan's context excludes each one (anchored to the page's origin, the prefix as written, any case,
// built by the host from the validated prefix), so neither the spider nor the active scan requests a URL under it. The rules that
// request fixed file names are left out (ZAP sends them without asking the context), and named in skipped_rules.
func TestZapActive_SkipPathsAreExcluded(t *testing.T) {
	t.Parallel()
	a := newZapAuthz(t)
	r, plan := a.activeWith(map[string]any{"settings": map[string]any{"skip_paths": []string{"/admin", "/robots.txt", "/a.b"}}})
	ex := planExcludes(t, plan)
	if len(ex) != 4 || ex[0] != zapNeverRE("https://"+zapTestIP+":8443/") {
		t.Fatalf("excludePaths %q", ex)
	}
	ex = ex[1:] // the paths to skip, after the consoles' own exclude
	origin := "https://" + zapTestIP + ":8443"
	for url, want := range map[string]bool{
		origin + "/admin": true, origin + "/admin/users?id=1": true, origin + "/ADMIN/x": true, origin + "/administrator": true,
		origin + "/robots.txt": true, origin + "/a.b/c": true,
		origin + "/": false, origin + "/public/admin": false, origin + "/axb": false, origin + "/x/robots.txt": false,
		"https://" + zapTestIP + ":9443/admin": false,
	} {
		hit := false
		for _, e := range ex {
			if regexp.MustCompile(e).MatchString(url) {
				hit = true
			}
		}
		if hit != want {
			t.Errorf("%s excluded %v, want %v (%q)", url, hit, want, ex)
		}
	}
	rules := planRules(t, plan)
	for _, id := range zapFixedPathRules {
		if _, on := rules[id]; on {
			t.Errorf("paths skipped: rule %d requests fixed file names, and runs", id)
		}
		if !slices.Contains(r.Skipped, id) {
			t.Errorf("paths skipped: rule %d not in skipped_rules %v", id, r.Skipped)
		}
	}
	if _, on := rules[40012]; !on {
		t.Error("paths skipped took a rule that scans the pages the spider found")
	}
	if !strings.Contains(plan, "parseRobotsTxt: false") {
		t.Error("/robots.txt is skipped, but the spider reads it")
	}
	// no path to skip: the plan of before, only the consoles' exclude, no rule skipped
	r, plan = a.activeWith(nil)
	if len(planExcludes(t, plan)) != 1 || len(r.Skipped) != 0 || plan != zapActivePlan(zapActivePage(t, api.ZapKindIP), true) {
		t.Fatalf("without paths to skip the plan changed: skipped %v", r.Skipped)
	}
}

// Every passive pass runs as an Automation Framework plan the host writes, never zap-baseline.py, which has no exclude: the page's
// context with the consoles' and repositories' exclude (and the paths to skip), a spider of one minute on one thread that handles no
// form, the passive rules, and the report, in the passive pass's container (1 GiB). Measured on a test box with a page that links a
// phpMyAdmin with GET links that drop a table and a database, and a /.git/config: zap-baseline.py requested every one of them; the
// plan requested none.
func TestZapBaseline_EveryPassivePassRunsThePlan(t *testing.T) {
	t.Parallel()
	a := newZapAuthz(t)
	pageURL := "https://" + zapTestIP + ":8443/"
	page := map[string]any{"url": pageURL, "host": zapTestIP, "ip": zapTestIP, "port": 8443, "kind": "ip"}
	run, err := a.call("zap.baseline", page, zapPerson)
	a.mu.Lock()
	argv, plan := slices.Clone(a.runArgv), a.plan
	a.mu.Unlock()
	wrk, _ := strings.CutSuffix(argv[slices.Index(argv, "--volume")+1], ":"+zapWorkDir+zapMountOpts)
	if err != nil || run.Status != api.StatusSucceeded || !slices.Equal(argv, zapPassiveArgv("", wrk)) {
		t.Fatalf("no path to skip: %+v %v %q", run, err, argv)
	}
	ex := planExcludes(t, plan)
	if len(ex) != 1 || ex[0] != zapNeverRE(pageURL) {
		t.Fatalf("no path to skip: excludePaths %q", ex)
	}
	never := regexp.MustCompile(ex[0])
	for _, u := range []string{"phpmyadmin/sql.php?db=shop&table=orders&sql_query=DROP%20TABLE%20orders", "phpmyadmin/sql.php?db=shop&sql_query=DROP%20DATABASE%20shop",
		"blog/phpMyAdmin-4.7.6/db_operations.php?db=shop&drop_db=1", ".git/config"} {
		if !never.MatchString(pageURL + u) {
			t.Errorf("the passive pass may request %s", u)
		}
	}
	for _, u := range []string{"", "about.html", "contact.html?x=phpmyadmin"} {
		if never.MatchString(pageURL + u) {
			t.Errorf("the passive pass leaves out the page %q", u)
		}
	}
	page["settings"] = map[string]any{"skip_paths": []string{"/delete"}}
	run, err = a.call("zap.baseline", page, zapPerson)
	if err != nil || run.Status != api.StatusSucceeded {
		t.Fatalf("paths to skip: %+v %v", run, err)
	}
	a.mu.Lock()
	argv, plan = slices.Clone(a.runArgv), a.plan
	a.mu.Unlock()
	if !slices.Equal(argv, zapPassiveArgv("", wrk)) {
		t.Fatalf("the passive pass with paths to skip ran %q", argv)
	}
	ex = planExcludes(t, plan)
	if len(ex) != 2 || ex[0] != zapNeverRE("https://"+zapTestIP+":8443/") || !regexp.MustCompile(ex[1]).MatchString("https://"+zapTestIP+":8443/delete?id=3") {
		t.Fatalf("excludePaths %q", ex)
	}
	for _, want := range []string{"type: spider", "maxDuration: 1", "threadCount: 1", "processForm: false", "postForm: false", "type: passiveScan-wait",
		"scanOnlyInScope: true", "template: traditional-json", "context: page"} {
		if !strings.Contains(plan, want+"\n") {
			t.Errorf("the passive plan has no %q:\n%s", want, plan)
		}
	}
	if strings.Contains(plan, "activeScan") || strings.Contains(plan, "disableAllRules: true") {
		t.Fatalf("the passive plan runs the active scan or turns the passive rules off:\n%s", plan)
	}
	var res api.ZapBaselineResult
	if err := json.Unmarshal(run.Result, &res); err != nil || res.ReportID == "" {
		t.Fatalf("result %s %v", run.Result, err)
	}
}

// Gentle: the active scan and its spider run on one thread with 500 ms between requests. Fixed in the host, never a number of core's.
func TestZapActive_Gentle(t *testing.T) {
	t.Parallel()
	a := newZapAuthz(t)
	_, plan := a.activeWith(map[string]any{"settings": map[string]any{"gentle": true}})
	for _, want := range []string{"threadPerHost: 1", "delayInMs: 500", "threadCount: 1"} {
		if !strings.Contains(plan, "      "+want+"\n") {
			t.Errorf("gentle plan has no %q", want)
		}
	}
	for _, not := range []string{"threadPerHost: 2", "delayInMs: 100", "threadCount: 2"} {
		if strings.Contains(plan, not) {
			t.Errorf("gentle plan still has %q", not)
		}
	}
	if zapGentleThreads != 1 || zapGentleDelayMs < 5*zapDelayMs {
		t.Fatal("gentle is not one thread and at least five times the delay")
	}
}

// planExcludes reads the excludePaths of the plan's context, as ZAP would (a YAML double-quoted scalar is a JSON string), turned into
// Go regular expressions (ZAP's Java patterns use the same syntax for what the host writes).
// planExcludes are the excludes of a plan's context after the link guard's own two (the lock and the URL words, which
// TestZapGuard_EveryPlanStartsLockedAndArmsTheGuardFirst checks).
func planExcludes(t *testing.T, plan string) []string {
	t.Helper()
	ex := rawPlanExcludes(t, plan)
	if len(ex) >= 2 && ex[0] == zapGuardLock && strings.Contains(ex[1], "(?:delete|") {
		return ex[2:]
	}
	return ex
}

// rawPlanExcludes are every exclude of a plan's context, in order.
func rawPlanExcludes(t *testing.T, plan string) []string {
	t.Helper()
	i := strings.Index(plan, "      excludePaths:\n")
	if i < 0 {
		return nil
	}
	var out []string
	for _, l := range strings.Split(plan[i+len("      excludePaths:\n"):], "\n") {
		v, ok := strings.CutPrefix(l, "        - ")
		if !ok {
			break
		}
		var s string
		if err := json.Unmarshal([]byte(v), &s); err != nil {
			t.Fatalf("exclude %q: %v", v, err)
		}
		out = append(out, s)
	}
	return out
}

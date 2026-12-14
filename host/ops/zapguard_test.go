package ops

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
)

// Every plan starts with its context locked and the URL-word exclude, loads the link guard and its two scripts and runs the one that
// arms it before any job that requests a page, checks the guard right before every report, AJAX spider and active scan (a guard that
// stopped locks the context there), and every spider avoids logout links and
// reads no URL in a comment.
func TestZapGuard_EveryPlanStartsLockedAndArmsTheGuardFirst(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{api.ZapKindIP, api.ZapKindDomain} {
		p := zapActivePage(t, kind)
		plans := map[string]string{"passive": zapPassivePlan(p)}
		for name, o := range map[string]zapActiveOpts{
			"active":         {},
			"disruptive":     {disruptive: true},
			"combined forms": {disruptive: true, passive: true, ajax: true},
			"combined links": {passive: true},
			"gentle":         {disruptive: true, gentle: true},
		} {
			plans[name] = zapPlanActive(p, o)
		}
		for name, plan := range plans {
			ex := rawPlanExcludes(t, plan)
			if len(ex) < 3 || ex[0] != zapGuardLock || ex[1] != zapGuardURLRE(p.url) {
				t.Errorf("%s %s: excludes %q, want the lock, then the URL words", kind, name, ex)
			}
			guard, arm, check := strings.Index(plan, "name: "+zapGuardName), strings.Index(plan, "name: "+zapArmName), strings.Index(plan, "name: "+zapCheckName)
			run := strings.Index(plan, "action: run")
			first := len(plan)
			for _, job := range []string{"type: spider", "type: spiderAjax", "type: activeScan", "type: passiveScan-wait"} {
				if i := strings.Index(plan, job); i >= 0 && i < first {
					first = i
				}
			}
			if guard < 0 || guard >= arm || arm >= check || check >= run || run >= first {
				t.Errorf("%s %s: the guard (%d), its scripts (%d, %d) and its arming (%d) come before the first job that requests (%d)", kind, name, guard, arm, check, run, first)
			}
			jobs := strings.Split(plan, "\n  - type: ")
			reports := 0
			for i, job := range jobs {
				if strings.HasPrefix(job, "report\n") || strings.HasPrefix(job, "spiderAjax\n") || strings.HasPrefix(job, "activeScan\n") {
					if strings.HasPrefix(job, "report\n") {
						reports++
					}
					if i == 0 || !strings.HasPrefix(jobs[i-1], "script\n") || !strings.Contains(jobs[i-1], "action: run") || !strings.Contains(jobs[i-1], "name: "+zapCheckName) {
						t.Errorf("%s %s: a report, AJAX spider or active scan without the guard's check right before it:\n%s", kind, name, plan)
					}
				}
			}
			if reports == 0 {
				t.Errorf("%s %s: no report", kind, name)
			}
			spiders := strings.Count(plan, "  - type: spider\n")
			if spiders == 0 || strings.Count(plan, "      logoutAvoidance: true\n") < spiders || strings.Count(plan, "      parseComments: false\n") != spiders {
				t.Errorf("%s %s: a spider without logout avoidance or that reads comments:\n%s", kind, name, plan)
			}
		}
	}
}

// The URL-word exclude: a destructive word as a whole word anywhere in the path, in any case, on the page's own origin only (ZAP
// compares it with a URL without its query; the guard blocks the words of a query itself).
func TestZapGuard_URLWordsLeaveTheirURLsOut(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile(zapGuardURLRE("https://www.example.com/"))
	origin := "https://www.example.com"
	for _, path := range []string{
		"/logout", "/account/LogOut.php", "/user/log-out", "/user/sign_out", "/items/delete.php",
		"/cgi-bin/reboot.cgi", "/admin/uninstall/", "/api/v1/purge", "/set/reset", "/db/drop-table", "/api/Shut_Down",
		"/blog/how-to-delete-cookies", // an article's slug too: the address alone cannot tell
	} {
		if !re.MatchString(origin + path) {
			t.Errorf("%s is requested", path)
		}
	}
	for _, path := range []string{
		"/", "/catalogue", "/deleted-scenes", "/dropbox", "/dropdown-menu", "/resetting", "/logoutside", "/product/remover-tool",
		"/search?q=drops", "/clear-skies", "/disable-ads", "/password/recover",
	} {
		if re.MatchString(origin + path) {
			t.Errorf("%s is left out", path)
		}
	}
	for _, u := range []string{"https://other.example.com/logout", "http://www.example.com/logout", "https://www.example.com:8443/logout"} {
		if re.MatchString(u) {
			t.Errorf("%s of another origin is left out", u)
		}
	}
}

// The guard carries the page and the words as the host has them; the arming script names the guard and the lock it lifts.
func TestZapGuard_TheScriptsCarryThePageAndTheWords(t *testing.T) {
	t.Parallel()
	s := string(zapGuardScript("https://www.example.com/"))
	if strings.Contains(s, "__VEDETTE_GUARD_CONFIG__") {
		t.Fatal("the guard's parameters were not written")
	}
	m := regexp.MustCompile(`(?m)^var CONFIG = (\{.*\});`).FindStringSubmatch(s)
	if m == nil {
		t.Fatal("no CONFIG line")
	}
	var cfg struct {
		Page        string   `json:"page"`
		LabelWords  []string `json:"labelWords"`
		URLWords    []string `json:"urlWords"`
		MaxExcludes int      `json:"maxExcludes"`
		MaxBlocks   int      `json:"maxBlocks"`
	}
	if err := json.Unmarshal([]byte(m[1]), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Page != "https://www.example.com/" || !slices.Equal(cfg.LabelWords, zapAjaxWords) || !slices.Equal(cfg.URLWords, api.ZapGuardURLWords) ||
		cfg.MaxExcludes != zapGuardExcludes || cfg.MaxBlocks != zapGuardBlocks {
		t.Errorf("CONFIG %+v", cfg)
	}
	for _, js := range []string{zapArmJS, zapCheckJS} {
		for _, want := range []string{"'" + zapGuardLock + "'", "'" + zapWorkDir + "/" + zapGuardFile + "'", "getScript('" + zapGuardName + "')"} {
			if !strings.Contains(js, want) {
				t.Errorf("a script of the guard does not name %s:\n%s", want, js)
			}
		}
	}
	if !strings.Contains(s, "var LOCK = '"+zapGuardLock+"';") || !strings.Contains(s, "var OUT = '"+zapWorkDir+"/"+zapGuardFile+"';") {
		t.Error("the guard does not name the lock or its file")
	}
}

// The host keeps of the guard's file (written in the container: untrusted) only what it can check: armed when the file says so and
// nothing says the guard stopped; URLs of the page's own origin, within the limits, with a word of the guard's lists, each once; a
// URL with a query whose path ZAP requested all the same is not kept; a form blocked on the root is a partial skip; what it cannot name
// makes the run incomplete.
func TestZapGuard_TheHostReadsOnlyWhatItCanCheck(t *testing.T) {
	t.Parallel()
	p := zapActivePage(t, api.ZapKindDomain) // https://www.example.com/
	read := func(body string) (string, []api.ZapGuardSkip) {
		wrk := t.TempDir()
		if body != "<none>" {
			if err := os.WriteFile(filepath.Join(wrk, zapGuardFile), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return zapReadGuard(wrk, p)
	}
	lines := func(l ...string) string { return strings.Join(l, "\n") + "\n" }
	if st, sk := read("<none>"); st != api.ZapGuardFailed || sk != nil {
		t.Errorf("no file: %s %v", st, sk)
	}
	if st, sk := read("x\thttps://www.example.com/a\tdelete\tlink\n"); st != api.ZapGuardFailed || sk != nil {
		t.Errorf("never armed: %s %v", st, sk)
	}
	st, sk := read(lines(
		"x\thttps://www.example.com/before-arming\tdelete\tlink", // the plan's first request comes before the arming
		"armed",
		"x\thttps://www.example.com/set-up-database.php\treset\tlink",
		"x\thttps://WWW.EXAMPLE.COM:443/items/delete.php?confirm=yes&id=1\tremove\tlink",
		"x\thttps://www.example.com/index.php?do=logout\tsign out\tlink",
		"c\thttps://www.example.com/index.php",                        // ZAP requested /index.php with other queries
		"c\thttps://www.example.com/set-up-database.php",              // a path left out is never taken as requested
		"p\thttps://www.example.com/\tunsubscribe\tform",              // the root: still scanned, its destructive form's submission blocked
		"p\thttps://www.example.com/\tunsubscribe\tform",              // once
		"x\thttps://www.example.com/set-up-database.php\treset\tlink", // once
		"x\thttps://other.example.com/logout\tsign out\tlink",
		"x\thttp://www.example.com/logout\tsign out\tlink",
		"x\thttps://www.example.com:8443/logout\tsign out\tlink",
		"x\thttps://user@www.example.com/logout\tsign out\tlink",
		"x\thttps://www.example.com/a%22b%3Cscript\tdelete\tlink",
		"x\thttps://www.example.com/too\tmany\tfields\there",
		"x\thttps://vedette-guard.invalid/vedette-guard-test\tdelete\tlink",
		"something\telse",
	))
	want := []api.ZapGuardSkip{{Path: "/before-arming", Word: "delete"}, {Path: "/set-up-database.php", Word: "reset"},
		{Path: "/items/delete.php?confirm=yes&id=1", Word: "remove"}, {Path: "/", Word: "unsubscribe", Partial: true}, {Path: "/a%22b%3Cscript", Word: "delete"}}
	if st != api.ZapGuardArmed || !slices.Equal(sk, want) {
		t.Errorf("armed run: %s %+v, want %+v", st, sk, want)
	}
	for name, body := range map[string]string{
		"a word of no list":          lines("armed", "x\thttps://www.example.com/explode\texplode\tlink"),
		"a path over the limit":      lines("armed", "x\thttps://www.example.com/"+strings.Repeat("a", api.ZapMaxGuardPathLen)+"\tdelete\tlink"),
		"a character it cannot keep": lines("armed", "x\thttps://www.example.com/a(b)\tdelete\tlink"),
		"a line over the limit":      lines("armed", "x\thttps://www.example.com/"+strings.Repeat("a", zapGuardLineMax)+"\tdelete\tlink"),
		"the guard's own word":       lines("armed", "incomplete"),
	} {
		if st, sk := read(body); st != api.ZapGuardIncomplete || len(sk) != 0 {
			t.Errorf("%s: %s %v, want incomplete", name, st, sk)
		}
	}
	if st, sk := read(lines("armed", "something\t"+strings.Repeat("a", zapGuardLineMax))); st != api.ZapGuardArmed || len(sk) != 0 {
		t.Errorf("a long line that names no URL: %s %v", st, sk)
	}
	for body, want := range map[string]string{
		lines("armed", "error\tTypeError: boom"):             api.ZapGuardError,
		lines("error\tTypeError: before arming", "armed"):    api.ZapGuardError,
		lines("armed", "error\tthe link guard stopped: x"):   api.ZapGuardError,
		lines("armed", "overflow"):                           api.ZapGuardOverflow,
		lines("armed", "locked"):                             api.ZapGuardError,
		lines("armed", "overflow", "locked", "error\tlater"): api.ZapGuardOverflow,
	} {
		if st, _ := read(body); st != want {
			t.Errorf("%q: %s, want %s", body, st, want)
		}
	}
	var many strings.Builder
	many.WriteString("armed\n")
	for i := range api.ZapMaxGuardSkips + 10 {
		fmt.Fprintf(&many, "x\thttps://www.example.com/item-%d\tdelete\tlink\n", i)
	}
	if st, sk := read(many.String()); st != api.ZapGuardIncomplete || len(sk) != api.ZapMaxGuardSkips {
		t.Errorf("more URLs than the host keeps: %s %d", st, len(sk))
	}
	if st, sk := read("armed\n" + strings.Repeat("x", zapGuardFileMax)); st != api.ZapGuardFailed || sk != nil {
		t.Errorf("a file over the limit: %s %v", st, sk)
	}
}

// The host opens the guard's file as a regular file only: a link to another file, or a pipe that would block the host, reads as a
// guard that never armed.
func TestZapGuard_TheHostOpensOnlyARegularFile(t *testing.T) {
	t.Parallel()
	p := zapActivePage(t, api.ZapKindDomain)
	wrk := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("armed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(wrk, zapGuardFile)); err != nil {
		t.Fatal(err)
	}
	if st, _ := zapReadGuard(wrk, p); st != api.ZapGuardFailed {
		t.Errorf("a link: %s", st)
	}
	fifo := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(fifo, zapGuardFile), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { st, _ := zapReadGuard(fifo, p); done <- st }()
	select {
	case st := <-done:
		if st != api.ZapGuardFailed {
			t.Errorf("a pipe: %s", st)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("reading a pipe blocked the host")
	}
}

// A run writes the guard and its two scripts into the work folder and answers what the guard did, on the active and the passive
// pass alike.
func TestZapGuard_TheRunWritesTheGuardAndReportsIt(t *testing.T) {
	t.Parallel()
	w := newZapWorld(t, Deps{})
	w.report = cleanZapReport()
	page := zapActivePage(t, api.ZapKindIP)
	w.guard = []byte("armed\nx\t" + page.url + "set-up-database.php\treset\tlink\n")
	res, err := w.o.zapRun(t.Context(), nolog, page, zapPass{active: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.guardJS, `"page":"`+page.url+`"`) || w.armJS != zapArmJS || w.checkJS != zapCheckJS {
		t.Errorf("the run's work folder has the guard %t, its arming script %t and its check %t", strings.Contains(w.guardJS, page.url), w.armJS == zapArmJS, w.checkJS == zapCheckJS)
	}
	got := res.(api.ZapActiveResult)
	if got.Guard != api.ZapGuardArmed || !slices.Equal(got.GuardSkipped, []api.ZapGuardSkip{{Path: "/set-up-database.php", Word: "reset"}}) {
		t.Errorf("active result: guard %q, skipped %+v", got.Guard, got.GuardSkipped)
	}
	w.noGuard = true
	res, err = w.o.zapRun(t.Context(), nolog, page, zapPass{})
	if err != nil {
		t.Fatal(err)
	}
	if b := res.(api.ZapBaselineResult); b.Guard != api.ZapGuardFailed || b.GuardSkipped != nil {
		t.Errorf("a passive run whose guard never armed: %q %+v", b.Guard, b.GuardSkipped)
	}
}

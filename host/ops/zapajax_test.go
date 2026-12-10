package ops

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// zap.active with the AJAX spider: the plan the host writes, the container it runs it in, the memory guard right before the run, the
// time budget of a page and what the result says, against the fake podman and nft of zap_test.go. No real browser, no real sleep.

// zapPlanCase is one shape of an active page's plan.
type zapPlanCase struct {
	name string
	o    zapActiveOpts
}

// zapGoldenPlans are the golden plans: one run with the passive pass, AJAX off and on, forms posted or not.
func zapGoldenPlans() []zapPlanCase {
	return []zapPlanCase{
		{"combined-links", zapActiveOpts{passive: true}},
		{"combined-forms", zapActiveOpts{passive: true, disruptive: true}},
		{"combined-ajax-links", zapActiveOpts{passive: true, ajax: true}},
		{"combined-ajax-forms", zapActiveOpts{passive: true, ajax: true, disruptive: true}},
	}
}

// The plans of AJAX off and on, with and without forms posted, are the golden files byte for byte (UPDATE_GOLDEN=1 rewrites them):
// any change to what ZAP is told to do shows here and is made on purpose.
func TestZapAjax_GoldenPlans(t *testing.T) {
	t.Parallel()
	page := zapActivePage(t, api.ZapKindIP)
	for _, c := range zapGoldenPlans() {
		got := []byte(zapPlanActive(page, c.o))
		path := filepath.Join("testdata", "zapplans", c.name+".yaml")
		if os.Getenv("UPDATE_GOLDEN") == "1" {
			if err := os.WriteFile(path, got, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path) //nolint:gosec // a golden file under testdata
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s differs from its golden file (%v):\n%s", c.name, err, got)
		}
	}
}

// planParam is the value of parameter key in job text (planJob), "" when it is not there.
func planParam(job, key string) string {
	m := regexp.MustCompile(`(?m)^      ` + regexp.QuoteMeta(key) + `: (.*)$`).FindStringSubmatch(job)
	if m == nil {
		return ""
	}
	return m[1]
}

// The order of the jobs, the AJAX spider's own bounds, and what it may click: links only and no text typed without form posting
// (the disruptive rules with the data-change checks), ZAP's default elements with random values typed only with it; the active
// scan gives the AJAX spider its minutes.
func TestZapAjax_PlanOrderAndWhatItClicks(t *testing.T) {
	t.Parallel()
	page := zapActivePage(t, api.ZapKindIP)
	for _, c := range []struct {
		o      zapActiveOpts
		jobs   []string
		forms  bool
		active string
	}{
		{zapActiveOpts{passive: true, ajax: true}, []string{"passiveScan-config", "spider", "passiveScan-wait", "spiderAjax", "passiveScan-wait", "report", "activeScan", "report"}, false, "9"},
		{zapActiveOpts{passive: true, ajax: true, disruptive: true}, []string{"passiveScan-config", "spider", "passiveScan-wait", "spiderAjax", "passiveScan-wait", "report", "activeScan", "report"}, true, "9"},
		{zapActiveOpts{passive: true, ajax: true, disruptive: true, noChange: true}, []string{"passiveScan-config", "spider", "passiveScan-wait", "spiderAjax", "passiveScan-wait", "report", "activeScan", "report"}, false, "9"},
		{zapActiveOpts{ajax: true}, []string{"passiveScan-config", "spider", "spiderAjax", "activeScan", "report"}, false, "9"},
		{zapActiveOpts{ajax: true, disruptive: true, gentle: true}, []string{"passiveScan-config", "spider", "spiderAjax", "activeScan", "report"}, true, "9"},
		{zapActiveOpts{passive: true}, []string{"passiveScan-config", "spider", "passiveScan-wait", "report", "activeScan", "report"}, false, "12"},
		{zapActiveOpts{disruptive: true}, []string{"passiveScan-config", "spider", "activeScan", "report"}, true, "12"},
	} {
		plan := zapPlanActive(page, c.o)
		if got := planJobs(plan); !slices.Equal(got, c.jobs) {
			t.Fatalf("%+v: jobs %q, want %q", c.o, got, c.jobs)
		}
		if got := planParam(planJob(t, plan, "activeScan", 0), "maxScanDurationInMins"); got != c.active {
			t.Errorf("%+v: the active scan's cap %s, want %s", c.o, got, c.active)
		}
		if got := planParam(planJob(t, plan, "spider", 0), "postForm"); got != strconv.FormatBool(c.forms) {
			t.Errorf("%+v: the spider's postForm %s", c.o, got)
		}
		if c.o.passive && c.o.ajax {
			if planParam(planJob(t, plan, "passiveScan-wait", 0), "maxDuration") != "1" || planParam(planJob(t, plan, "passiveScan-wait", 1), "maxDuration") != "3" {
				t.Errorf("%+v: the passive waits around the AJAX spider: %s", c.o, plan)
			}
		}
		if !c.o.ajax {
			if strings.Contains(plan, "spiderAjax") || strings.Contains(plan, "excludedElements") {
				t.Fatalf("%+v: the AJAX spider is in a plan without it", c.o)
			}
			continue
		}
		job := planJob(t, plan, "spiderAjax", 0)
		for key, want := range map[string]string{"context": "page", "url": `"` + page.url + `"`, "maxDuration": "3", "maxCrawlDepth": "5", "numberOfBrowsers": "1",
			"browserId": "firefox-headless", "inScopeOnly": "true", "scopeCheck": "Strict", "logoutAvoidance": "true", "runOnlyIfModern": "false",
			"clickElemsOnce": "true", "clickDefaultElems": strconv.FormatBool(c.forms), "randomInputs": strconv.FormatBool(c.forms)} {
			if got := planParam(job, key); got != want {
				t.Errorf("%+v: spiderAjax %s = %q, want %q", c.o, key, got, want)
			}
		}
		links := strings.Contains(job, "      elements:\n        - \"a\"\n      excludedElements:")
		if links == c.forms {
			t.Errorf("%+v: links only %v, forms %v: %s", c.o, links, c.forms, job)
		}
	}
}

// Every element the AJAX spider may click has one short exclusion per destructive word, in both modes (an XPath that joins words
// with "or" was ignored by ZAP on a test page): ZAP refuses a repeated description, and an XPath is one contains() of one word.
func TestZapAjax_DestructiveElementsAreNeverClicked(t *testing.T) {
	t.Parallel()
	page := zapActivePage(t, api.ZapKindIP)
	entryRE := regexp.MustCompile(`(?m)^        - description: "([^"]+)"\n          element: "([a-z]+)"\n          xpath: "([^"\n]+)"$`)
	for _, forms := range []bool{false, true} {
		o := zapActiveOpts{ajax: true, disruptive: forms}
		job := planJob(t, zapPlanActive(page, o), "spiderAjax", 0)
		tags := []string{"a"}
		if forms {
			tags = []string{"a", "button", "input"}
		}
		entries := entryRE.FindAllStringSubmatch(job, -1)
		if len(entries) != len(tags)*len(zapAjaxWords) || strings.Count(job, "- description: ") != len(entries) {
			t.Fatalf("forms %v: %d exclusions, want %d: %s", forms, len(entries), len(tags)*len(zapAjaxWords), job)
		}
		seen := map[string]bool{}
		for _, e := range entries {
			desc, tag, xp := e[1], e[2], e[3]
			if seen[desc] {
				t.Fatalf("forms %v: the description %q twice (ZAP refuses the job)", forms, desc)
			}
			seen[desc] = true
			word := strings.TrimPrefix(desc, tag+": ")
			if !slices.Contains(tags, tag) || !strings.HasPrefix(xp, "//"+tag+"[") || strings.Count(xp, "contains(") != 1 || strings.Contains(xp, " or ") ||
				!strings.HasSuffix(xp, ", '"+word+"')]") || len(xp) > 200 {
				t.Errorf("forms %v: %q", forms, e[0])
			}
		}
		for _, tag := range tags {
			for _, w := range []string{"delete", "remove", "drop", "reset", "erase", "destroy", "purge", "wipe", "truncate", "logout", "sign out", "xóa", "xoá"} {
				if !seen[tag+": "+w] {
					t.Errorf("forms %v: %s labelled %q may be clicked", forms, tag, w)
				}
			}
		}
	}
	for _, w := range zapAjaxWords {
		if w != strings.ToLower(w) || strings.ContainsAny(w, `'"\`) || strings.TrimSpace(w) != w {
			t.Errorf("the word %q cannot be matched as written", w)
		}
	}
	// an input's label is its value; a link's and a button's their text
	if !strings.Contains(zapAjaxXPath("input", "delete"), "concat(@value, ") || !strings.Contains(zapAjaxXPath("a", "delete"), "concat(., ") {
		t.Fatal("the label an exclusion reads")
	}
}

// The consoles and repositories no plan requests (zapNeverRE) hold for the AJAX spider: it runs in the page's one context.
func TestZapAjax_TheConsoleExcludeHoldsForTheAjaxSpider(t *testing.T) {
	t.Parallel()
	page := zapActivePage(t, api.ZapKindIP)
	for _, o := range []zapActiveOpts{{ajax: true}, {ajax: true, passive: true, disruptive: true}} {
		plan := zapPlanActive(page, o)
		if planParam(planJob(t, plan, "spiderAjax", 0), "context") != "page" || strings.Count(plan, "- name: ") != 1 ||
			!slices.Equal(planExcludes(t, plan), []string{zapNeverRE(page.url)}) || planParam(planJob(t, plan, "spiderAjax", 0), "inScopeOnly") != "true" {
			t.Fatalf("%+v: %s", o, plan)
		}
	}
}

// The container of a run with the AJAX spider, exactly: ZAP's home, /tmp and the work folder noexec, the driver folder alone exec
// (nosuid, nodev, 64 MiB), Firefox's one variable, 3 GiB without swap, the OOM killer's first pick; heap and pids unchanged. The
// validator takes both shapes and nothing in between.
func TestZapAjax_ArgvIsFixedAndValidated(t *testing.T) {
	t.Parallel()
	const state, wrk = "/var/lib/vedette-host", "/var/lib/vedette-host/zap/wrk"
	head := "--module /usr/lib/vedette/apparmor-containers.conf run --rm --pull=never --name vedette-zap --label io.vedette.owner=vedette-host --network vedette-zap --dns none" +
		" --add-host www.example.com:" + zapTestIP + " --cap-drop ALL --security-opt no-new-privileges --read-only" +
		" --tmpfs /home/zap:rw,noexec,nosuid,nodev,size=512m,mode=1777 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m"
	tail := " --pids-limit=512 --no-healthcheck --workdir /zap/wrk " + zapImage + " zap.sh -cmd -silent -Xmx1g -autorun /zap/wrk/plan.yaml"
	vol := " --volume " + wrk + ":/zap/wrk:rw,nosuid,nodev,noexec --user 1000:1000"
	page := zapActivePage(t, api.ZapKindDomain)
	without, with := page.activeArgv(wrk, false), page.activeArgv(wrk, true)
	if want := strings.Fields(head + vol + " --memory=2g --memory-swap=2g" + tail); !slices.Equal(without, want) {
		t.Fatalf("without AJAX\n%q\nwant\n%q", without, want)
	}
	want := strings.Fields(head + " --tmpfs /home/zap/.ZAP/webdriver:rw,exec,nosuid,nodev,size=64m,mode=1777 --env MOZ_ASSUME_USER_NS=0" + vol +
		" --memory=3g --memory-swap=3g --oom-score-adj=1000" + tail)
	if !slices.Equal(with, want) {
		t.Fatalf("with AJAX\n%q\nwant\n%q", with, want)
	}
	validate := validatePodmanIn(state)
	for _, a := range [][]string{without, with} {
		if err := validate(a); err != nil {
			t.Fatalf("the validator refuses %q: %v", a, err)
		}
	}
	set := func(a []string, i int, v string) []string { a = slices.Clone(a); a[i] = v; return a }
	at := func(a []string, s string) int { return slices.Index(a, s) }
	for name, bad := range map[string][]string{
		"3 GiB without the AJAX spider": set(without, at(without, "--memory=2g"), "--memory=3g"),
		"the driver folder without it":  slices.Insert(slices.Clone(without), at(without, "--volume"), "--tmpfs", zapDriverTmpfs),
		"the home that allows exec":     set(with, at(with, "/home/zap:rw,noexec,nosuid,nodev,size=512m,mode=1777"), "/home/zap:rw,size=512m,mode=1777"),
		"/tmp that allows exec":         set(with, at(with, "/tmp:rw,noexec,nosuid,nodev,size=256m"), "/tmp:rw,size=256m"),
		"a driver folder with suid":     set(with, at(with, zapDriverTmpfs), "/home/zap/.ZAP/webdriver:rw,exec,size=64m,mode=1777"),
		"exec somewhere else":           set(with, at(with, zapDriverTmpfs), "/zap/wrk:rw,exec,nosuid,nodev,size=64m,mode=1777"),
		"another variable":              set(with, at(with, zapAjaxEnv), "LD_PRELOAD=/zap/wrk/x.so"),
		"a lower OOM score":             set(with, at(with, zapAjaxOOMScore), "--oom-score-adj=-1000"),
		"no OOM score":                  slices.Delete(slices.Clone(with), at(with, zapAjaxOOMScore), at(with, zapAjaxOOMScore)+1),
		"4 GiB":                         set(with, at(with, "--memory=3g"), "--memory=4g"),
		"swap":                          set(with, at(with, "--memory-swap=3g"), "--memory-swap=6g"),
		"a bigger heap":                 set(with, at(with, "-Xmx1g"), "-Xmx2g"),
		"more pids":                     set(with, at(with, "--pids-limit=512"), "--pids-limit=4096"),
		"another network":               set(with, at(with, "--network")+1, "host"),
		"a private add-host":            set(with, at(with, "--add-host")+1, "www.example.com:10.0.0.1"),
	} {
		if validate(bad) == nil {
			t.Errorf("%s: the validator accepts %q", name, bad)
		}
	}
}

// meminfo is the text of /proc/meminfo with these two values (kiB).
func meminfo(totalKiB, availKiB int64) []byte {
	return []byte(fmt.Sprintf("MemTotal:       %d kB\nMemFree:          123456 kB\nMemAvailable:   %d kB\nBuffers:           1024 kB\n", totalKiB, availKiB))
}

// The guard's boundaries: a box of the larger core size (6.5 GiB of MemTotal, a machine sold as 8 GB) with 3.5 GiB available. Text
// that cannot be read never lets the AJAX spider run.
func TestZapAjax_MemoryGuardBoundaries(t *testing.T) {
	t.Parallel()
	const gib = 1 << 20 // kiB
	big, avail := int64(bigCoreMinKiB), int64(7*gib/2)
	for _, c := range []struct {
		name  string
		text  []byte
		fits  bool
		avMiB int64
	}{
		{"7 GiB box, 5 GiB available (a test box at rest)", meminfo(7*gib, 5*gib), true, 5 << 10},
		{"available exactly 3.5 GiB", meminfo(big, avail), true, 3584},
		{"available 1 kiB under 3.5 GiB", meminfo(big, avail-1), false, 3583},
		{"available 1 kiB over 3.5 GiB", meminfo(big, avail+1), true, 3584},
		{"MemTotal exactly 6.5 GiB", meminfo(big, 4*gib), true, 4 << 10},
		{"MemTotal 1 kiB under 6.5 GiB", meminfo(big-1, 4*gib), false, 4 << 10},
		{"a 6 GB box with everything free", meminfo(5600<<10, 5000<<10), false, 5000},
		{"a 4 GB box", meminfo(4*gib, 3*gib), false, 3 << 10},
		{"no MemAvailable line", []byte("MemTotal: 16777216 kB\nMemFree: 8388608 kB\n"), false, 0},
		{"no MemTotal line", []byte("MemAvailable: 8388608 kB\n"), false, 8 << 10},
		{"a value that is not a number", []byte("MemTotal: x kB\nMemAvailable: 8388608 kB\n"), false, 8 << 10},
		{"a negative value", []byte("MemTotal: 16777216 kB\nMemAvailable: -1 kB\n"), false, 0},
		{"another unit", []byte("MemTotal: 16 GB\nMemAvailable: 8 GB\n"), false, 0},
		{"empty", nil, false, 0},
	} {
		fits, av := zapAjaxFits(c.text)
		if fits != c.fits || av != c.avMiB {
			t.Errorf("%s: fits %v (%d MiB), want %v (%d MiB)", c.name, fits, av, c.fits, c.avMiB)
		}
	}
}

// ajaxWorld is a zapWorld whose box has the memory text given ("" none) and whose ZAP prints out.
func ajaxWorld(t *testing.T, mem []byte, out string) *zapWorld {
	t.Helper()
	w := newZapWorld(t, Deps{})
	if mem != nil {
		dir := filepath.Join(w.o.d.Root, "proc")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "meminfo"), mem, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.report, w.runOut = cleanZapReport(), []byte(out)
	return w
}

// logLines collects a run's log lines.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) log(s string) { l.mu.Lock(); l.lines = append(l.lines, s); l.mu.Unlock() }

func (l *logLines) has(part string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.lines, func(s string) bool { return strings.Contains(s, part) })
}

const zapAjaxFoundOut = "Job spider finished, time taken: 00:00:18\nJob spiderAjax started\nJob spiderAjax found 1,170 URLs\nJob spiderAjax finished, time taken: 00:03:00\n" +
	"Job activeScan started\nJob activeScan finished, time taken: 00:09:00\n"

// A run that asks for the AJAX spider on a box with the memory runs it: the plan has the job, the container is the AJAX one, and the
// result says it ran (ZAP's own line) with the memory read; on a box without the memory, or whose memory cannot be read, the page
// runs without it at the old cap and the result and the log say why; a run that does not ask never reads the memory.
func TestZapAjax_TheGuardDecidesRightBeforeTheRun(t *testing.T) {
	t.Parallel()
	const gib = 1 << 20
	for _, c := range []struct {
		name    string
		ask     bool
		mem     []byte
		out     string
		ajax    string
		memMiB  int64
		inPlan  bool
		logPart string
	}{
		{"room for it", true, meminfo(7*gib, 5*gib), zapAjaxFoundOut, api.ZapAjaxRan, 5 << 10, true, "AJAX spider (headless Firefox) 3 minutes, depth 5, links only"},
		{"too little available", true, meminfo(7*gib, 3*gib), zapAjaxFoundOut, api.ZapAjaxMemory, 3 << 10, false, "the AJAX spider does not run on this page: 3072 MiB of memory available"},
		{"a small box", true, meminfo(4*gib, 3800<<10), zapAjaxFoundOut, api.ZapAjaxMemory, 3800, false, "the AJAX spider does not run"},
		{"memory not readable", true, nil, zapAjaxFoundOut, api.ZapAjaxMemory, 0, false, "the AJAX spider does not run"},
		{"its browser loaded nothing", true, meminfo(7*gib, 5*gib), "Job spiderAjax found 0 URLs\nJob activeScan finished, time taken: 00:01:00\n", api.ZapAjaxNoURLs, 5 << 10, true, "the AJAX spider found no URL"},
		{"ZAP never said", true, meminfo(7*gib, 5*gib), "Job activeScan finished, time taken: 00:01:00\n", api.ZapAjaxNoURLs, 5 << 10, true, "the AJAX spider found no URL"},
		{"not asked", false, meminfo(7*gib, 5*gib), zapAjaxFoundOut, api.ZapAjaxOff, 0, false, "active web scan of"},
	} {
		w := ajaxWorld(t, c.mem, c.out)
		var l logLines
		got, err := w.o.zapRun(t.Context(), l.log, zapActivePage(t, api.ZapKindIP), zapPass{active: true, ajax: c.ask})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		res := got.(api.ZapActiveResult)
		if res.Ajax != c.ajax || res.MemAvailableMB != c.memMiB {
			t.Errorf("%s: ajax %q (%d MiB), want %q (%d MiB)", c.name, res.Ajax, res.MemAvailableMB, c.ajax, c.memMiB)
		}
		inPlan := strings.Contains(w.plan, "spiderAjax")
		if inPlan != c.inPlan || !slices.Equal(w.runArgv, zapActivePage(t, api.ZapKindIP).activeArgv(filepath.Join(w.o.zapDir(), "wrk"), c.inPlan)) {
			t.Errorf("%s: the AJAX spider in the plan %v, want %v; argv %q", c.name, inPlan, c.inPlan, w.runArgv)
		}
		if res.CutShort != (c.ajax == api.ZapAjaxRan) { // ZAP's line says 9 minutes: the cap of a run with the AJAX spider, not of one without
			t.Errorf("%s: cut short %v", c.name, res.CutShort)
		}
		if mem := slices.Contains(w.runArgv, "--memory=3g"); mem != c.inPlan {
			t.Errorf("%s: 3 GiB %v with the AJAX spider %v", c.name, mem, c.inPlan)
		}
		if want := "maxScanDurationInMins: 12"; !c.inPlan && !strings.Contains(w.plan, want) {
			t.Errorf("%s: a run without the AJAX spider keeps the active scan's 12 minutes: %s", c.name, w.plan)
		}
		if !l.has(c.logPart) {
			t.Errorf("%s: no log line with %q: %q", c.name, c.logPart, l.lines)
		}
		w.cleanedUp(t)
	}
}

// A run with its passive pass carries what became of the AJAX spider in both reports' result, also when its active part ended without
// a report: the passive report was written after the AJAX spider.
func TestZapAjax_ThePassiveReportCarriesIt(t *testing.T) {
	t.Parallel()
	w := ajaxWorld(t, meminfo(7<<20, 5<<20), "Job spiderAjax found 138 URLs\n")
	w.passive, w.report, w.runCode = []byte(`{"site":[]}`), nil, 137
	got, err := w.o.zapRun(t.Context(), nolog, zapActivePage(t, api.ZapKindIP), zapPass{active: true, passive: true, ajax: true})
	if err != nil {
		t.Fatal(err)
	}
	if res := got.(api.ZapActiveResult); res.PassiveReportID == "" || res.ActiveFailed != api.CodeZapFailed || res.Ajax != api.ZapAjaxRan || res.MemAvailableMB != 5<<10 {
		t.Fatalf("%+v", res)
	}
	w.cleanedUp(t)
}

// What the AJAX spider's line says: ran only with at least one URL found, in ZAP's own line at the start of a line.
func TestZapAjax_OutcomeOfZapsOwnLine(t *testing.T) {
	t.Parallel()
	for out, want := range map[string]string{
		"Job spiderAjax found 1,170 URLs\n":            api.ZapAjaxRan,
		"Job spiderAjax found 7 URLs\r\n":              api.ZapAjaxRan,
		"Job spiderAjax found 1.170 URLs\n":            api.ZapAjaxRan,
		"Job spiderAjax found 0 URLs\n":                api.ZapAjaxNoURLs,
		"":                                             api.ZapAjaxNoURLs,
		"Job spiderAjax started\n":                     api.ZapAjaxNoURLs,
		"GET /x?q=Job spiderAjax found 5 URLs\n":       api.ZapAjaxNoURLs,
		"Job spiderAjax found 5 URLs and more text\n":  api.ZapAjaxNoURLs,
		"Job spiderAjax found 0 URLs\nJob x found 9\n": api.ZapAjaxNoURLs,
	} {
		if got := zapAjaxOutcome([]byte(out)); got != want {
			t.Errorf("%q: %s, want %s", out, got, want)
		}
	}
}

// planMinutes is the worst case of a plan in minutes: the JVM's start (about a minute), each job's own cap (the spiders, the passive
// waits, the active scan), and the JVM's wait of about a minute to exit after a browser job.
func planMinutes(t *testing.T, plan string) int {
	t.Helper()
	sum := 1
	for _, typ := range []string{"spider", "passiveScan-wait", "spiderAjax"} {
		for i := 0; i < strings.Count(plan, "  - type: "+typ+"\n"); i++ {
			n, err := strconv.Atoi(planParam(planJob(t, plan, typ, i), "maxDuration"))
			if err != nil {
				t.Fatalf("%s #%d has no maxDuration", typ, i)
			}
			sum += n
		}
	}
	n, err := strconv.Atoi(planParam(planJob(t, plan, "activeScan", 0), "maxScanDurationInMins"))
	if err != nil {
		t.Fatal(err)
	}
	sum += n
	if strings.Contains(plan, "  - type: spiderAjax\n") {
		sum++
	}
	return sum
}

// The time budget: with the AJAX spider a page's worst case stays inside the host's limit of the page with a minute to spare for the
// reports and the cleanup, as without it (20 minutes, 24 with the passive pass); the AJAX spider never makes a page longer than the
// same page without it, but for the JVM's wait to exit after a browser job.
func TestZapAjax_TheTimeBudget(t *testing.T) {
	t.Parallel()
	page := skipPage(t)
	for _, passive := range []bool{false, true} {
		for _, disruptive := range []bool{false, true} {
			for _, gentle := range []bool{false, true} {
				off := zapActiveOpts{passive: passive, disruptive: disruptive, gentle: gentle}
				on := off
				on.ajax = true
				limit := zapActivePageLimit
				if passive {
					limit = zapCombinedPageLimit
				}
				mOff, mOn := planMinutes(t, zapPlanActive(page, off)), planMinutes(t, zapPlanActive(page, on))
				if mOn > int(limit.Minutes())-1 || mOff > int(limit.Minutes())-1 {
					t.Errorf("%+v: worst case %d minutes with the AJAX spider, %d without, over the page's limit of %v less a minute", off, mOn, mOff, limit)
				}
				if mOn > mOff+1 {
					t.Errorf("%+v: the AJAX spider makes the page %d minutes longer", off, mOn-mOff)
				}
			}
		}
	}
	if zapActiveMinutesAjax+zapAjaxMinutes != zapActiveMinutes || zapAjaxWaitBefore+zapAjaxWaitAfter != zapPassiveWaitMinutes || zapAjaxWaitBefore < 1 {
		t.Fatal("the AJAX spider's minutes are not taken from the active scan's, or the passive wait is not split")
	}
	// a page cut short at the active scan's cap with the AJAX spider is cut short at its 9 minutes, not 12
	if !zapCutShort([]byte("Job activeScan finished, time taken: 00:09:00\n"), zapActiveMinutesAjax) ||
		zapCutShort([]byte("Job activeScan finished, time taken: 00:09:00\n"), zapActiveMinutes) {
		t.Fatal("cut short at the AJAX run's cap")
	}
}

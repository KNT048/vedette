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
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/host/api"
)

// zap.active with the AJAX spider: when it runs, the plan the host writes, the container it runs it in, the memory guard right before
// the run, the time budget of a page and what the result says, against the fake podman and nft of zap_test.go. No real browser, no
// real sleep.

// zapPlanCase is one shape of an active page's plan.
type zapPlanCase struct {
	name string
	o    zapActiveOpts
}

// zapGoldenPlans are the golden plans: with the passive pass, forms posted or not, the AJAX spider in or out; the active pass alone
// with it.
func zapGoldenPlans() []zapPlanCase {
	return []zapPlanCase{
		{"combined-links", zapActiveOpts{passive: true}},
		{"combined-forms", zapActiveOpts{passive: true, disruptive: true}},
		{"combined-ajax-forms", zapActiveOpts{passive: true, ajax: true, disruptive: true}},
		{"active-ajax-forms", zapActiveOpts{ajax: true, disruptive: true}},
	}
}

// The plans are the golden files byte for byte (UPDATE_GOLDEN=1 rewrites them): any change to what ZAP is told to do shows here and
// is made on purpose.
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

// The AJAX spider is in a plan only when it was asked for, forms are posted (the disruptive rules with the data-change checks) and the
// page is not gentle: then the regular spider's passive report is written before it starts, it clicks ZAP's default elements with
// random values typed, and the active scan gives it its minutes. Anything else is the plan without it.
func TestZapAjax_OnlyWithFormsPostedAndNotGentle(t *testing.T) {
	t.Parallel()
	page := zapActivePage(t, api.ZapKindIP)
	withAjax := []string{"script", "script", "script", "script", "passiveScan-config", "spider", "passiveScan-wait", "script", "report", "script", "spiderAjax", "passiveScan-wait", "script", "report", "script", "activeScan", "script", "report"}
	for _, c := range []struct {
		o      zapActiveOpts
		jobs   []string
		active string
	}{
		{zapActiveOpts{passive: true, ajax: true, disruptive: true}, withAjax, "9"},
		{zapActiveOpts{ajax: true, disruptive: true}, []string{"script", "script", "script", "script", "passiveScan-config", "spider", "script", "spiderAjax", "script", "activeScan", "script", "report"}, "9"},
		{zapActiveOpts{passive: true, ajax: true}, []string{"script", "script", "script", "script", "passiveScan-config", "spider", "passiveScan-wait", "script", "report", "script", "activeScan", "script", "report"}, "12"},
		{zapActiveOpts{passive: true, ajax: true, disruptive: true, noChange: true}, []string{"script", "script", "script", "script", "passiveScan-config", "spider", "passiveScan-wait", "script", "report", "script", "activeScan", "script", "report"}, "12"},
		{zapActiveOpts{passive: true, ajax: true, disruptive: true, gentle: true}, []string{"script", "script", "script", "script", "passiveScan-config", "spider", "passiveScan-wait", "script", "report", "script", "activeScan", "script", "report"}, "12"},
		{zapActiveOpts{ajax: true, disruptive: true, noDoS: true}, []string{"script", "script", "script", "script", "passiveScan-config", "spider", "script", "spiderAjax", "script", "activeScan", "script", "report"}, "9"},
		{zapActiveOpts{passive: true, disruptive: true}, []string{"script", "script", "script", "script", "passiveScan-config", "spider", "passiveScan-wait", "script", "report", "script", "activeScan", "script", "report"}, "12"},
	} {
		plan := zapPlanActive(page, c.o)
		if got := planJobs(plan); !slices.Equal(got, c.jobs) {
			t.Fatalf("%+v: jobs %q, want %q", c.o, got, c.jobs)
		}
		if got := planParam(planJob(t, plan, "activeScan", 0), "maxScanDurationInMins"); got != c.active {
			t.Errorf("%+v: the active scan's cap %s, want %s", c.o, got, c.active)
		}
		if !c.o.runsAjax() {
			if strings.Contains(plan, "spiderAjax") || strings.Contains(plan, "excludedElements") || strings.Contains(plan, zapPrePassiveReportName) {
				t.Fatalf("%+v: the AJAX spider is in a plan without it", c.o)
			}
			continue
		}
		if c.o.passive {
			if planParam(planJob(t, plan, "passiveScan-wait", 0), "maxDuration") != "2" || planParam(planJob(t, plan, "passiveScan-wait", 1), "maxDuration") != "2" ||
				!strings.Contains(planJob(t, plan, "report", 0), `reportFile: "`+zapPrePassiveReportName+`"`) || !strings.Contains(planJob(t, plan, "report", 1), `reportFile: "passive.json"`) {
				t.Errorf("%+v: the passive waits and reports around the AJAX spider: %s", c.o, plan)
			}
		}
		job := planJob(t, plan, "spiderAjax", 0)
		for key, want := range map[string]string{"context": "page", "url": `"` + page.url + `"`, "maxDuration": "3", "maxCrawlDepth": "5", "numberOfBrowsers": "1",
			"browserId": "firefox-headless", "inScopeOnly": "true", "scopeCheck": "Strict", "logoutAvoidance": "true", "runOnlyIfModern": "false",
			"clickElemsOnce": "true", "clickDefaultElems": "true", "randomInputs": "true"} {
			if got := planParam(job, key); got != want {
				t.Errorf("%+v: spiderAjax %s = %q, want %q", c.o, key, got, want)
			}
		}
		if strings.Contains(job, "      elements:") {
			t.Errorf("%+v: a list of elements: %s", c.o, job)
		}
	}
}

// Every element the AJAX spider may click has short exclusions per destructive word, one contains() each (an XPath that joins words
// with "or" was ignored by ZAP on a test page): its label (text, title, aria-label, link, script; an input's value), its class and
// id, and an icon inside it. ZAP refuses a repeated description. The Vietnamese words match in capitals too.
func TestZapAjax_DestructiveElementsAreNeverClicked(t *testing.T) {
	t.Parallel()
	page := zapActivePage(t, api.ZapKindIP)
	job := planJob(t, zapPlanActive(page, zapActiveOpts{ajax: true, disruptive: true}), "spiderAjax", 0)
	entryRE := regexp.MustCompile(`(?m)^        - description: "([^"]+)"\n          element: "([a-z]+)"\n          xpath: "([^"\n]+)"$`)
	entries := entryRE.FindAllStringSubmatch(job, -1)
	if len(entries) == 0 || strings.Count(job, "- description: ") != len(entries) {
		t.Fatalf("%d exclusions read of %d: %s", len(entries), strings.Count(job, "- description: "), job)
	}
	seen := map[string]string{}
	for _, e := range entries {
		desc, tag, xp := e[1], e[2], e[3]
		if _, dup := seen[desc]; dup {
			t.Fatalf("the description %q twice (ZAP refuses the job)", desc)
		}
		seen[desc] = xp
		if !slices.Contains(zapAjaxDefaultTags, tag) || !strings.HasPrefix(xp, "//"+tag+"[") || strings.Count(xp, "contains(") != 1 || strings.Contains(xp, " or ") ||
			utf8.RuneCountInString(xp) > 220 {
			t.Errorf("%q", e[0])
		}
	}
	for _, tag := range zapAjaxDefaultTags {
		for _, w := range []string{"delete", "remove", "trash", "drop", "reset", "erase", "destroy", "purge", "wipe", "truncate", "logout", "sign out",
			"xóa", "xoá", "hủy", "huỷ", "đặt lại", "đăng xuất", "gỡ"} {
			if xp, ok := seen[tag+": "+w]; !ok || !strings.HasSuffix(xp, "'"+w+"')]") || !strings.Contains(xp, "@href") || !strings.Contains(xp, "@onclick") {
				t.Errorf("%s labelled %q may be clicked: %q", tag, w, xp)
			}
		}
		for _, w := range []string{"delete", "remove", "trash"} { // a class or id word: matched whole ("fa-trash", not "trashy")
			if xp := seen[tag+": "+w+" (class)"]; !strings.Contains(xp, "concat(@class, ' ', @id)") || !strings.HasSuffix(xp, "' "+w+" ')]") {
				t.Errorf("%s with a class or id %q may be clicked: %q", tag, w, xp)
			}
			xp, icon := seen[tag+": "+w+" (icon)"]
			if icon != (tag != "input") || icon && (!strings.HasPrefix(xp, "//"+tag+"[.//*[") || !strings.Contains(xp, "concat(@class, ' ', @alt)")) {
				t.Errorf("%s with an icon %q inside: %q (%v)", tag, w, xp, icon)
			}
		}
	}
	if !strings.Contains(seen["input: delete"], "concat(@value, ") || !strings.Contains(seen["a: delete"], "concat(., ") {
		t.Fatal("the label an exclusion reads")
	}
	// translate() folds every capital letter a word may be written in: ASCII, and each letter of the words beyond it
	label := regexp.MustCompile(`translate\(concat\([^)]*\), '([^']*)', '([^']*)'\)`).FindStringSubmatch(seen["a: xóa"])
	if label == nil || utf8.RuneCountInString(label[1]) != utf8.RuneCountInString(label[2]) {
		t.Fatalf("the label's translate(): %q", seen["a: xóa"])
	}
	up, low := []rune(label[1]), []rune(label[2])
	for _, w := range zapAjaxWords {
		if w != strings.ToLower(w) || strings.ContainsAny(w, `'"\`) || strings.TrimSpace(w) != w {
			t.Errorf("the word %q cannot be matched as written", w)
		}
		for _, r := range w {
			if !unicode.IsLetter(r) {
				continue
			}
			if i := slices.Index(low, r); i < 0 || up[i] != unicode.ToUpper(r) {
				t.Errorf("%q in capitals (%q) is not folded", w, unicode.ToUpper(r))
			}
		}
	}
	// a multi-word or Vietnamese word is no class word
	if _, ok := seen["a: sign out (class)"]; ok {
		t.Error("a class word with a space")
	}
	if _, ok := seen["a: xóa (icon)"]; ok {
		t.Error("an icon word beyond ASCII")
	}
}

// The consoles and repositories no plan requests (zapNeverRE) hold for the AJAX spider: it runs in the page's one context.
func TestZapAjax_TheConsoleExcludeHoldsForTheAjaxSpider(t *testing.T) {
	t.Parallel()
	page := zapActivePage(t, api.ZapKindIP)
	for _, o := range []zapActiveOpts{{ajax: true, disruptive: true}, {ajax: true, passive: true, disruptive: true}} {
		plan := zapPlanActive(page, o)
		if planParam(planJob(t, plan, "spiderAjax", 0), "context") != "page" || strings.Count(plan, "- name: ") != 1 ||
			!slices.Equal(planExcludes(t, plan), []string{zapNeverRE(page.url)}) || planParam(planJob(t, plan, "spiderAjax", 0), "inScopeOnly") != "true" {
			t.Fatalf("%+v: %s", o, plan)
		}
	}
}

// The container of a run with the AJAX spider, exactly: ZAP's home, /tmp, /var/tmp, /run and the work folder noexec, the driver
// folder alone exec (nosuid, nodev, 64 MiB), Firefox's one variable, 3 GiB without swap, the OOM killer's first pick; heap and pids
// unchanged. The validator takes both shapes and nothing in between.
func TestZapAjax_ArgvIsFixedAndValidated(t *testing.T) {
	t.Parallel()
	const state, wrk = "/var/lib/vedette-host", "/var/lib/vedette-host/zap/wrk"
	head := "--module /usr/lib/vedette/apparmor-containers.conf run --rm --pull=never --name vedette-zap --label io.vedette.owner=vedette-host --network vedette-zap --dns none" +
		" --add-host www.example.com:" + zapTestIP + " --cap-drop ALL --security-opt no-new-privileges --read-only" +
		" --tmpfs /home/zap:rw,noexec,nosuid,nodev,size=512m,mode=1777 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m" +
		" --tmpfs /var/tmp:rw,noexec,nosuid,nodev,size=16m --tmpfs /run:rw,noexec,nosuid,nodev,size=16m"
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
		"/var/tmp that allows exec":     set(with, at(with, zapVarTmpTmpfs), "/var/tmp:rw,size=16m"),
		"/run that allows exec":         set(without, at(without, zapRunTmpfs), "/run:rw,size=16m"),
		"podman's own /run":             slices.Delete(slices.Clone(with), at(with, zapRunTmpfs)-1, at(with, zapRunTmpfs)+1),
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
		name         string
		text         []byte
		fits         bool
		avMiB, toMiB int64
	}{
		{"7 GiB box, 5 GiB available (a test box at rest)", meminfo(7*gib, 5*gib), true, 5 << 10, 7 << 10},
		{"available exactly 3.5 GiB", meminfo(big, avail), true, 3584, 6656},
		{"available 1 kiB under 3.5 GiB", meminfo(big, avail-1), false, 3583, 6656},
		{"available 1 kiB over 3.5 GiB", meminfo(big, avail+1), true, 3584, 6656},
		{"MemTotal exactly 6.5 GiB", meminfo(big, 4*gib), true, 4 << 10, 6656},
		{"MemTotal 1 kiB under 6.5 GiB", meminfo(big-1, 4*gib), false, 4 << 10, 6655},
		{"a 6 GB box with everything free", meminfo(5600<<10, 5000<<10), false, 5000, 5600},
		{"a 4 GB box", meminfo(4*gib, 3*gib), false, 3 << 10, 4 << 10},
		{"no MemAvailable line", []byte("MemTotal: 16777216 kB\nMemFree: 8388608 kB\n"), false, 0, 16 << 10},
		{"no MemTotal line", []byte("MemAvailable: 8388608 kB\n"), false, 8 << 10, 0},
		{"a value that is not a number", []byte("MemTotal: x kB\nMemAvailable: 8388608 kB\n"), false, 8 << 10, 0},
		{"a negative value", []byte("MemTotal: 16777216 kB\nMemAvailable: -1 kB\n"), false, 0, 16 << 10},
		{"another unit", []byte("MemTotal: 16 GB\nMemAvailable: 8 GB\n"), false, 0, 0},
		{"empty", nil, false, 0, 0},
	} {
		fits, m := zapAjaxFits(c.text)
		if fits != c.fits || m.availMiB != c.avMiB || m.totalMiB != c.toMiB {
			t.Errorf("%s: fits %v (%+v), want %v (%d, %d MiB)", c.name, fits, m, c.fits, c.avMiB, c.toMiB)
		}
	}
}

// ajaxWorld is a zapWorld whose box has the memory text given (nil: none) and whose ZAP prints out.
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

// A run that asks for the AJAX spider with forms posted, on a page that is not gentle and a box with the memory, runs it: the plan has
// the job, the container is the AJAX one, and the result says it ran (ZAP's own line) with the memory read and the thresholds. Asked
// for without forms posted, or on a gentle page, it does not run and the memory is not read ("settings"); on a box without the
// memory, or whose memory cannot be read, the page runs without it at the old cap ("memory"); a run that does not ask says "off".
func TestZapAjax_TheGuardDecidesRightBeforeTheRun(t *testing.T) {
	t.Parallel()
	const gib = 1 << 20
	forms := zapPass{active: true, ajax: true, disruptive: true}
	links, noChange, gentle, notAsked := forms, forms, forms, forms
	links.disruptive, noChange.noChange, gentle.gentle, notAsked.ajax = false, true, true, false
	for _, c := range []struct {
		name    string
		pass    zapPass
		mem     []byte
		out     string
		ajax    string
		avMiB   int64
		inPlan  bool
		logPart string
	}{
		{"room for it", forms, meminfo(7*gib, 5*gib), zapAjaxFoundOut, api.ZapAjaxRan, 5 << 10, true, "AJAX spider (headless Firefox) 3 minutes, depth 5, links, buttons and form fields"},
		{"too little available", forms, meminfo(7*gib, 3*gib), zapAjaxFoundOut, api.ZapAjaxMemory, 3 << 10, false, "the AJAX spider does not run on this page: 3072 MiB of memory available of 7168 MiB"},
		{"a small box", forms, meminfo(4*gib, 3800<<10), zapAjaxFoundOut, api.ZapAjaxMemory, 3800, false, "the AJAX spider does not run"},
		{"memory not readable", forms, nil, zapAjaxFoundOut, api.ZapAjaxMemory, 0, false, "the AJAX spider does not run"},
		{"its browser loaded nothing", forms, meminfo(7*gib, 5*gib), "Job spiderAjax found 0 URLs\nJob activeScan finished, time taken: 00:01:00\n", api.ZapAjaxNoURLs, 5 << 10, true, "the AJAX spider found no URL"},
		{"ZAP never said", forms, meminfo(7*gib, 5*gib), "Job activeScan finished, time taken: 00:01:00\n", api.ZapAjaxNoURLs, 5 << 10, true, "the AJAX spider found no URL"},
		{"no forms posted", links, meminfo(7*gib, 5*gib), zapAjaxFoundOut, api.ZapAjaxSettings, 0, false, "it runs only when forms are posted"},
		{"no data-change checks", noChange, meminfo(7*gib, 5*gib), zapAjaxFoundOut, api.ZapAjaxSettings, 0, false, "it runs only when forms are posted"},
		{"a gentle page", gentle, meminfo(7*gib, 5*gib), zapAjaxFoundOut, api.ZapAjaxSettings, 0, false, "on a page that is not gentle"},
		{"not asked", notAsked, meminfo(7*gib, 5*gib), zapAjaxFoundOut, api.ZapAjaxOff, 0, false, "active web scan of"},
	} {
		w := ajaxWorld(t, c.mem, c.out)
		var l logLines
		got, err := w.o.zapRun(t.Context(), l.log, zapActivePage(t, api.ZapKindIP), c.pass)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		res := got.(api.ZapActiveResult)
		if res.Ajax != c.ajax || res.MemAvailableMB != c.avMiB {
			t.Errorf("%s: ajax %q (%d MiB), want %q (%d MiB)", c.name, res.Ajax, res.MemAvailableMB, c.ajax, c.avMiB)
		}
		read := c.ajax == api.ZapAjaxRan || c.ajax == api.ZapAjaxNoURLs || c.ajax == api.ZapAjaxMemory && c.mem != nil
		if read != (res.AjaxMinAvailableMB == 3584 && res.AjaxMinTotalMB == 6656) || read && res.MemTotalMB == 0 {
			t.Errorf("%s: the guard's reading and thresholds: %+v", c.name, res)
		}
		inPlan := strings.Contains(w.plan, "spiderAjax")
		if inPlan != c.inPlan || !slices.Equal(w.runArgv, zapActivePage(t, api.ZapKindIP).activeArgv(filepath.Join(w.o.zapDir(), "wrk"), c.inPlan)) {
			t.Errorf("%s: the AJAX spider in the plan %v, want %v; argv %q", c.name, inPlan, c.inPlan, w.runArgv)
		}
		if res.CutShort != (c.ajax == api.ZapAjaxRan) { // ZAP's line says 9 minutes: the cap of a run with the AJAX spider, not of one without
			t.Errorf("%s: cut short %v", c.name, res.CutShort)
		}
		if !l.has(c.logPart) {
			t.Errorf("%s: no log line with %q: %q", c.name, c.logPart, l.lines)
		}
		w.cleanedUp(t)
	}
}

// A run with its passive pass carries what became of the AJAX spider in its result also when its active part ended without a report,
// and keeps the passive report written before the browser started (core tells the alerts only the AJAX spider's pages showed by
// it); a run whose ZAP did not write it keeps none.
func TestZapAjax_ThePassiveReportsCarryIt(t *testing.T) {
	t.Parallel()
	for _, pre := range [][]byte{[]byte(`{"site":[{"pre":1}]}`), nil} {
		w := ajaxWorld(t, meminfo(7<<20, 5<<20), "Job spiderAjax found 138 URLs\n")
		w.passive, w.prePassive, w.report, w.runCode = []byte(`{"site":[]}`), pre, nil, 137
		got, err := w.o.zapRun(t.Context(), nolog, zapActivePage(t, api.ZapKindIP), zapPass{active: true, passive: true, ajax: true, disruptive: true})
		if err != nil {
			t.Fatal(err)
		}
		res := got.(api.ZapActiveResult)
		if res.PassiveReportID == "" || res.ActiveFailed != api.CodeZapFailed || res.Ajax != api.ZapAjaxRan || res.MemAvailableMB != 5<<10 {
			t.Fatalf("%+v", res)
		}
		if (res.PassivePreReportID != "") != (pre != nil) || res.PassivePreReportID == res.PassiveReportID {
			t.Fatalf("pre-AJAX report %q (written %v)", res.PassivePreReportID, pre != nil)
		}
		if pre != nil {
			b, err := os.ReadFile(filepath.Join(w.o.zapDir(), res.PassivePreReportID+".json"))
			if err != nil || !bytes.Equal(b, pre) {
				t.Fatalf("the pre-AJAX report kept: %q %v", b, err)
			}
		}
		w.cleanedUp(t)
	}
	// a full run says the same, and a run without the AJAX spider keeps no pre-AJAX report even when one is there
	w := ajaxWorld(t, meminfo(7<<20, 5<<20), zapAjaxFoundOut)
	w.passive, w.prePassive = []byte(`{"site":[]}`), []byte(`{"site":[]}`)
	got, err := w.o.zapRun(t.Context(), nolog, zapActivePage(t, api.ZapKindIP), zapPass{active: true, passive: true, ajax: true, disruptive: true})
	if res := got.(api.ZapActiveResult); err != nil || res.PassivePreReportID == "" || res.ReportID == "" {
		t.Fatalf("%+v %v", res, err)
	}
	w.cleanedUp(t)
	w = ajaxWorld(t, meminfo(7<<20, 5<<20), zapAjaxFoundOut)
	w.passive, w.prePassive = []byte(`{"site":[]}`), []byte(`{"site":[]}`)
	got, err = w.o.zapRun(t.Context(), nolog, zapActivePage(t, api.ZapKindIP), zapPass{active: true, passive: true, ajax: true})
	if res := got.(api.ZapActiveResult); err != nil || res.PassivePreReportID != "" || res.Ajax != api.ZapAjaxSettings {
		t.Fatalf("%+v %v", res, err)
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

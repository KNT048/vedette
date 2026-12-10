package ops

import (
	"bufio"
	"bytes"
	"os"
	"regexp"
	"strconv"

	"github.com/knt048/vedette/host/api"
)

// The AJAX spider of zap.active (host-api §6.15a, exposure INV-24a, api.ZapActiveArgs.Ajax): ZAP's crawler that drives a headless
// Firefox through the page after the regular spider, so the links and requests a page's scripts build (the routes and API calls of a
// single-page application) are attacked too. Measured on a test box (podman with AppArmor, 7 GB of RAM) against a deliberately
// vulnerable single-page shop: with forms posted it found 1,170 URLs, and the active scan then found an SQL injection the regular
// spider never reached (9 alerts instead of 4).
//
// It runs in the zap.active container with what Firefox needs and nothing more (zapActiveArgv with ajax):
//
//   - ZAP extracts geckodriver into ~/.ZAP/webdriver when it starts: that folder alone is a tmpfs that allows exec (nosuid, nodev,
//     64 MiB), while ZAP's home, /tmp and the work folder stay noexec;
//   - MOZ_ASSUME_USER_NS=0: Firefox skips its user-namespace sandbox layer, which the box's AppArmor restriction of unprivileged user
//     namespaces denies (without it the browser loads no page: 0 URLs); its seccomp layer stays, and the container is the boundary;
//   - 3 GiB of memory without swap instead of 2 (its peak measured 2,070 MiB with forms, times 1.25), and the kernel's OOM killer
//     takes the container first (--oom-score-adj=1000), before core or OpenVAS;
//   - the same network fence as every run: the browser reaches only IP:Port, with no DNS (its calls to Mozilla fail).
//
// The memory guard: right before the run the host reads /proc/meminfo. The AJAX spider runs only on a box of the larger core size
// (bigCoreMinKiB) with at least zapAjaxMinAvailKiB available (the run's peak came about a minute in, so its start is the moment that
// counts); otherwise the page runs without it, at the cap of a run without it, and the result says so (api.ZapAjaxMemory).
//
// What it clicks: without form posting (postsForms) links only, with no text typed; with it, ZAP's default elements (links, buttons,
// inputs) with random values typed into fields. In both, never an element whose text, title or aria-label (an input's value) holds
// a word of zapAjaxWords, and never a logout link (logoutAvoidance). A link may still run a script that sends a POST: the class
// of requests a crawler of a script-driven page cannot rule out.

const (
	zapAjaxMinutes = 3 // the AJAX spider's own cap (maxDuration)
	zapAjaxDepth   = 5 // its crawl depth (maxCrawlDepth)
	// With the AJAX spider the active scan gives it its minutes, and the passive rules' wait is split around it (some before, so the
	// regular spider's pages are read before the browser starts; the rest after, before the passive report), so the worst case of a
	// page stays that of a run without it, inside zapActivePageLimit and zapCombinedPageLimit. The JVM waits about a minute to
	// exit after a browser job; that wait overlaps the active scan.
	zapActiveMinutesAjax = zapActiveMinutes - zapAjaxMinutes
	zapAjaxWaitBefore    = 1
	zapAjaxWaitAfter     = zapPassiveWaitMinutes - zapAjaxWaitBefore

	// zapAjaxMinAvailKiB is the memory the box must have available right before a run with the AJAX spider: 3.5 GiB, in the kiB
	// of /proc/meminfo (the container's 3 GiB and room for the rest of the box).
	zapAjaxMinAvailKiB = 7 << 19

	zapAjaxMemCap   = "3g"
	zapDriverTmpfs  = "/home/zap/.ZAP/webdriver:rw,exec,nosuid,nodev,size=64m,mode=1777"
	zapAjaxEnv      = "MOZ_ASSUME_USER_NS=0"
	zapAjaxOOMScore = "--oom-score-adj=1000"
)

// zapAjaxWords are the labels the AJAX spider never clicks, in every mode, each one its own short XPath: on a test page, one XPath
// that joined 19 words with "or" was ignored by ZAP without an error, while one entry per word excluded every one of them. Lower
// case; matched in the element's text, title and aria-label (an input's value instead of its text), with ASCII upper case folded.
var zapAjaxWords = []string{
	"delete", "remove", "reset", "drop", "destroy", "purge", "erase", "wipe", "truncate", "clear", "uninstall", "deactivate", "disable",
	"unsubscribe", "revoke", "terminate", "shutdown", "shut down", "reboot", "restart",
	"logout", "log out", "log off", "sign out", "sign off",
	"xóa", "xoá", // Vietnamese "delete", in both spellings of its tone mark
}

// zapAjaxDefaultTags are the elements ZAP's AJAX spider clicks with clickDefaultElems.
var zapAjaxDefaultTags = []string{"a", "button", "input"}

const (
	zapUpperASCII = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	zapLowerASCII = "abcdefghijklmnopqrstuvwxyz"
)

// zapAjaxXPath is the one exclusion of word on elements tag: the form measured on the test page.
func zapAjaxXPath(tag, word string) string {
	text := "."
	if tag == "input" { // an input's label is its value
		text = "@value"
	}
	return "//" + tag + "[contains(translate(concat(" + text + ", ' ', @title, ' ', @aria-label), '" + zapUpperASCII + "', '" + zapLowerASCII + "'), '" + word + "')]"
}

// spiderAjax writes the AJAX spider's job: in the page's one context (its include path and the fixed exclude of consoles and
// repositories, zapNeverRE, hold for it as for the spider), from the page's URL, bounded in time, depth and browsers.
func (z *zapPlanWriter) spiderAjax(p zapPage, o zapActiveOpts) {
	forms := o.postsForms()
	z.w("  - type: spiderAjax",
		"    parameters:",
		"      context: page",
		"      url: "+zapQuote(p.url),
		"      maxDuration: "+strconv.Itoa(zapAjaxMinutes),
		"      maxCrawlDepth: "+strconv.Itoa(zapAjaxDepth),
		"      numberOfBrowsers: 1",
		"      browserId: firefox-headless",
		"      inScopeOnly: true",
		"      scopeCheck: Strict",
		"      logoutAvoidance: true",
		"      runOnlyIfModern: false",
		"      clickElemsOnce: true",
		"      clickDefaultElems: "+strconv.FormatBool(forms),
		"      randomInputs: "+strconv.FormatBool(forms))
	tags := zapAjaxDefaultTags
	if !forms { // links only: a button or a field would send a form
		tags = []string{"a"}
		z.w("      elements:", `        - "a"`)
	}
	z.w("      excludedElements:")
	for _, tag := range tags {
		for _, word := range zapAjaxWords {
			z.w("        - description: "+zapQuote(tag+": "+word),
				"          element: "+zapQuote(tag),
				"          xpath: "+zapQuote(zapAjaxXPath(tag, word)))
		}
	}
}

// passiveWait writes the wait for the passive rules.
func (z *zapPlanWriter) passiveWait(minutes int) {
	z.w("  - type: passiveScan-wait",
		"    parameters:",
		"      maxDuration: "+strconv.Itoa(minutes))
}

// zapActiveScanMinutes is the active scan's own cap of a page run with o (maxScanDurationInMins).
func zapActiveScanMinutes(o zapActiveOpts) int {
	if o.ajax {
		return zapActiveMinutesAjax
	}
	return zapActiveMinutes
}

// zapAjaxFits reads the text of /proc/meminfo: the AJAX spider fits when MemTotal is at least bigCoreMinKiB and MemAvailable at least
// zapAjaxMinAvailKiB. availMiB is MemAvailable in MiB, 0 when it cannot be read; text that cannot be read never fits.
func zapAjaxFits(meminfo []byte) (fits bool, availMiB int64) {
	total, avail := int64(-1), int64(-1)
	sc := bufio.NewScanner(bytes.NewReader(meminfo))
	for sc.Scan() {
		f := bytes.Fields(sc.Bytes())
		if len(f) != 3 || string(f[2]) != "kB" {
			continue
		}
		n, err := strconv.ParseInt(string(f[1]), 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch string(f[0]) {
		case "MemTotal:":
			total = n
		case "MemAvailable:":
			avail = n
		}
	}
	if avail < 0 {
		return false, 0
	}
	return total >= bigCoreMinKiB && avail >= zapAjaxMinAvailKiB, avail >> 10
}

// zapAjaxMemory reads the box's memory right before a run (a plain file read, no process).
func (o *Ops) zapAjaxMemory() (fits bool, availMiB int64) {
	b, err := os.ReadFile(o.path("proc/meminfo")) //nolint:gosec // a fixed system file under the host's root
	if err != nil {
		return false, 0
	}
	return zapAjaxFits(b)
}

// zapAjaxFoundRE is the Automation Framework's own line at the end of the AJAX spider's job.
var zapAjaxFoundRE = regexp.MustCompile(`(?m)^Job spiderAjax found ([0-9][0-9,.]*) URLs\r?$`)

// zapAjaxOutcome reads ZAP's output of a run whose plan had the AJAX spider: ran when it says it found at least one URL. A browser
// that never started finds none (measured: 0 URLs in 0 seconds), and a run that ended before the job did says nothing: neither is a
// run whose pages include the AJAX spider's.
func zapAjaxOutcome(out []byte) string {
	m := zapAjaxFoundRE.FindSubmatch(out)
	if m == nil || len(bytes.Trim(m[1], "0,.")) == 0 {
		return api.ZapAjaxNoURLs
	}
	return api.ZapAjaxRan
}

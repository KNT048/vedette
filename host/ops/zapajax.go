package ops

import (
	"bufio"
	"bytes"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/knt048/vedette/host/api"
)

// The AJAX spider of zap.active (host-api §6.15a, exposure INV-24a, api.ZapActiveArgs.Ajax): ZAP's crawler that drives a headless
// Firefox through the page after the regular spider, so the links and requests a page's scripts build (the routes and API calls of a
// single-page application) are attacked too. Measured on a test box (podman with AppArmor, 7 GB of RAM) against a deliberately
// vulnerable single-page shop: with forms posted it found 1,170 URLs, and the active scan then found an SQL injection the regular
// spider never reached (9 alerts instead of 4). With links only it found no attack the regular spider missed (5 more passive alerts),
// while a link's script can still change data: so it runs only when forms are posted.
//
// When it runs (ajaxAllowed): only when the spider posts forms (the disruptive rules with the checks that may change data: the browser
// clicks buttons and types random values into fields, which only that consent covers), never on a gentle page (a browser's burst of
// requests is not gentle), and only when the box has the memory. Asked for otherwise, the page runs without it and the result says
// why (api.ZapAjaxSettings, api.ZapAjaxMemory).
//
// It runs in the zap.active container with what Firefox needs and nothing more (zapActiveArgv with ajax):
//
//   - ZAP extracts geckodriver into ~/.ZAP/webdriver when it starts: that folder alone is a tmpfs that allows exec (nosuid, nodev,
//     64 MiB), while ZAP's home, /tmp, /var/tmp, /run and the work folder stay noexec;
//   - MOZ_ASSUME_USER_NS=0: Firefox skips its user-namespace sandbox layer, which the box's AppArmor restriction of unprivileged user
//     namespaces denies (without it the browser loads no page: 0 URLs); its seccomp layer stays, and the container is the boundary;
//   - 3 GiB of memory without swap instead of 2 (its peak measured 2,070 MiB with forms, times 1.25), and the kernel's OOM killer
//     takes the container first (--oom-score-adj=1000), before core or OpenVAS;
//   - the same network fence as every run: the browser reaches only IP:Port, with no DNS (its calls to Mozilla fail).
//
// The memory guard reads /proc/meminfo right before podman run: the AJAX spider runs only on a box of the larger core size
// (bigCoreMinKiB) with at least zapAjaxMinAvailKiB available; otherwise the page runs without it, at the cap of a run without it.
// The guard reads the box 3 to 4 minutes before Firefox starts (the JVM's start, the spider, the first passive wait), so it only
// keeps the browser off a box that is short already: what bounds the browser is the container's 3 GiB cap without swap, and the OOM
// score that makes the kernel stop ZAP before anything else on the box.
//
// What it clicks: ZAP's default elements (links, buttons, inputs), random values typed into fields, never a logout link
// (logoutAvoidance), and never an element that zapAjaxXPaths name: its text, title, aria-label, link or script (an input's value
// instead of its text) holding a word of zapAjaxWords, a class or id word that is one, or an icon inside it (a child's class or alt)
// that is one (<a onclick="del(5)"><i class="fa-trash"></i></a>).

const (
	zapAjaxMinutes = 3 // the AJAX spider's own cap (maxDuration)
	zapAjaxDepth   = 5 // its crawl depth (maxCrawlDepth)
	// With the AJAX spider the active scan gives it its minutes, and the passive rules' wait is split around it (some before, so the
	// regular spider's pages are read, and their report written, before the browser starts; the rest after, before the passive
	// report), so the worst case of a page stays that of a run without it, inside zapActivePageLimit and zapCombinedPageLimit. The
	// JVM waits about a minute to exit after a browser job; that wait overlaps the active scan.
	zapActiveMinutesAjax = zapActiveMinutes - zapAjaxMinutes
	zapAjaxWaitBefore    = 2
	zapAjaxWaitAfter     = zapPassiveWaitMinutes - zapAjaxWaitBefore

	// zapAjaxMinAvailKiB is the memory the box must have available right before a run with the AJAX spider: 3.5 GiB, in the kiB
	// of /proc/meminfo (the container's 3 GiB and room for the rest of the box).
	zapAjaxMinAvailKiB = 7 << 19

	zapAjaxMemCap   = "3g"
	zapDriverTmpfs  = "/home/zap/.ZAP/webdriver:rw,exec,nosuid,nodev,size=64m,mode=1777"
	zapAjaxEnv      = "MOZ_ASSUME_USER_NS=0"
	zapAjaxOOMScore = "--oom-score-adj=1000"

	// zapPrePassiveReportName is the passive report a run with its passive pass and the AJAX spider writes before the browser starts:
	// core marks as found with the AJAX spider only the passive alerts that are not in it (api.ZapActiveResult.PassivePreReportID).
	zapPrePassiveReportName = "passive-pre.json"
)

// ajaxAllowed says whether the AJAX spider may run on a page under o: only when the spider posts forms, never on a gentle page.
func (o zapActiveOpts) ajaxAllowed() bool { return o.postsForms() && !o.gentle }

// runsAjax says whether the page's plan has the AJAX spider: asked for, allowed, and let by the memory guard (zapRun).
func (o zapActiveOpts) runsAjax() bool { return o.ajax && o.ajaxAllowed() }

// zapAjaxWords are the labels the AJAX spider never clicks, each one its own short XPath: on a test page, one XPath that joined 19
// words with "or" was ignored by ZAP without an error, while one entry per word excluded every one of them. Lower case.
var zapAjaxWords = []string{
	"delete", "remove", "trash", "reset", "drop", "destroy", "purge", "erase", "wipe", "truncate", "clear", "uninstall", "deactivate",
	"disable", "unsubscribe", "revoke", "terminate", "shutdown", "shut down", "reboot", "restart",
	"logout", "log out", "log off", "sign out", "sign off",
	// Vietnamese: delete (both spellings of its tone mark), cancel or destroy (both), reset, log out, remove
	"xóa", "xoá", "hủy", "huỷ", "đặt lại", "đăng xuất", "gỡ",
}

// zapAjaxDefaultTags are the elements ZAP's AJAX spider clicks with clickDefaultElems.
var zapAjaxDefaultTags = []string{"a", "button", "input"}

const (
	zapUpperASCII = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	zapLowerASCII = "abcdefghijklmnopqrstuvwxyz"
	// The separators of a class, an id or a file name, read as spaces so a word of zapAjaxWords is matched whole there: "fa-trash"
	// and "btn_delete" hold one, "clearfix" and "dropdown" do not.
	zapWordSeps   = "-_./"
	zapWordSpaces = "    "
)

// zapAjaxFold is the upper and lower case of every letter of zapAjaxWords beyond ASCII (the Vietnamese ones: Ó ó, Ủ ủ, Đ đ, ...),
// added to translate() so a label in capitals ("XÓA", "HỦY") matches as one in small letters does. Only the letters of the words
// matter to contains(), and the short list keeps each XPath short.
var zapAjaxFoldUpper, zapAjaxFoldLower = func() (string, string) {
	var up, low strings.Builder
	seen := map[rune]bool{}
	for _, w := range zapAjaxWords {
		for _, r := range w {
			if r < 0x80 || seen[r] || unicode.ToUpper(r) == r {
				continue
			}
			seen[r] = true
			up.WriteRune(unicode.ToUpper(r))
			low.WriteRune(r)
		}
	}
	return up.String(), low.String()
}()

// zapAjaxXPath is one exclusion of word on elements tag (kind: zapAjaxLabel, zapAjaxClass, zapAjaxIcon), each one contains() over
// one translate(), the form measured on the test page:
//
//   - zapAjaxLabel: the element's text (an input's value), title, aria-label, link and script, as a substring;
//   - zapAjaxClass: its class and id, as a whole word;
//   - zapAjaxIcon: the class or alt of an element inside it (an icon, an image), as a whole word.
func zapAjaxXPath(tag, word, kind string) string {
	switch kind {
	case zapAjaxClass:
		return "//" + tag + "[contains(concat(' ', translate(concat(@class, ' ', @id), '" + zapUpperASCII + zapWordSeps + "', '" + zapLowerASCII + zapWordSpaces +
			"'), ' '), ' " + word + " ')]"
	case zapAjaxIcon:
		return "//" + tag + "[.//*[contains(concat(' ', translate(concat(@class, ' ', @alt), '" + zapUpperASCII + zapWordSeps + "', '" + zapLowerASCII + zapWordSpaces +
			"'), ' '), ' " + word + " ')]]"
	}
	text := "."
	if tag == "input" { // an input's label is its value
		text = "@value"
	}
	return "//" + tag + "[contains(translate(concat(" + text + ", ' ', @title, ' ', @aria-label, ' ', @href, ' ', @onclick), '" + zapUpperASCII + zapAjaxFoldUpper +
		"', '" + zapLowerASCII + zapAjaxFoldLower + "'), '" + word + "')]"
}

// The kinds of exclusion of a word (zapAjaxXPath).
const (
	zapAjaxLabel = "label"
	zapAjaxClass = "class"
	zapAjaxIcon  = "icon"
)

// zapAjaxKinds are the exclusions of word on elements tag: its label always; its class and id, and an icon inside it, for a word that
// can be a class word (one ASCII word); no icon inside an input.
func zapAjaxKinds(tag, word string) []string {
	kinds := []string{zapAjaxLabel}
	if strings.ContainsRune(word, ' ') || strings.IndexFunc(word, func(r rune) bool { return r >= 0x80 }) >= 0 {
		return kinds
	}
	kinds = append(kinds, zapAjaxClass)
	if tag != "input" {
		kinds = append(kinds, zapAjaxIcon)
	}
	return kinds
}

// spiderAjax writes the AJAX spider's job: in the page's one context (its include path and the fixed exclude of consoles and
// repositories, zapNeverRE, hold for it as for the spider), from the page's URL, bounded in time, depth and browsers. It is written
// only for a page that posts forms (ajaxAllowed): ZAP's default elements, random values typed.
func (z *zapPlanWriter) spiderAjax(p zapPage) {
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
		"      clickDefaultElems: true",
		"      randomInputs: true",
		"      excludedElements:")
	for _, tag := range zapAjaxDefaultTags {
		for _, word := range zapAjaxWords {
			for _, kind := range zapAjaxKinds(tag, word) {
				desc := tag + ": " + word
				if kind != zapAjaxLabel {
					desc += " (" + kind + ")"
				}
				z.w("        - description: "+zapQuote(desc),
					"          element: "+zapQuote(tag),
					"          xpath: "+zapQuote(zapAjaxXPath(tag, word, kind)))
			}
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
	if o.runsAjax() {
		return zapActiveMinutesAjax
	}
	return zapActiveMinutes
}

// zapAjaxMem is what the memory guard read: MemAvailable and MemTotal in MiB (0 when not read).
type zapAjaxMem struct{ availMiB, totalMiB int64 }

// zapAjaxFits reads the text of /proc/meminfo: the AJAX spider fits when MemTotal is at least bigCoreMinKiB and MemAvailable at least
// zapAjaxMinAvailKiB. Text that cannot be read never fits.
func zapAjaxFits(meminfo []byte) (bool, zapAjaxMem) {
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
	m := zapAjaxMem{availMiB: max(avail, 0) >> 10, totalMiB: max(total, 0) >> 10}
	return avail >= 0 && total >= bigCoreMinKiB && avail >= zapAjaxMinAvailKiB, m
}

// zapAjaxMemory reads the box's memory right before a run (a plain file read, no process).
func (o *Ops) zapAjaxMemory() (bool, zapAjaxMem) {
	b, err := os.ReadFile(o.path("proc/meminfo")) //nolint:gosec // a fixed system file under the host's root
	if err != nil {
		return false, zapAjaxMem{}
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

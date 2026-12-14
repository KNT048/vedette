package exposure

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// An issue seen at a URL the link guard kept ZAP from requesting is not "gone": the scan did not look there again. A page whose guard
// did not keep working closes nothing; a later scan that looked again closes what it no longer finds.
func TestWebGuard_ALinkTheGuardLeftOutKeepsItsIssueOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(xssReport) // 40012 at <page>search
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, false)
	open := func(plugin string) int {
		return e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '` + plugin + `@%' AND state = 'open'`)
	}
	scan := func() []string {
		t.Helper()
		e.advance(ScanEvery)
		res, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
		if err != nil {
			t.Fatal(err)
		}
		return e.notCheckedOf(res.RunID)
	}
	scan()
	if open("40012") != 3 {
		t.Fatalf("after the first scan: %d open 40012", open("40012"))
	}
	// The guard left /search out: its alert stays (the last step shows the same scan without the guard closes it).
	w.active, w.guard, w.guardSkipped = emptyReport, GuardArmed, []WebGuardSkip{{Path: "/search", Word: "delete"}}
	lines := scan()
	if open("40012") != 3 {
		t.Errorf("with /search left out: %d open 40012, want 3", open("40012"))
	}
	if !slices.ContainsFunc(lines, func(l string) bool {
		return strings.Contains(l, "left out a link that looks like it deletes, resets or signs out, e.g. /search; issues found there before stay open")
	}) {
		t.Errorf("no line names the link left out: %q", lines)
	}
	// The guard did not start: nothing closes, and the line says why.
	w.guard, w.guardSkipped = GuardFailed, nil
	lines = scan()
	if open("40012") != 3 {
		t.Errorf("a scan whose guard did not start closed %d issues", 3-open("40012"))
	}
	if !slices.ContainsFunc(lines, func(l string) bool {
		return strings.Contains(l, "did not start, so it sent nothing past the page itself")
	}) {
		t.Errorf("no line says the guard did not start: %q", lines)
	}
	// The guard left out URLs it could not name: nothing closes, and the line says why.
	w.guard = GuardIncomplete
	lines = scan()
	if open("40012") != 3 {
		t.Errorf("a scan whose guard left out URLs it could not name closed %d issues", 3-open("40012"))
	}
	if !slices.ContainsFunc(lines, func(l string) bool {
		return strings.Contains(l, "more than it can list. Nothing found there before was closed")
	}) {
		t.Errorf("no line says the guard left out more than it can list: %q", lines)
	}
	// A scan that looked there again closes what it no longer finds.
	w.guard = GuardArmed
	scan()
	if open("40012") != 0 {
		t.Errorf("a scan that looked again left %d issues open", open("40012"))
	}
}

// An issue seen at a path with one of the guard's address words is not "gone" after a scan whose guard ran (its plan never requests
// such a path); after a scan of a host older than the guard it closes as before.
func TestWebGuard_APathWithAnAddressWordKeepsItsIssueOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(func(page string) []byte {
		return []byte(fmt.Sprintf(`{"site":[{"@name":%q,"alerts":[{"pluginid":"40012","alert":"Cross Site Scripting (Reflected)","riskcode":"3","confidence":"2","cweid":"79","instances":[{"uri":%q}]}]}]}`,
			strings.TrimSuffix(page, "/"), page+"account/Log-Out?next=/"))
	})
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, false)
	open := func() int {
		return e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '40012@%' AND state = 'open'`)
	}
	scan := func() {
		t.Helper()
		e.advance(ScanEvery)
		if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	if open() != 3 {
		t.Fatalf("after the first scan: %d open", open())
	}
	w.active, w.guard = emptyReport, GuardArmed
	scan()
	if open() != 3 {
		t.Errorf("a scan whose guard never requests /account/Log-Out closed %d issues", 3-open())
	}
	w.guard = ""
	scan()
	if open() != 0 {
		t.Errorf("a scan of a host older than the guard left %d issues open", open())
	}
}

func TestWebGuard_UnderAnAddressWord(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]bool{
		"https://a.example/logout":             true,
		"https://a.example/account/Log-Out":    true,
		"https://a.example/user/sign_out":      true,
		"https://a.example/items/delete.php":   true,
		"https://a.example/api/Shut%20Down":    true,
		"https://a.example/a/b/drop-table":     true,
		"https://a.example/dropdown":           false,
		"https://a.example/deleted-scenes":     false,
		"https://a.example/":                   false,
		"https://a.example/search":             false,
		"https://a.example/resetting/password": false,
		"https://a.example/clear-filters":      false,
	} {
		if got := underGuardWord([]string{raw}); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

// An issue's address (scheme, host and path: the query and anything after a ';' are never kept) is under a skip when its path is the
// skip's path in any case, the skip's query left aside (the host keeps a skip with a query only when ZAP never requested its path).
func TestWebGuard_UnderAGuardSkip(t *testing.T) {
	t.Parallel()
	skips := []WebGuardSkip{{Path: "/set-up-database.php", Word: "reset"}, {Path: "/items/delete.php?id=1&confirm=yes", Word: "delete"}, {Path: "/app;jsessionid=1/logout", Word: "logout"}}
	for raw, want := range map[string]bool{
		"https://a.example/set-up-database.php": true,
		"https://a.example/SET-UP-database.php": true,
		"https://a.example/items/delete.php":    true,
		"https://a.example/app":                 true,
		"https://a.example/index.php":           false,
		"https://a.example/items":               false,
		"https://a.example/other.php":           false,
		"https://a.example/":                    false,
	} {
		if got := underGuardSkip([]string{raw}, skips, false); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
	// The root whose destructive form's submission was blocked: still scanned, so only what an attack found there stays open.
	partial := []WebGuardSkip{{Path: "/", Word: "delete", Partial: true}}
	if underGuardSkip([]string{"https://a.example/"}, partial, false) || !underGuardSkip([]string{"https://a.example/"}, partial, true) {
		t.Error("a partial skip keeps a passive issue open, or not an attack's")
	}
	var c Content
	c.addGuard("https://a.example/", GuardArmed, partial)
	if got := guardSkipsBySite(c.WebGuardSkips)[siteOf("https://a.example/")]; len(got) != 1 || !got[0].Partial {
		t.Errorf("a partial skip is kept as %+v", got)
	}
	if n := guardLine(c).NotChecked; len(n) != 0 {
		t.Errorf("a partial skip is named as a link left out: %v", n)
	}
}

// The run's one line counts the links left out and names at most three paths, never a query or a segment that may be a token.
func TestWebGuard_OneLineSaysWhatWasLeftOut(t *testing.T) {
	t.Parallel()
	c := Content{WebGuardSkips: []string{
		"https://a.example\t/logout\tlogout",
		"https://a.example\t/unsubscribe/3f9a8b7c6d5e4f3a2b1c0d9e\tunsubscribe",
		"https://a.example\t/items/delete.php?id=7&token=s3cr3t\tremove",
		"https://a.example\t/password/reset/Zm9vYmFyYmF6cXV4cXV1eHF1dXg\treset",
		"bad line",
	}}
	got := guardLine(c).NotChecked
	if len(got) != 1 {
		t.Fatalf("lines %v", got)
	}
	want := "The web scan left out 4 links that look like they delete, reset or sign out, e.g. /logout, /unsubscribe/…, /items/delete.php?…; issues found there before stay open."
	if got[0].Kind != "web" || got[0].Text != want {
		t.Errorf("line %q, want %q", got[0].Text, want)
	}
	if n := guardLine(Content{}).NotChecked; len(n) != 0 {
		t.Errorf("a run that left nothing out says %v", n)
	}
	for _, bad := range []WebGuardSkip{{Path: "relative", Word: "delete"}, {Path: "/a b", Word: "delete"}, {Path: "/" + strings.Repeat("a", maxGuardPathLen), Word: "delete"},
		{Path: "/x", Word: "<script>"}} {
		if s := sanitizeGuardSkips([]WebGuardSkip{bad}); len(s) != 0 {
			t.Errorf("%+v is kept", bad)
		}
	}
}

package ops

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// The web consoles of a database and the version-control folders that no plan of the host lets ZAP request (zapNeverRE): an exclude
// of every plan's one context, in which the spider, the passive rules and the active scan all run, whatever the page, its settings
// and the disruptive rules.

// zapEveryOpts is every combination of the options of an active plan.
func zapEveryOpts() []zapActiveOpts {
	var out []zapActiveOpts
	for i := range 1 << 5 {
		out = append(out, zapActiveOpts{disruptive: i&1 != 0, noDoS: i&2 != 0, noChange: i&4 != 0, gentle: i&8 != 0, passive: i&16 != 0})
	}
	return out
}

// Every plan the host writes (the active plan under every option, with its passive pass or not, and the passive plan of every
// passive pass alone) excludes the consoles and repositories first, then each path to skip; its spider and active scan run in that
// context, its spider's repository parsers stay off, and its passive rules read only what is in scope.
func TestZapNever_EveryPlanExcludesConsolesAndRepositories(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{api.ZapKindIP, api.ZapKindDomain} {
		for _, skip := range [][]string{nil, {"/Admin", "/users/sign_in"}} {
			p := zapActivePage(t, kind)
			p.skip = skip
			plans := map[string]string{"passive plan": zapPassivePlan(p)}
			for _, o := range zapEveryOpts() {
				plans[fmt.Sprintf("active plan %+v", o)] = zapPlanActive(p, o)
			}
			for name, plan := range plans {
				// the spider's seeds that the context's excludes do not hold: the version-control and .DS_Store parsers stay off
				for _, off := range []string{"parseGit: false", "parseSVNEntries: false", "parseDsStore: false"} {
					if strings.Count(plan, "      "+off+"\n") != strings.Count(plan, "  - type: spider\n") {
						t.Fatalf("%s: a spider without %q:\n%s", name, off, plan)
					}
				}
				ex := planExcludes(t, plan)
				if len(ex) != 1+len(skip) || ex[0] != zapNeverRE(p.url) {
					t.Fatalf("%s of %s, skip %q: excludePaths %q", name, p.url, skip, ex)
				}
				for i, prefix := range skip {
					if ex[1+i] != zapExcludeRE(p.url, prefix) {
						t.Fatalf("%s: the path to skip %s is not excluded: %q", name, prefix, ex)
					}
				}
				for _, job := range []string{"spider", "activeScan"} {
					if strings.Contains(plan, "  - type: "+job+"\n") && !strings.Contains(planJob(t, plan, job, 0), "      context: page\n") {
						t.Fatalf("%s: the %s does not run in the page's context:\n%s", name, job, plan)
					}
				}
				if !strings.Contains(planJob(t, plan, "passiveScan-config", 0), "      scanOnlyInScope: true") {
					t.Fatalf("%s: the passive rules read what is out of scope:\n%s", name, plan)
				}
			}
		}
	}
}

// The exclude matches a console's or a repository's segment at any depth and in any case, a console's folder or file with its
// version, and nothing else: not a page of the site whose name only contains one of the names, not a query that names one, not
// another port.
func TestZapNever_SegmentsAtAnyDepthInAnyCase(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{api.ZapKindIP, api.ZapKindDomain} {
		p := zapActivePage(t, kind)
		ex := planExcludes(t, zapActivePlan(p, true))
		re := regexp.MustCompile(ex[0])
		origin := strings.TrimSuffix(p.url, "/")
		hit := []string{
			"/phpmyadmin", "/phpmyadmin/", "/phpMyAdmin/index.php", "/PHPMYADMIN/sql.php?db=x&token=y", "/xampp/phpmyadmin/", "/a/b/c/phpmyadmin/x",
			"/_phpmyadmin/", "/phpma/", "/pma/", "/PMA/server_import.php", "/admin/pma/setup/index.php", "/phpMyAdminOLD/setup/index.php",
			"/phpMyAdmin-5.2.1-all-languages/", "/phpmyadmin;jsessionid=1", "/phpmyadmin#top",
			"/adminer.php", "/_adminer.php", "/adminer/", "/adminer-4.8.1.php", "/wp-content/plugins/adminer/adminer.php", "/Adminer.PHP?server=db",
			"/phppgadmin/", "/phpPgAdmin-7.13.0/intro.php", "/webmin/", "/phpliteadmin.php", "/sqlite/", "/SQLiteManager/main.php", "/mongo-express/", "/pgadmin4/", "/pgadmin/browser/", "/myadmin/", "/mysqladmin/index.php",
			"/.git", "/.git/", "/.git/HEAD", "/.GIT/config", "/static/.git/objects/ab/cd", "/.svn/entries", "/x/.svn/wc.db", "/.hg/hgrc", "/.bzr/branch/branch.conf",
		}
		miss := []string{
			"", "/", "/index.php", "/index.php?page=phpmyadmin", "/index.php?next=/phpmyadmin/", "/search?q=/.git/config", "/#/phpmyadmin",
			"/admin.php", "/editor.php", "/mysql.php", "/sql.php", "/admin/", "/administrator/", "/setup/index.php", "/db/",
			"/mypma/", "/pmanager/", "/webmind/", "/my-phpmyadmin/", "/sqlite3/", "/mongo/",
			"/.github/workflows/ci.yml", "/.gitignore", "/.gitlab-ci.yml", "/x.git/", "/.hgignore", "/.svnx/",
		}
		for _, path := range hit {
			if !re.MatchString(origin + path) {
				t.Errorf("%s: %s is requested", re, origin+path)
			}
		}
		for _, path := range miss {
			if re.MatchString(origin + path) {
				t.Errorf("%s: %s is excluded", re, origin+path)
			}
		}
		for _, other := range []string{"https://" + zapTestIP + ":9443/phpmyadmin/", "https://other.example.com/phpmyadmin/"} {
			if re.MatchString(other) {
				t.Errorf("%s: another origin's %s is excluded", re, other)
			}
		}
	}
}

// The source of the names: every path the console and repository detection templates of the nuclei pack request is excluded, except
// the names of ordinary pages that adminer-panel also tries (it confirms Adminer by the body, which a path rule cannot) and the page
// itself. A pack that renames one of the templates, or adds a path the exclude misses, turns this red.
func TestZapNever_CoversThePackConsoleTemplates(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../content/nucleipack/index.json")
	if err != nil {
		t.Fatal(err)
	}
	var idx struct {
		Templates []struct {
			ID       string   `json:"id"`
			Requests []string `json:"requests"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	sources := []string{"phpmyadmin-panel", "phpmyadmin-setup", "adminer-panel", "phppgadmin-panel", "webmin-panel", "exposed-sqlite-manager",
		"unauthenticated-mongo-express", "git-config", "git-exposure", "exposed-svn", "exposed-hg", "exposed-bzr"}
	// ordinary page names, the page itself, and phpmyadmin-setup's /setup/ and /admin/ (no console name in them)
	kept := []string{"", "/admin.php", "/editor.php", "/mysql.php", "/sql.php", "/setup/index.php", "/admin/", "/db/admin/system.users"}
	p := zapActivePage(t, api.ZapKindIP)
	re := regexp.MustCompile(zapNeverRE(p.url))
	origin := strings.TrimSuffix(p.url, "/")
	seen := map[string]int{}
	for _, tpl := range idx.Templates {
		if !slices.Contains(sources, tpl.ID) {
			continue
		}
		for _, r := range tpl.Requests {
			path, ok := strings.CutPrefix(r, "GET {{BaseURL}}")
			if !ok {
				t.Fatalf("%s: request %q is not a GET of the page's base URL", tpl.ID, r)
			}
			seen[tpl.ID]++
			if got, want := re.MatchString(origin+path), !slices.Contains(kept, path); got != want {
				t.Errorf("%s: %s excluded %v, want %v", tpl.ID, path, got, want)
			}
		}
	}
	for _, id := range sources {
		if seen[id] == 0 {
			t.Errorf("template %s is not in the pack with a request: the source of zapNeverNames changed", id)
		}
	}
	if seen["phpmyadmin-panel"] != 15 {
		t.Errorf("phpmyadmin-panel requests %d paths, the exclude was written from 15", seen["phpmyadmin-panel"])
	}
}

// The exclude is not a path to skip: a page without paths to skip runs every rule it ran before, those that request fixed file names
// too (Hidden File Finder is what reports an exposed /.git/config), and skips none.
func TestZapNever_FixedFileRulesStillRun(t *testing.T) {
	t.Parallel()
	p := zapActivePage(t, api.ZapKindIP)
	if len(p.skip) != 0 {
		t.Fatalf("a page without paths to skip holds %q", p.skip)
	}
	for _, o := range zapEveryOpts() {
		rules := planRules(t, zapPlanActive(p, o))
		for _, id := range zapFixedFileRules {
			if _, on := rules[id]; !on {
				t.Errorf("%+v: rule %d requests fixed file names and no longer runs", o, id)
			}
		}
		if slices.ContainsFunc(zapSkippedRules(p, o), func(id int) bool { return slices.Contains(zapFixedFileRules, id) }) {
			t.Errorf("%+v: skipped rules %v name a fixed-file rule", o, zapSkippedRules(p, o))
		}
		if strings.Contains(zapSettingsNote(p, o), "skipped") {
			t.Errorf("%+v: the log says paths were skipped: %q", o, zapSettingsNote(p, o))
		}
	}
	a := newZapAuthz(t)
	r, plan := a.activeWith(nil)
	rules := planRules(t, plan)
	for _, id := range zapFixedFileRules {
		if _, on := rules[id]; !on {
			t.Errorf("zap.active: rule %d requests fixed file names and no longer runs", id)
		}
	}
	if len(r.Skipped) != 0 {
		t.Errorf("zap.active without settings skipped %v", r.Skipped)
	}
}

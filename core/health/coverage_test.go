package health_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every job, schedule and kind of run the box registers is here with what reports it when it goes wrong, so a new one cannot be
// added without deciding that. "job" is the generic job.failing and job.stuck of core/jobs; "job, lasting" is a job that runs as
// long as its module is on (Job.LongLived), which core/jobs never calls stuck; any other value names the check or gives
// the reason there is none.
var coveredBy = map[string]string{
	"job agent-intake/approve-enrolled":   "job",
	"job agent-intake/node-prune":         "job",
	"job agent-intake/wazuh-pull":         "job",
	"job ai/activity-prune":               "job",
	"job ai/activity-verify":              "job",
	"job ai/logs-look":                    "job",
	"job ai/logs-run":                     "job, lasting",
	"job core/audit-prune":                "job",
	"job core/audit-verify":               "job",
	"job core/auth-prune":                 "job",
	"job core/health-lines":               "job",
	"job core/os-check":                   "job",
	"job core/run-prune":                  "job",
	"job core/sensor-cert-renew":          "job",
	"job core/software-update":            "job",
	"job core/span-upkeep":                "job",
	"job exposure/accept-expiry":          "job",
	"job exposure/auto-detect":            "job",
	"job exposure/exploited-check":        "job",
	"job exposure/greenbone-feed":         "job",
	"job exposure/ip-proof":               "job",
	"job feeds/cve-pack":                  "job",
	"job feeds/pull":                      "job",
	"job feeds/pull-heavy":                "job",
	"job findings/community-feed":         "job",
	"job findings/community-share":        "job",
	"job findings/reach-audit":            "job",
	"job findings/reconcile":              "matching.stopped (findings/matching)",
	"job findings/research":               "job, lasting",
	"job findings/urgency":                "matching.stopped (findings/matching)",
	"job findings/warm-reads":             "job",
	"job honeypot/prune":                  "job",
	"job honeypot/run":                    "job, lasting",
	"job ids/flush":                       "job",
	"job ids/purge":                       "job",
	"job inventory/agent-software-prune":  "job",
	"job inventory/ai-identity":           "job",
	"job inventory/box":                   "job",
	"job inventory/catalogue-reidentify":  "job",
	"job inventory/declared-os-reconcile": "job",
	"job inventory/entry-cleanup":         "job",
	"job inventory/identity-lapse":        "job",
	"job inventory/passive-kind-prune":    "job",
	"job inventory/recog-pass":            "job",
	"job inventory/says-prune":            "job",
	"job inventory/service-prune":         "job",
	"job logs/anomaly":                    "job",
	"job logs/purge":                      "job, lasting",
	"job logs/siem":                       "job, lasting",
	"job logs/stories":                    "job, lasting",
	"job logs/syslog":                     "job, lasting",
	"job mitigation/load-packs":           "job",
	"job notify/autoclose":                "job",
	"job notify/deliver":                  "job",
	"job notify/retention":                "job",
	"job notify/slack-listen":             "job, lasting",
	"job notify/summary":                  "job",
	"job notify/telegram-listen":          "job, lasting",
	"job notify/zalo-listen":              "job, lasting",
	"job reports/report-send":             "job",
	"job response/evaluate":               "job",
	"job response/plan":                   "job",
	"job response/sweep":                  "job",
	"job scan/recover":                    "job",
	"job scan/rescan":                     "job",
	"job scan/retention":                  "job",
	"job sensor-active/ask-round":         "job",
	"job sensor-active/prune-probes":      "job",
	"job sensor-active/upnp-round":        "job",
	"job sensor-active/window-tick":       "job",
	"run all_ports":                       "none: one device that is away fails it; a scanner that is down is scan.worker_down",
	"run backup":                          "backup.failed (core)",
	"run device_check":                    "sensor-active/scans",
	"run exposure_scan":                   "exposure/targets",
	"run lan_sweep":                       "sensor-active/scans",
	"run service_scan":                    "none: a part of an exposure scan, which reports it",
	"run snmp_read":                       "sensor-active/scans",
	"run template_scan":                   "none: a part of a vulnerability check, which reports it",
	"run vuln_check":                      "scan/checks",
	"schedule agent-intake.wazuh":         "wazuh.down (agent-intake)",
	"schedule core.backup":                "backup.failed and backup.late (core)",
	"schedule exposure.public_ip":         "none: it only skips; the detection is the job exposure/auto-detect",
	"schedule exposure.target":            "exposure/targets",
	"schedule feeds.source":               "feeds/sources",
	"schedule inventory.sweep":            "sensor-active/scans",
	"schedule notify.summary":             "channel.failing (notify)",
	"schedule reports.def":                "reports/scheduled",
	"schedule scan.vuln":                  "scan/checks",
}

// registered reads the composite literals of the kinds of registration from the source.
func registered(t *testing.T) []string {
	t.Helper()
	root := filepath.Join("..", "..")
	dirs := map[string]bool{}
	for _, top := range []string{"cmd", "core", "modules"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				dirs[filepath.Dir(path)] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	consts := map[string]map[string]string{} // package name -> constant -> value
	var files []*ast.File
	dirOf := map[*ast.File]string{}
	fset := token.NewFileSet()
	for dir := range dirs {
		entries, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range entries {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files, dirOf[f] = append(files, f), dir
			if consts[dir] == nil {
				consts[dir] = map[string]string{}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				v, ok := n.(*ast.ValueSpec)
				if !ok {
					return true
				}
				for i, name := range v.Names {
					if i < len(v.Values) {
						if lit, ok := v.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							consts[dir][name.Name], _ = strconv.Unquote(lit.Value)
						}
					}
				}
				return true
			})
		}
	}
	var out []string
	for _, f := range files {
		value := func(e ast.Expr) string {
			switch x := e.(type) {
			case *ast.BasicLit:
				v, _ := strconv.Unquote(x.Value)
				return v
			case *ast.Ident:
				return consts[dirOf[f]][x.Name]
			}
			return ""
		}
		add := func(what string, lit *ast.CompositeLit) {
			fields := map[string]string{}
			for _, el := range lit.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok {
						fields[k.Name] = value(kv.Value)
					}
				}
			}
			switch {
			case what == "job" && fields["Name"] != "":
				out = append(out, "job "+fields["Module"]+"/"+fields["Name"])
			case what == "schedule" && fields["Key"] != "":
				out = append(out, "schedule "+fields["Key"])
			case what == "run" && fields["Name"] != "":
				out = append(out, "run "+fields["Name"])
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			typ := lit.Type
			arr, isList := typ.(*ast.ArrayType)
			if isList {
				typ = arr.Elt
			}
			sel, ok := typ.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, _ := sel.X.(*ast.Ident)
			what := ""
			switch {
			case pkg.Name == "jobs" && sel.Sel.Name == "Job":
				what = "job"
			case (pkg.Name == "schedule" || pkg.Name == "coreschedule") && sel.Sel.Name == "Owner":
				what = "schedule"
			case (pkg.Name == "run" || pkg.Name == "corerun") && sel.Sel.Name == "Kind":
				what = "run"
			default:
				return true
			}
			if !isList {
				add(what, lit)
				return true
			}
			for _, el := range lit.Elts {
				if inner, ok := el.(*ast.CompositeLit); ok && inner.Type == nil {
					add(what, inner)
				}
			}
			return true
		})
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestEveryRegistrationIsCovered(t *testing.T) {
	got := registered(t)
	for _, r := range got {
		if coveredBy[r] == "" {
			t.Errorf("%q is not in coveredBy: say which check reports it when it goes wrong, or why none does", r)
		}
	}
	for r := range coveredBy {
		if !slices.Contains(got, r) {
			t.Errorf("coveredBy lists %q, which nothing registers", r)
		}
	}
}

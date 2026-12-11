package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/content/nucleipack"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/scan"
	"github.com/knt048/vedette/modules/scan/nucleiargv"
	"github.com/knt048/vedette/modules/scan/nucleiout"
	"github.com/knt048/vedette/modules/scan/pack"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

// The deep scan of a target whose testing terms are accepted, over the fakes of exposuretemplates_test.go and the
// committed pack. No process runs and no packet leaves.

func fullTarget(disruptive bool) exposure.ScanTarget {
	return exposure.ScanTarget{ID: "t-1", User: "u-admin", Mode: map[bool]exposure.ScanMode{true: modeAllGroups, false: {Full: true}}[disruptive]}
}

func fullJobOf(cves ...string) exposure.TemplateJob {
	return exposure.TemplateJob{Port: 18443, Scheme: "http", Host: ownPublicIP.String(), CVEs: cves, Scope: exposure.ScopeOwnIP, RPS: exposure.FullTemplateRPS,
		Depth: exposure.DepthFull, Service: "http", Product: "Apache httpd", CPE: "cpe:/a:apache:http_server:2.4.49"}
}

// Tech first, then what it found: the first runs hold only technologies templates; a match of nginx-version (and the -sV product
// apache) bring in the nginx and apache templates, the generic ones (git-config) and the KEV template of the port's CVE; every run
// is full at 20 a second, at most 200 templates, logged before it is sent, and no technologies template runs twice.
func TestExposureFullTechTagsChooseTheTemplates(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	f := &templatesFake{answer: func(r sensoractive.NucleiRequest) nucleiout.Outcome {
		var o nucleiout.Outcome
		for _, id := range r.Templates {
			o.Results = append(o.Results, nucleiout.Result{Template: id, Target: "8.8.8.8:18443", Matched: id == "nginx-version" || id == "git-config", MatcherName: "nginx"})
		}
		return o
	}}
	a := f.scanner()
	got, err := a.ScanTemplates(t.Context(), fullTarget(false), ownPublicIP, []exposure.TemplateJob{fullJobOf("CVE-2018-13379")})
	if err != nil {
		t.Fatal(err)
	}
	techDone, sawTech := false, map[string]bool{}
	var later []string
	for _, r := range f.reqs {
		if r.Depth != nucleiargv.DepthFull || r.Rate != nucleiargv.FullRate || r.Disruptive || len(r.Templates) > nucleiargv.MaxFullTemplates || r.Scope != nucleiargv.ScopeOwnIP {
			t.Fatalf("request %+v", r)
		}
		for _, id := range r.Templates {
			tp, _ := ix.Get(id)
			switch {
			case tp.Tech() && techDone:
				t.Fatalf("technologies template %s after the selection started", id)
			case tp.Tech():
				if sawTech[id] {
					t.Fatalf("%s ran twice", id)
				}
				sawTech[id] = true
			default:
				techDone = true
				later = append(later, id)
			}
			if !tp.RunsAt(true, false) {
				t.Fatalf("%s is not in a set a full job without the tick may run", id)
			}
		}
	}
	for _, want := range []string{"git-config", "CVE-2018-13379"} {
		if !slices.Contains(later, want) {
			t.Errorf("%s not chosen", want)
		}
	}
	nginx, apache := 0, 0
	for _, id := range later {
		tp, _ := ix.Get(id)
		nginx += boolInt(slices.Contains(tp.Tags, "nginx"))
		apache += boolInt(slices.Contains(tp.Tags, "apache"))
	}
	if nginx == 0 || apache == 0 || len(sawTech) < 800 {
		t.Errorf("nginx %d, apache %d templates chosen after %d technologies templates", nginx, apache, len(sawTech))
	}
	// each run: its probe rows, then the job
	for i, e := range f.events {
		if strings.HasPrefix(e, "run ") && (i < 1 || f.events[i-1] != "log"+strings.TrimPrefix(e, "run")) {
			t.Fatalf("event %d %.60q is not after its probe rows", i, e)
		}
	}
	var deep exposure.TemplateResult
	for _, r := range got.Results {
		if r.Template == "git-config" {
			deep = r
		}
	}
	if deep.Outcome != exposure.OutcomeMatched || deep.CVE != "" || deep.Name == "" || deep.Severity == "" {
		t.Errorf("the deep result of git-config: %+v", deep)
	}
}

// exposure sizes its bound with the full rate of nucleiargv (it may not import it).
func TestExposureFullRateIsTheGrammarsRate(t *testing.T) {
	t.Parallel()
	if exposure.FullTemplateRPS != nucleiargv.FullRate || exposure.DepthFull != nucleiargv.DepthFull {
		t.Fatalf("exposure %d %q, nucleiargv %d %q", exposure.FullTemplateRPS, exposure.DepthFull, nucleiargv.FullRate, nucleiargv.DepthFull)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// With the tick, disruptive templates and jobs run.
func TestExposureFullDisruptiveOnlyWhileTicked(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	disruptive := func(reqs []sensoractive.NucleiRequest) (jobs, tmpls int) {
		for _, r := range reqs {
			jobs += boolInt(r.Disruptive)
			for _, id := range r.Templates {
				tp, _ := ix.Get(id)
				tmpls += boolInt(tp.FullSet() == pack.SetDisruptive)
			}
		}
		return jobs, tmpls
	}
	answer := func(r sensoractive.NucleiRequest) nucleiout.Outcome {
		var o nucleiout.Outcome
		for _, id := range r.Templates {
			o.Results = append(o.Results, nucleiout.Result{Template: id, Target: "8.8.8.8:18443", Matched: id == "wordpress-detect"})
		}
		return o
	}
	ticked := &templatesFake{answer: answer}
	a := ticked.scanner()
	if _, err := a.ScanTemplates(t.Context(), fullTarget(true), ownPublicIP, []exposure.TemplateJob{fullJobOf()}); err != nil {
		t.Fatal(err)
	}
	if j, n := disruptive(ticked.reqs); j == 0 || n == 0 {
		t.Fatalf("with the tick: %d disruptive jobs, %d disruptive templates (wordpress-detect and the -sV product apache bring in their default logins)", j, n)
	}
}

// A port that is not web runs the network templates of its service and, when nmap saw TLS, the TLS checks; never an http one. (Pack
// 2026.11.5 has no network template without the tick: they all name a fixed port or wait for a reviewer.)
func TestExposureFullOtherPortRunsItsNetworkTemplates(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	f := &templatesFake{answer: func(sensoractive.NucleiRequest) nucleiout.Outcome { return nucleiout.Outcome{} }}
	a := f.scanner()
	j := fullJobOf()
	j.Scheme, j.Service, j.Product, j.CPE = "", "ssl/imap", "Dovecot imapd", ""
	if _, err := a.ScanTemplates(t.Context(), fullTarget(false), ownPublicIP, []exposure.TemplateJob{j}); err != nil {
		t.Fatal(err)
	}
	if len(f.reqs) == 0 {
		t.Fatal("no TLS check ran on an imaps port")
	}
	for _, r := range f.reqs {
		for _, id := range r.Templates {
			if tp, _ := ix.Get(id); !strings.HasPrefix(tp.Path, "network/") && !strings.HasPrefix(tp.Path, "ssl/") {
				t.Errorf("%s (%s) on an imaps port", id, tp.Path)
			}
		}
	}
}

// review r1 M1: a deep run that printed nothing for its templates (with -ms nuclei prints a line for each one it runs) says they did
// not run, in one "Not checked" line a port, and their probe rows say "Not run"; none reads "No match reported".
func TestExposureFullSilentTemplatesAreNotRun(t *testing.T) {
	t.Parallel()
	f := &templatesFake{answer: func(sensoractive.NucleiRequest) nucleiout.Outcome { return nucleiout.Outcome{} }}
	a := f.scanner()
	got, err := a.ScanTemplates(t.Context(), fullTarget(false), ownPublicIP, []exposure.TemplateJob{fullJobOf()})
	n := 0
	for _, r := range f.reqs {
		n += len(r.Templates)
	}
	want := fmt.Sprintf(notRunFull, 18443, n, n)
	if err != nil || n == 0 || !slices.Contains(got.NotChecked, want) || len(f.done) == 0 || f.done[0].Result != scan.ProbeNotRun {
		t.Fatalf("err %v, notes %q, want %q, last rows %+v", err, got.NotChecked, want, f.done)
	}
}

// Every deep http check of the committed pack has a way to a web port: a technologies template runs first, a generic one runs on
// every web port, one tagged with a product runs when a technologies template finds it, a KEV template when the port's exploited CVE
// is matched, a console check on every port, and a check of a product's flaw that sends an attack string with the disruptive checks
// and the data-change group on (orphanAttack). A pack that brings a deep check no way can choose turns this red, with the list.
func TestExposureFull_EveryDeepCheckHasAWay(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	products := pack.ProductTags(ix.Templates)
	var none []string
	for _, tp := range ix.Templates {
		if tp.FullSet() != pack.SetDeep || !strings.HasPrefix(tp.Path, "http/") {
			continue
		}
		tagged := slices.ContainsFunc(tp.Tags, func(t string) bool { return products[t] })
		if !tp.Tech() && !tp.Generic && !tagged && !tp.InKEV() && !consoleCheck(tp) && !orphanAttack(tp, products, modeAllGroups) {
			none = append(none, tp.ID)
		}
	}
	if len(none) > 0 {
		t.Fatalf("%d deep checks of pack %s that no way sends to a web port: %q", len(none), ix.Version, none)
	}
	if _, ok := ix.Get("tech-detect"); !ok {
		t.Error("tech-detect, the detection of many products by their pages, is not in the pack")
	}
}

// The checks of products no detection finds come last on a web port, after the TLS checks, so the cap of a port leaves them out
// first; a check of a product's flaw that sends an attack string comes only with the disruptive checks and the data-change group on.
func TestExposureFull_BlindChecksComeLast(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	products := pack.ProductTags(ix.Templates)
	job := fullJobOf("CVE-2018-13379")
	job.Scheme = "https"
	p := fullPorts(ownPublicIP, []exposure.TemplateJob{job}, nil)[0]
	blind := func(tp pack.Template) bool {
		return tp.Generic && !tp.InGenericFolder() || orphanAttack(tp, products, modeAllGroups)
	}
	f := tplFilter{m: modeAllGroups}
	plan, capped := webPlan(ix, products, p, foundTags(ix, products, nil, p), f, 100000)
	// the tail after the last other check: the blind ones, but those an earlier way chose (the port's CVE, a found tag)
	lastOther, blinds, attacks := -1, 0, 0
	for i, tp := range plan {
		if !blind(tp) {
			lastOther = i
			continue
		}
		blinds++
	}
	tail := plan[lastOther+1:]
	for _, tp := range tail {
		attacks += boolInt(!tp.Generic)
	}
	if capped != 0 || lastOther < 0 || attacks == 0 || len(tail) < blinds*9/10 || !strings.HasPrefix(plan[lastOther].Path, "ssl/") {
		t.Fatalf("capped %d, last other check %d (%s), %d of %d blind checks in the tail, %d attack checks", capped, lastOther,
			plan[max(lastOther, 0)].Path, len(tail), blinds, attacks)
	}
	cut, capped := webPlan(ix, products, p, foundTags(ix, products, nil, p), f, lastOther+1)
	if capped != len(tail) || !slices.EqualFunc(cut, plan[:lastOther+1], func(a, b pack.Template) bool { return a.ID == b.ID }) {
		t.Fatalf("a room of %d leaves out %d templates, want the %d of the tail", lastOther+1, capped, len(tail))
	}
	for name, m := range map[string]exposure.ScanMode{"without the disruptive checks": {Full: true}, "without the data-change group": without(exposure.GroupChange)} {
		bare := fullPorts(ownPublicIP, []exposure.TemplateJob{fullJobOf()}, nil)[0] // no exploited CVE: none chosen by its CVE
		plan, _ := webPlan(ix, products, bare, foundTags(ix, products, nil, bare), tplFilter{m: m}, 100000)
		if i := slices.IndexFunc(plan, func(tp pack.Template) bool { return blind(tp) && !tp.Generic }); i >= 0 {
			t.Errorf("%s: %s, a check of an undetected product's flaw that sends an attack string, is chosen", name, plan[i].ID)
		}
	}
	// once a technologies template finds its product, the check waits for that product like any other
	i := slices.IndexFunc(ix.Templates, func(tp pack.Template) bool { return orphanAttack(tp, products, modeAllGroups) })
	if i < 0 {
		t.Fatal("no orphan attack check in the pack")
	}
	tp := ix.Templates[i]
	found := maps.Clone(products)
	for _, tag := range tp.Tags {
		if !pack.Attacks([]string{tag}) && !pack.GenericTag(tag) {
			found[tag] = true
		}
	}
	if orphanAttack(tp, found, modeAllGroups) {
		t.Errorf("%s (tags %v) is an orphan attack although a technologies template finds its product", tp.ID, tp.Tags)
	}
}

package main

import (
	"context"
	"errors"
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

// Every deep http check of the committed pack has a way to a web port: a technologies template runs first, one tagged with a
// product runs when a technologies template finds it, a KEV template when the port's exploited CVE is matched, a console check on
// every port, a generic one on every web port in the second pass, and in the same pass with the disruptive checks and the
// data-change group a check of a product's flaw that nothing on the port names (undetectedCheck). A pack that brings a deep check no
// way can choose turns this red, with the list; one that changes the checks every web port gets blind turns the counts red: read
// the new templates before raising them.
func TestExposureFull_EveryDeepCheckHasAWay(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	products := pack.ProductTags(ix.Templates)
	var none []string
	generic, undetected := 0, 0
	for _, tp := range ix.Templates {
		if tp.FullSet() != pack.SetDeep || !strings.HasPrefix(tp.Path, "http/") {
			continue
		}
		generic += boolInt(tp.Generic)
		undetected += boolInt(undetectedCheck(tp, products, modeAllGroups))
		tagged := slices.ContainsFunc(tp.Tags, func(t string) bool { return products[t] })
		if !tp.Tech() && !tp.Generic && !tagged && !tp.InKEV() && !consoleCheck(tp) && !undetectedCheck(tp, products, modeAllGroups) {
			none = append(none, tp.ID)
		}
	}
	if len(none) > 0 {
		t.Fatalf("%d deep checks of pack %s that no way sends to a web port: %q", len(none), ix.Version, none)
	}
	if ix.Version != "2026.12.1" || generic != 2067 || undetected != 644 {
		t.Errorf("pack %s: %d generic checks, %d checks of undetected products (pinned for 2026.12.1: 2067, 644)", ix.Version, generic, undetected)
	}
	if _, ok := ix.Get("tech-detect"); !ok {
		t.Error("tech-detect, the detection of many products by their pages, is not in the pack")
	}
}

// secondPassScan runs a deep scan of two web ports (18443, 18444) with the fakes; answer may stop the context it is given.
func secondPassScan(ctx context.Context, t *testing.T, disruptive bool, runErrs map[int]error, answer func(r sensoractive.NucleiRequest)) ([]sensoractive.NucleiRequest, exposure.TemplateScan, error) {
	t.Helper()
	f := &templatesFake{runErrs: runErrs, answer: func(r sensoractive.NucleiRequest) nucleiout.Outcome {
		if answer != nil {
			answer(r)
		}
		var o nucleiout.Outcome
		for _, id := range r.Templates {
			o.Results = append(o.Results, nucleiout.Result{Template: id, Target: "8.8.8.8:18443"})
		}
		return o
	}}
	second := fullJobOf()
	second.Port = 18444
	got, err := f.scanner().ScanTemplates(ctx, fullTarget(disruptive), ownPublicIP, []exposure.TemplateJob{fullJobOf(), second})
	return f.reqs, got, err
}

// The checks every web port gets (the generic templates, and with the disruptive checks and the data-change group the checks of
// products nothing on the port names) go in a second pass, once every port's own plan ran: a long pass never costs a later port its
// exploited CVEs' templates. A check of an undetected product leaves only with both on, and only a check whose every request is a GET
// or a HEAD and none of whose tags is a product a technologies template finds.
func TestExposureFull_TheChecksOfEveryWebPortComeInASecondPass(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	products := pack.ProductTags(ix.Templates)
	undetected := func(id string) bool { tp, _ := ix.Get(id); return undetectedCheck(tp, products, modeAllGroups) }
	later := func(id string) bool {
		tp, _ := ix.Get(id)
		return tp.Generic || undetectedCheck(tp, products, modeAllGroups)
	}
	reqs, _, err := secondPassScan(t.Context(), t, true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	lastFirst := map[int]int{} // port -> the last request of its first pass
	var second []int           // the ports of the second pass's requests, in order
	sawUndetected := false
	for i, r := range reqs {
		if slices.ContainsFunc(r.Templates, func(id string) bool { return !later(id) }) {
			lastFirst[r.Targets[0].Port] = i
			if len(second) > 0 {
				t.Fatalf("request %d of port %d holds a first-pass template after the second pass started", i, r.Targets[0].Port)
			}
			continue
		}
		second = append(second, r.Targets[0].Port)
		sawUndetected = sawUndetected || slices.ContainsFunc(r.Templates, undetected)
	}
	if len(second) < 2 || second[0] != 18443 || !slices.Contains(second, 18444) || lastFirst[18444] < lastFirst[18443] || !sawUndetected {
		t.Fatalf("second pass %v, last first-pass requests %v, undetected checks sent %t", second, lastFirst, sawUndetected)
	}
	reqs, _, err = secondPassScan(t.Context(), t, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reqs {
		if i := slices.IndexFunc(r.Templates, undetected); i >= 0 {
			t.Fatalf("without the disruptive checks %s, a check of a product nothing named, was sent", r.Templates[i])
		}
	}
	i := slices.IndexFunc(ix.Templates, func(tp pack.Template) bool { return undetectedCheck(tp, products, modeAllGroups) })
	if i < 0 {
		t.Fatal("no undetected check in the pack")
	}
	tp := ix.Templates[i]
	post := tp
	post.Requests = append(slices.Clone(tp.Requests), "POST {{BaseURL}}/x")
	found := maps.Clone(products)
	for _, tag := range tp.Tags {
		if !pack.GenericTag(tag) {
			found[tag] = true
		}
	}
	if undetectedCheck(tp, products, without(exposure.GroupChange)) || undetectedCheck(post, products, modeAllGroups) || undetectedCheck(tp, found, modeAllGroups) {
		t.Errorf("%s (tags %v) is sent without the data-change group, with a POST, or though its product is found", tp.ID, tp.Tags)
	}
	// the second pass: the generic templates first, leaving out what the plan holds, within the port's room
	p := fullPorts(ownPublicIP, []exposure.TemplateJob{fullJobOf()}, nil)[0]
	f := tplFilter{m: modeAllGroups}
	all, _ := laterPlan(ix, products, p, f, nil, 100000)
	cut, capped := laterPlan(ix, products, p, f, all[:1], 5)
	if len(all) < 2500 || !all[0].Generic || len(cut) != 5 || capped != len(all)-6 || slices.ContainsFunc(cut, func(x pack.Template) bool { return x.ID == all[0].ID }) {
		t.Fatalf("second pass of %d checks; with the first in the plan and a room of 5: %d kept, %d capped", len(all), len(cut), capped)
	}
}

// When the step's time runs out in a port's first pass, the ports before it ran their own plan but not their second pass: a line
// names them. A run stopped during the second pass is stopped, as in the first.
func TestExposureFull_ASecondPassNotSentIsSaid(t *testing.T) {
	t.Parallel()
	reqs, _, err := secondPassScan(t.Context(), t, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := slices.IndexFunc(reqs, func(r sensoractive.NucleiRequest) bool { return r.Targets[0].Port == 18444 })
	_, got, err := secondPassScan(t.Context(), t, false, map[int]error{first + 1: context.DeadlineExceeded}, nil)
	want := fmt.Sprintf(fullLaterNotSent, "port 18443")
	if err != nil || !slices.Contains(got.NotChecked, want) || !slices.Contains(got.NotChecked, fmt.Sprintf(fullSlow, "port 18444")) {
		t.Fatalf("err %v, lines %q", err, got.NotChecked)
	}
	ix, _ := nucleipack.Index()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	_, _, err = secondPassScan(ctx, t, false, nil, func(r sensoractive.NucleiRequest) {
		if !slices.ContainsFunc(r.Templates, func(id string) bool { tp, _ := ix.Get(id); return !tp.Generic }) {
			stop() // the first run of the second pass: stopped before the next one
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a run stopped in the second pass: err %v", err)
	}
}

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/content/nucleipack"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/scan/nucleiargv"
	"github.com/knt048/vedette/modules/scan/nucleiout"
	"github.com/knt048/vedette/modules/scan/pack"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

// The checks core sends to every web port of a deep scan beyond the pack's generic ones (everyWebPort), held against the committed
// pack: nuclei's generic GET attack checks only with the disruptive checks and the data-change group on, and the exposure checks of the
// database web consoles the active web scan never enters, each at its own set.

// The pinned lists of pack 2026.12.1 (as of 2026.11.5). A pack that changes them turns this red: read the new templates before raising the numbers.
var (
	wantGenericAttacks = []string{"crlf-injection-generic", "error-based-sql-injection", "generic-env", "generic-j2ee-lfi", "generic-linux-lfi",
		"host-header-injection", "top-xss-params", "xss-fuzz", "xss-uri-reflected"}
	// the consoles' checks of the deep set (sent on every deep scan) and of the disruptive set (with the disruptive checks and the
	// data-change group); pgadmin-exposure is a generic template of the pack already
	wantConsoleDeep       = []string{"adminer-panel", "pgadmin-exposure", "phppgadmin-panel", "unauthenticated-mongo-express", "webmin-panel"}
	wantConsoleDisruptive = []string{"phpmyadmin-panel", "phpmyadmin-setup", "phpmyadmin-unauth-access", "pma-server-import"}
)

func everyPortIDs(t *testing.T, ix *pack.Index, keep func(pack.Template) bool) (ids []string, lines int) {
	t.Helper()
	for _, tp := range ix.Templates {
		if keep(tp) {
			ids, lines = append(ids, tp.ID), lines+len(tp.Requests)
		}
	}
	slices.Sort(ids)
	return ids, lines
}

// The final lists: the generic attack checks (generic-linux-lfi, top-xss-params and xss-fuzz among them) and the consoles' checks.
// Left out on purpose: generic-windows-lfi and cache-poisoning carry a product tag (windows, cache): they run when it is found.
func TestExposureEveryPort_TheChecksArePinned(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	products := pack.ProductTags(ix.Templates)
	attacks, _ := everyPortIDs(t, ix, func(tp pack.Template) bool { return genericAttack(tp, products) })
	if !slices.Equal(attacks, wantGenericAttacks) {
		t.Fatalf("generic attack checks (pack %s):\n got %q\nwant %q", ix.Version, attacks, wantGenericAttacks)
	}
	consoles, _ := everyPortIDs(t, ix, consoleCheck)
	want := slices.Sorted(slices.Values(append(slices.Clone(wantConsoleDeep), wantConsoleDisruptive...)))
	if !slices.Equal(consoles, want) {
		t.Fatalf("console checks (pack %s):\n got %q\nwant %q", ix.Version, consoles, want)
	}
	for _, id := range consoles {
		tp, _ := ix.Get(id)
		if deep := slices.Contains(wantConsoleDeep, id); deep != (tp.FullSet() == pack.SetDeep) {
			t.Errorf("%s: set %q", id, tp.FullSet())
		}
	}
	for _, id := range append(slices.Clone(attacks), consoles...) {
		tp, _ := ix.Get(id)
		if !getOnly(tp) || templateGroup(tp) == exposure.GroupLogins || templateGroup(tp) == exposure.GroupDoS || tp.Tech() {
			t.Errorf("%s: requests %q, group %v", id, tp.Requests, templateGroup(tp).Names())
		}
	}
	for id, tag := range map[string]string{"generic-windows-lfi": "windows", "cache-poisoning": "cache"} {
		if tp, ok := ix.Get(id); !ok || !strings.HasPrefix(tp.Path, genericAttackDir) || !products[tag] || genericAttack(tp, products) {
			t.Errorf("%s: a generic check with the product tag %s is sent on every port (or the pack changed): %+v", id, tag, tp)
		}
	}
	// a request that is not a known GET or HEAD leaves the template out
	tp, _ := ix.Get("generic-linux-lfi")
	for _, extra := range []string{"POST {{BaseURL}}/x", pack.RequestUnknown, "get {{BaseURL}}/"} {
		bad := tp
		bad.Requests = append(slices.Clone(tp.Requests), extra)
		if genericAttack(bad, products) || getOnly(bad) {
			t.Errorf("a template that also sends %q is taken", extra)
		}
	}
	if bad := tp; func() bool { bad.Requests = nil; return getOnly(bad) }() {
		t.Error("an index without the list of requests is taken as GET only")
	}
	// never a check of the denial-of-service or login groups, and only the disruptive set's data-change group
	for name, change := range map[string]func(*pack.Template){
		"a dos tag":           func(c *pack.Template) { c.Tags = append(slices.Clone(c.Tags), "dos") },
		"a crash in its name": func(c *pack.Template) { c.Name = "Generic parser crash" },
		"a default-login tag": func(c *pack.Template) { c.Tags = append(slices.Clone(c.Tags), "default-login") },
		"the deep set":        func(c *pack.Template) { c.Sets = []string{pack.SetDeep} },
		"another folder":      func(c *pack.Template) { c.Path = "http/vulnerabilities/other/generic-linux-lfi.yaml" },
		"a product tag":       func(c *pack.Template) { c.Tags = append(slices.Clone(c.Tags), "wordpress") },
	} {
		c := tp
		change(&c)
		if genericAttack(c, products) {
			t.Errorf("generic-linux-lfi with %s is taken", name)
		}
	}
	console, _ := ix.Get("phpmyadmin-panel")
	for name, change := range map[string]func(*pack.Template){
		"a default-login tag": func(c *pack.Template) { c.Tags = append(slices.Clone(c.Tags), "default-login") },
		"a dos tag":           func(c *pack.Template) { c.Tags = append(slices.Clone(c.Tags), "dos") },
		"a POST":              func(c *pack.Template) { c.Requests = append(slices.Clone(c.Requests), "POST {{BaseURL}}/phpmyadmin/") },
		"the cves folder": func(c *pack.Template) {
			c.Path = "http/cves/2026/CVE-2026-0001.yaml"
			c.Tags = []string{"phpmyadmin", "xss"}
		},
	} {
		c := console
		change(&c)
		if consoleCheck(c) {
			t.Errorf("phpmyadmin-panel with %s is taken", name)
		}
	}
}

// The budget the two classes add to one web port beyond the pack's generic templates: 9 generic attack checks of 114 request
// lines, and 5 console checks of 49 lines (pgadmin-exposure, adminer-panel, webmin-panel and unauthenticated-mongo-express are
// generic templates of pack 2026.12.1: no technologies template detects their product). At FullRate (20 a second) the 163 lines
// take about 8 seconds a port, at the gentle rate (4 a second) about 41; without the disruptive checks only the one deep console
// check left (2 lines) is added.
func TestExposureEveryPort_Budget(t *testing.T) {
	t.Parallel()
	ix, err := nucleipack.Index()
	if err != nil {
		t.Fatal(err)
	}
	products := pack.ProductTags(ix.Templates)
	attacks, attackLines := everyPortIDs(t, ix, func(tp pack.Template) bool { return genericAttack(tp, products) })
	added, addedLines := everyPortIDs(t, ix, func(tp pack.Template) bool { return consoleCheck(tp) && !tp.Generic })
	deepAdded, deepLines := everyPortIDs(t, ix, func(tp pack.Template) bool { return consoleCheck(tp) && !tp.Generic && tp.FullSet() == pack.SetDeep })
	if len(attacks) != 9 || attackLines != 114 || len(added) != 5 || addedLines != 49 || len(deepAdded) != 1 || deepLines != 2 {
		t.Fatalf("attacks %d/%d lines, consoles %d/%d lines, of the deep set %d/%d lines", len(attacks), attackLines, len(added), addedLines, len(deepAdded), deepLines)
	}
	if secs := (attackLines + addedLines) / nucleiargv.FullRate; secs > 10 {
		t.Fatalf("the checks of every web port take %d s a port at the full rate", secs)
	}
	// they fit in the room of a port next to what the pack chooses there (an Apache port with an exploited CVE, every group on)
	p := fullPorts(ownPublicIP, []exposure.TemplateJob{fullJobOf("CVE-2018-13379")}, nil)[0]
	f := tplFilter{m: modeAllGroups}
	tech := len(filterTemplates(ix, func(tp pack.Template) bool { return tp.Tech() && f.runs(tp) }))
	plan, capped := webPlan(ix, products, p, foundTags(ix, products, nil, p), f, exposure.FullTemplatesPerPort-tech)
	if capped != 0 {
		t.Fatalf("the port leaves %d templates out", capped)
	}
	for _, id := range append(append(slices.Clone(wantGenericAttacks), wantConsoleDeep...), wantConsoleDisruptive...) {
		if !slices.ContainsFunc(plan, func(tp pack.Template) bool { return tp.ID == id }) {
			t.Errorf("%s is not in the plan of the port", id)
		}
	}
}

// The gates: a generic attack check leaves core only with the disruptive checks and the data-change group on; a console check at its
// own set and group. The mode decides, whoever started the run: a run the box starts by itself has the mode of the schedule (no
// disruptive checks), and the same mode sends the same checks for a person and for the box.
func TestExposureEveryPort_OnlyWithDisruptiveAndChange(t *testing.T) {
	t.Parallel()
	sent := func(user string, m exposure.ScanMode) []string {
		f := &templatesFake{answer: func(r sensoractive.NucleiRequest) nucleiout.Outcome {
			var o nucleiout.Outcome
			for _, id := range r.Templates {
				o.Results = append(o.Results, nucleiout.Result{Template: id, Target: "8.8.8.8:18443"})
			}
			return o
		}}
		st := fullTarget(false)
		st.User, st.Mode = user, m
		if _, err := f.scanner().ScanTemplates(t.Context(), st, ownPublicIP, []exposure.TemplateJob{fullJobOf()}); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range f.reqs {
			out = append(out, r.Templates...)
		}
		return out
	}
	all := append(append(slices.Clone(wantGenericAttacks), wantConsoleDeep...), wantConsoleDisruptive...)
	for _, tc := range []struct {
		name string
		user string
		m    exposure.ScanMode
		want []string
	}{
		{"every group", "u-admin", modeAllGroups, all},
		{"every group, started by the box", exposure.SystemUser, modeAllGroups, all},
		{"deep, no disruptive checks", "u-admin", exposure.ScanMode{Full: true}, wantConsoleDeep},
		{"the schedule's mode", exposure.SystemUser, exposure.ScanMode{Full: true}, wantConsoleDeep},
		{"data change off", "u-admin", without(exposure.GroupChange), wantConsoleDeep},
		{"only data change on", "u-admin", exposure.ScanMode{Full: true, Disruptive: true, Change: true, Off: exposure.GroupDoS | exposure.GroupLogins}, all},
	} {
		got := sent(tc.user, tc.m)
		for _, id := range all {
			if slices.Contains(got, id) != slices.Contains(tc.want, id) {
				t.Errorf("%s: %s sent %v", tc.name, id, slices.Contains(got, id))
			}
		}
	}
}

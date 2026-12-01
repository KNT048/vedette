package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/scan/nucleiout"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

// The web paths to skip against every request a nuclei template can send, over the committed pack: a template runs only when all
// of its requests are known and outside every prefix to skip.

// sentIDs runs one scan of the box's own IP with skip as the web paths to skip and returns the ids handed to nuclei and the lines.
func sentIDs(t *testing.T, full bool, skip []string, jobs ...exposure.TemplateJob) ([]string, []string) {
	t.Helper()
	f := &templatesFake{answer: func(r sensoractive.NucleiRequest) nucleiout.Outcome {
		var o nucleiout.Outcome
		for _, id := range r.Templates {
			o.Results = append(o.Results, nucleiout.Result{Template: id, Target: "8.8.8.8:18443"})
		}
		return o
	}}
	a := f.scanner()
	st := exposure.ScanTarget{User: "u-admin"}
	if full {
		st = fullTarget(true)
	}
	st.SkipPaths = skip
	got, err := a.ScanTemplates(t.Context(), st, ownPublicIP, jobs)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range f.reqs {
		ids = append(ids, r.Templates...)
	}
	return ids, got.NotChecked
}

// A path: template whose second request is under a prefix (CVE-2020-36289: /secure/…, then /jira/secure/…) is not sent; a raw
// template whose second request is under one (CVE-2022-2314: GET /wp-content/…, then GET /wp-admin/admin-post.php) is not sent
// either; a template whose requests are all outside (CVE-2010-1870: /lui/, /hub/) is sent. The run says how many were left out.
func TestSkipPaths_ALaterRequestUnderAPrefixKeepsTheTemplateOut(t *testing.T) {
	t.Parallel()
	job := fullJobOf("CVE-2020-36289", "CVE-2022-2314", "CVE-2010-1870")
	ids, _ := sentIDs(t, true, nil, job)
	for _, id := range []string{"CVE-2020-36289", "CVE-2022-2314", "CVE-2010-1870"} {
		if !slices.Contains(ids, id) {
			t.Fatalf("with no paths to skip %s is not sent: %q", id, ids)
		}
	}
	ids, lines := sentIDs(t, true, []string{"/jira/", "/wp-admin/"}, job)
	for _, id := range []string{"CVE-2020-36289", "CVE-2022-2314"} {
		if slices.Contains(ids, id) {
			t.Errorf("%s was sent although one of its requests is under a path to skip", id)
		}
	}
	if !slices.Contains(ids, "CVE-2010-1870") {
		t.Errorf("CVE-2010-1870 (every request outside the paths to skip) was not sent: %q", ids)
	}
	if !slices.ContainsFunc(lines, func(l string) bool {
		return strings.Contains(l, "left out") && strings.Contains(l, "/jira/, /wp-admin/") && strings.Contains(l, "port 18443")
	}) {
		t.Errorf("no line says what the paths left out: %q", lines)
	}
}

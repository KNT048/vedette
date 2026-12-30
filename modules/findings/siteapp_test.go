package findings

import (
	"strings"
	"testing"
)

const windowsPC = "Microsoft Windows 11 Pro 10.0.26100.4061"

// A web site a browser installed as an app has a page's title and a constant version: "Widget Server 1.0" is somebody's page, not a
// release older than every fix. It opens nothing and asks nothing; the program of that name does, and so does a package of a Linux machine.
func TestMatch_ASiteInstalledAsAnAppIsNoProgram(t *testing.T) {
	t.Parallel()
	vs := []Vuln{formsVuln("CVE-2026-0041", "", "", Affected{CPE: "cpe:2.3:a:jenkins:jenkins:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.500"}})}
	for _, c := range []struct {
		os, publisher, version string
		found                  int
	}{
		{windowsPC, `Microsoft\Edge`, "1.0", 0}, {windowsPC, `Google\Chrome`, "1.0", 0}, {windowsPC, "ci.corp.example", "1.0.0.0", 0},
		{windowsPC, "Jenkins", "1.0", 1}, {windowsPC, "Jenkins", "1.0.0.0", 1}, // a program that states no publisher
		{windowsPC, "Jenkins", "2.401", 1}, {windowsPC, "Jenkins Project", "1.0", 1}, {"Alpine Linux v3.23", "Jenkins", "1.0", 1},
	} {
		s := formsLine("agent", c.publisher, "Jenkins", c.version)
		a := formsAsset(s)
		a.OS, a.AgentOS = c.os, c.os
		if res := MatchAsset(a, vs, nil, formsNow); len(res.New)+len(res.Unchecked) != c.found {
			t.Errorf("%s by %q on %s: %d findings, %d questions; want %d", c.version, c.publisher, c.os, len(res.New), len(res.Unchecked), c.found)
		}
	}
}

// What such a site opened before ends as Vedette's own wrong match, never as a patch: nothing on the device changed.
func TestReconcile_ASitesFindingIsTakenBackNotPatched(t *testing.T) {
	t.Parallel()
	for _, exploited := range []bool{false, true} {
		e, a := widgetWorld(t)
		line := &a.Software[0]
		line.Display, line.Vendor, line.Product, line.Version = "Widget Server", `Microsoft\Edge`, "Widget Server", "1.0"
		v := Vuln{CVE: widgetCVE, NVDAnswered: true, Affected: []Affected{{CPE: "cpe:2.3:a:widget_server:widget_server:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "3.3"}}}}
		if exploited {
			v.Vendor, v.Product, v.Source = "Widget Server", "Widget Server", "cisa-kev"
		}
		if f := widgetPass(t, e, a, v); f.State != StateOpen || !f.Detected { // read as a program, as an older release did
			t.Fatalf("setup: %+v, want open", f)
		}
		a.OS, a.AgentOS = windowsPC, windowsPC
		f := widgetPass(t, e, a, v)
		if f.State != StateHandled || f.Resolution != ResolutionNotRelevant || f.Via != ViaDataCorrected || f.held() != "" || f.Detected {
			t.Fatalf("exploited %v: %s %s/%s held %q, want not relevant, the match corrected", exploited, f.State, f.Resolution, f.Via, f.held())
		}
		if !strings.Contains(f.Note, "is a web site a browser installed as an app") {
			t.Errorf("closing note %q", f.Note)
		}
	}
}

// A release that did not know sites named one as the catalogue's product of its title, so its line goes when the agent's next list names
// the site itself: that is no removal and no patch either. The same line gone for good is.
func TestReconcile_ASiteNamedAsAProductIsTakenBackWhenItsLineGoes(t *testing.T) {
	t.Parallel()
	site := Software{ID: "s-2", Display: "Acme Widget Server", Vendor: `Google\Chrome`, Product: "Acme Widget Server", Version: "1.0", Source: "agent"}
	for name, c := range map[string]struct {
		now        []Software
		resolution Resolution
		via        Via
	}{
		"the site is listed":      {[]Software{site}, ResolutionNotRelevant, ViaDataCorrected},
		"nothing of it is listed": {[]Software{}, ResolutionPatched, ViaSoftwareRemoved},
	} {
		e, a := widgetWorld(t)
		a.OS, a.AgentOS = windowsPC, windowsPC
		a.Software[0].Version = "1.0"
		v := heldVuln(false, VersionRange{EndExcl: "3.3"})
		if f := widgetPass(t, e, a, v); f.State != StateOpen || !f.Detected {
			t.Fatalf("setup: %+v, want open", f)
		}
		a.Software = c.now
		if f := widgetPass(t, e, a, v); f.State != StateHandled || f.Resolution != c.resolution || f.Via != c.via {
			t.Errorf("%s: %s %s/%s, note %q; want %s/%s", name, f.State, f.Resolution, f.Via, f.Note, c.resolution, c.via)
		}
	}
}

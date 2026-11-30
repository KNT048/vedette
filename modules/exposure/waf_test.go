package exposure

import (
	"slices"
	"strings"
	"testing"

	corerun "github.com/knt048/vedette/core/run"
)

// INV-48: the line names the pages, the firewall and the status, and asks to allow the box's public IP during the scans that hit it.
func TestWAF_TheLineSaysWhichFirewallAndWhatToAllow(t *testing.T) {
	t.Parallel()
	one := wafLine([]BlockedPage{{URL: "https://www.acme.example", Host: "www.acme.example", IP: ipB, Port: 443, Status: 403, WAF: "Cloudflare"}}, ipA, true)
	if one != "Web checks: https://www.acme.example answered this box with a block or challenge page of Cloudflare (HTTP 403), not the site, so the web checks did not test it. Allow this box's public IP "+ipA+" in Cloudflare during deep scans." {
		t.Fatalf("one page: %q", one)
	}
	var many []BlockedPage
	for _, h := range []string{"a", "b", "c"} {
		many = append(many, BlockedPage{URL: "https://" + h + ".acme.example", Host: h + ".acme.example", IP: ipB, Port: 443, Status: 403, WAF: "Akamai"})
	}
	if got := wafLine(many, "", false); !strings.Contains(got, "https://a.acme.example, https://b.acme.example and 1 more answered") ||
		!strings.HasSuffix(got, "did not test them. Allow this box's public IP in Akamai during scans.") || len(got) > maxLineText {
		t.Fatalf("three pages: %q", got)
	}
	if wafLine(nil, ipA, true) != "" {
		t.Fatal("a line with no blocked page")
	}
	if got := sanitizeBlocked([]BlockedPage{{URL: "https://x.acme.example", Host: "x.acme.example", IP: "not an ip", Port: 443, WAF: "Cloudflare"},
		{URL: "https://y.acme.example", Host: "y.acme.example", IP: ipB, Port: 0, WAF: "Cloudflare"},
		{URL: "https://z.acme.example", Host: "z.acme.example", IP: ipB, Port: 443, WAF: "<script>"}}); len(got) != 0 {
		t.Fatalf("kept %+v", got)
	}
}

// INV-48: templates that ran on a port whose page a firewall answers with its block page found nothing of the site: no template
// issue there is taken as fixed, and the template step ends partly done with the line.
func TestWAF_TemplatesOnABlockedPortCloseNothing(t *testing.T) {
	t.Parallel()
	e, f := tplEnv(t)
	f.results = []TemplateResult{{Port: 80, Template: "CVE-2021-42013", CVE: "CVE-2021-42013", Outcome: OutcomeNoMatch}}
	s := e.scanIP(Content{Ports: []PortRow{{IP: ipA, Port: 80, Service: "http", HTTP: true}},
		Blocked: []BlockedPage{{URL: "http://" + ipA, Host: ipA, IP: ipA, Port: 80, Status: 403, WAF: "Sucuri"}}})
	if len(s.TemplatesRan) != 0 {
		t.Fatalf("templates counted as having looked at %q", s.TemplatesRan)
	}
	if !slices.ContainsFunc(s.NotChecked, func(n NotCheckedRow) bool {
		return strings.Contains(n.Text, "Sucuri") && strings.Contains(n.Text, "Allow this box's public IP")
	}) {
		t.Fatalf("not checked %q", notChecked(s))
	}
	run := e.runDetail(e.ctx(), s.RunID)
	if st := stepOf(t, run, stepNameNuclei); st.Status != corerun.Partial || !strings.Contains(noteOf(st), "Sucuri") {
		t.Fatalf("template step = %s %q", st.Status, noteOf(st))
	}
	if run.Status != corerun.Partial || run.Error == nil || !strings.Contains(*run.Error, "Sucuri") {
		t.Fatalf("run = %s %v", run.Status, run.Error)
	}
}

// INV-48: inside a domain's scan, the page of the name a firewall answered with its challenge page is not sent to ZAP; the other name
// on the same address still is, the web step ends partly done and the run says why.
func TestWAF_ADomainsBlockedPageIsNotScannedAndTheOthersAre(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.svc.cfg.DomainFence = &fakeFence{}
	d.acceptTerms(d.dom.ID, false)
	d.run.content.Blocked = []BlockedPage{{URL: "https://www.acme.example", Host: "www.acme.example", IP: ipB, Port: 443, Status: 403, WAF: "Cloudflare"}}
	s := d.scan()
	d.seams.mu.Lock()
	var asked []string
	for _, p := range d.seams.pages {
		asked = append(asked, p.URL)
	}
	d.seams.mu.Unlock()
	if slices.Contains(asked, "https://www.acme.example/") || !slices.Contains(asked, "https://api.acme.example/") {
		t.Fatalf("ZAP was asked for %q", asked)
	}
	run := d.runDetail(d.ctx(), s.RunID)
	if st := stepOf(t, run, stepNameZAP); st.Status != corerun.Partial || !strings.Contains(noteOf(st), "Cloudflare") {
		t.Fatalf("web step = %s %q", st.Status, noteOf(st))
	}
	if run.Status != corerun.Partial || run.Error == nil || !strings.Contains(*run.Error, "Cloudflare") {
		t.Fatalf("run = %s %v", run.Status, run.Error)
	}
}

// A name on two addresses behind the same firewall: the check by name read one of them, and the other's templates on the same port
// would read the firewall's page too, so the block counts for both; another port, or an address of another name, is not blocked.
func TestWAF_ABlockOfANameCountsForEveryAddressOfIt(t *testing.T) {
	t.Parallel()
	c := Content{
		Hosts:   []HostRow{{Name: "shop.acme.example", IP: "203.0.113.10", IPs: []HostIP{{IP: "203.0.113.10"}, {IP: "203.0.113.11"}}}, {Name: "mail.acme.example", IP: "203.0.113.20"}},
		Blocked: []BlockedPage{{URL: "https://shop.acme.example/", Host: "shop.acme.example", IP: "203.0.113.10", Port: 443, Status: 403, WAF: "Cloudflare"}},
	}
	for _, tc := range []struct {
		ip   string
		port int
		want bool
	}{
		{"203.0.113.10", 443, true}, {"203.0.113.11", 443, true}, {"203.0.113.11", 80, false}, {"203.0.113.20", 443, false},
	} {
		if got := blockedAt(c, tc.ip, tc.port); got != tc.want {
			t.Errorf("blockedAt(%s:%d) = %v, want %v", tc.ip, tc.port, got, tc.want)
		}
	}
}

package exposure

import (
	"strings"
	"testing"

	corerun "github.com/knt048/vedette/core/run"
)

// The check step of a domain's deep scan says the disruptive checks are included: they go to every public address of a proven
// target, a hosting address of a domain too.
func TestModeNote_ADomainsDeepScanIncludesTheDisruptiveChecks(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.acceptTerms(d.dom.ID, true)
	d.dns.point("www.acme.example", "9.9.9.1")
	d.run.content = Content{Hosts: []HostRow{{Name: "www.acme.example", IP: "9.9.9.1", Source: "ct", IPs: []HostIP{{IP: "9.9.9.1", Family: "ipv4", Class: ClassPublic}}}}, Ports: []PortRow{}}
	s := d.scan()
	run := d.runDetail(d.ctx(), s.RunID)
	if len(run.Steps) == 0 || run.Steps[0].Note == nil {
		t.Fatal("no check step")
	}
	note := *run.Steps[0].Note
	if run.Steps[0].Status != corerun.Done || !strings.HasPrefix(note, "Deep scan with the disruptive checks: the testing terms are accepted.") {
		t.Fatalf("the check step of a domain on a hosting address = %q", note)
	}
}

func TestModeNote(t *testing.T) {
	t.Parallel()
	deep, all := ScanMode{Full: true}, ScanMode{Full: true, Disruptive: true}
	for _, tc := range []struct {
		t    Target
		m    ScanMode
		want string
	}{
		{Target{Kind: KindIP}, all, "Deep scan with the disruptive checks: the testing terms are accepted."},
		{Target{Kind: KindIP}, deep, "Deep scan: the testing terms are accepted."},
		{Target{Kind: KindIP, Typed: true}, all, "Deep scan with the disruptive checks: the testing terms are accepted."},
		{Target{Kind: KindDomain}, all, "Deep scan with the disruptive checks: the testing terms are accepted."},
		{Target{Kind: KindDomain}, deep, "Deep scan: the testing terms are accepted."},
		{Target{Kind: KindDomain}, ScanMode{}, "Standard scan: the testing terms are not accepted, so the deep steps do not run."},
	} {
		if got := modeNote(tc.m); got != tc.want {
			t.Errorf("modeNote(%s typed=%v, %+v) = %q, want %q", tc.t.Kind, tc.t.Typed, tc.m, got, tc.want)
		}
	}
}

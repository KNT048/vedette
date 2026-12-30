package agentintake

import (
	"slices"
	"testing"
)

// A web site a browser installed as an app is no program: "Jenkins 1.0" is a page of somebody's Jenkins, and as a program it would be
// older than every fix. The same list from osquery and from Wazuh gives the programs only.
func TestMapPackages_ASiteInstalledAsAnAppIsNoProgram(t *testing.T) {
	t.Parallel()
	list := [][3]string{
		{"Jenkins", `Google\Chrome`, "1.0"}, {"Zoom", "Zoom", "1.0"}, {"Grafana", "grafana.corp.example", "1.0.0.0"},
		{"Zoom Workplace", "Zoom Communications, Inc.", "6.6.11.23272"}, {"OneNote Virtual Printer", "Microsoft Corporation", "1.0.0.0"},
	}
	var programs []row
	var pkgs []wzPackage
	for _, p := range list {
		programs = append(programs, row{"name": p[0], "publisher": p[1], "version": p[2], "install_date": "20261201", "reg_key": ""})
		pkgs = append(pkgs, wzPackage{Name: p[0], Vendor: p[1], Version: p[2], Format: "win"})
	}
	for source, snaps := range map[string]map[string][]row{"osquery": {"programs": programs}, "wazuh": wazuhSnaps(pkgs, "")} {
		items, dropped := mapPackages(snaps, maxRows)
		var got []string
		for _, s := range items {
			got = append(got, s.Display)
		}
		slices.Sort(got)
		if want := []string{"OneNote Virtual Printer", "Zoom Workplace"}; !slices.Equal(got, want) || dropped != 0 {
			t.Errorf("%s: %q, %d dropped; want %q", source, got, dropped, want)
		}
	}
}

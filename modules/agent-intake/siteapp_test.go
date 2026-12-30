package agentintake

import (
	"slices"
	"testing"
)

// A web site a browser installed as an app stays under its own title and a maker that says so, from osquery and from Wazuh: named as the
// product of that name it would be a Bitwarden of release 1.0, older than every fix. A program that states no publisher is no site.
func TestMapPackages_ASiteInstalledAsAnAppKeepsItsOwnName(t *testing.T) {
	t.Parallel()
	var programs []row
	var pkgs []wzPackage
	for _, p := range [][3]string{
		{"Bitwarden", `Google\Chrome`, "1.0"}, {"Bitwarden", "Bitwarden", "1.0"}, {"Bitwarden", "vault.corp.example", "1.0.0.0"},
		{"Bitwarden", "8bit Solutions LLC", "2026.11.1"}, {"Widget Reader", "", "1.0"},
	} {
		programs = append(programs, row{"name": p[0], "publisher": p[1], "version": p[2], "install_date": "20261201", "reg_key": ""})
		pkgs = append(pkgs, wzPackage{Name: p[0], Vendor: p[1], Version: p[2], Format: "win"})
	}
	for source, snaps := range map[string]map[string][]row{"osquery": {"programs": programs}, "wazuh": wazuhSnaps(pkgs, "")} {
		items, _ := mapPackages(snaps, maxRows)
		var got []string
		for _, s := range items {
			got = append(got, s.Vendor+" / "+s.Product+" "+s.Version)
		}
		if want := []string{
			`Google\Chrome / Bitwarden 1.0`, `Microsoft\Edge / Bitwarden 1.0`, "vault.corp.example / Bitwarden 1.0.0.0",
			"Bitwarden / Bitwarden 2026.11.1", "Widget Reader / Widget Reader 1.0",
		}; !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", source, got, want)
		}
	}
}

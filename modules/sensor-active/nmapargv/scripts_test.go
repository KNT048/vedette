package nmapargv

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"
)

// nse795 reads testdata/nse-7.95-categories.txt: what `nmap --script-help` printed in the scan image for the two category
// expressions the lists were made from (block 0: full, block 1: disruptive), name → categories.
func nse795(t *testing.T) [2]map[string][]string {
	t.Helper()
	f, err := os.Open("testdata/nse-7.95-categories.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out [2]map[string][]string
	block := -1
	for sc := bufio.NewScanner(f); sc.Scan(); {
		line := sc.Text()
		if strings.HasPrefix(line, "==") {
			block++
			out[block] = map[string][]string{}
			continue
		}
		if block < 0 { // the "Nmap version" line
			continue
		}
		name, cats, ok := strings.Cut(line, ": ")
		if !ok || block >= len(out) {
			t.Fatalf("unexpected line %q", line)
		}
		out[block][name] = strings.Fields(cats) //nolint:gosec // G602: block < len(out), checked above
	}
	return out
}

// TestScriptListsAreReviewed: the two lists are sorted, unique and disjoint; every name is one
// nmap 7.95 resolved for its expression; none is excluded; no excluded name ever enters; every brute script keeps no output.
func TestScriptListsAreReviewed(t *testing.T) {
	t.Parallel()
	nse := nse795(t)
	for name, l := range map[string][]string{"fullScripts": fullScripts, "disruptiveExtra": disruptiveExtra} {
		if !slices.IsSorted(l) || len(slices.Compact(slices.Clone(l))) != len(l) {
			t.Errorf("%s is not sorted and unique", name)
		}
	}
	for _, s := range fullScripts {
		if _, ok := nse[0][s]; !ok {
			t.Errorf("full %s is not in nmap 7.95's (default or safe or vuln) and not (dos or brute or external or broadcast)", s)
		}
		if slices.Contains(disruptiveExtra, s) {
			t.Errorf("%s is in both lists", s)
		}
		if _, ok := disruptiveMoved[s]; ok {
			t.Errorf("%s tries logins or can crash a service, but runs without the tick", s)
		}
	}
	for _, s := range disruptiveExtra {
		if _, ok := nse[1][s]; !ok {
			t.Errorf("disruptive %s is not in nmap 7.95's disruptive expression", s)
		}
	}
	all := slices.Concat(fullScripts, disruptiveExtra)
	for s := range excludedScripts {
		if slices.Contains(all, s) {
			t.Errorf("excluded %s runs", s)
		}
	}
	for s, cats := range nse[1] {
		if slices.Contains(cats, "brute") && slices.Contains(all, s) && StoresOutput(s) {
			t.Errorf("brute script %s keeps its output (it can hold the credentials it found)", s)
		}
	}
	for _, s := range []string{"fcrdns", "ftp-bounce", "ipv6-ra-flood", "dns-update", "http-fileupload-exploiter"} {
		if strings.Contains(","+DisruptiveScripts+",", ","+s+",") {
			t.Errorf("%s is in the disruptive line", s)
		}
	}
	if StoresOutput("supermicro-ipmi-conf") || !StoresOutput("http-title") {
		t.Error("StoresOutput is wrong")
	}
}

// authCategoryReadOnly are the scripts of nmap's "auth" category a LAN shape may carry, each with the reason: the category is refused
// as a whole because most of it logs in or tries to, and an entry here is a script read to send no credential at all. A new entry is a
// review of the script's body in the nmap version the scan image installs.
var authCategoryReadOnly = map[string]string{
	"http-auth": "sends one more GET / without credentials and prints the 401 challenge the page answers with; it never sends an Authorization header",
}

// TestLANScriptsAreSafeAndNeverLogIn: every script of the LAN shapes (the normal and versions list, the gentle-with-titles list) is
// one nmap 7.95 resolved in its "default or safe or vuln" expression and is in the "safe" category; none belongs to "brute", "dos",
// "auth", "intrusive" or "exploit" (nothing logs in or crashes a service).
func TestLANScriptsAreSafeAndNeverLogIn(t *testing.T) {
	t.Parallel()
	nse := nse795(t)
	for name, list := range map[string]string{"Scripts": Scripts, "TitleScripts": TitleScripts} {
		for _, s := range strings.Split(list, ",") {
			cats, ok := nse[0][s]
			if !ok {
				t.Errorf("%s: %s is not in nmap 7.95's list", name, s)
				continue
			}
			if !slices.Contains(cats, "safe") {
				t.Errorf("%s: %s is not in the safe category: %v", name, s, cats)
			}
			for _, bad := range []string{"brute", "dos", "auth", "intrusive", "exploit", "external", "broadcast"} {
				if _, ok := authCategoryReadOnly[s]; ok && bad == "auth" {
					continue
				}
				if slices.Contains(cats, bad) {
					t.Errorf("%s: %s is in the %s category", name, s, bad)
				}
			}
		}
	}
	for s, why := range authCategoryReadOnly {
		if !strings.Contains(Scripts, s) || why == "" {
			t.Errorf("%s is excepted from the auth rule and is not in the normal list, or has no reason", s)
		}
		if strings.Contains(TitleScripts, s) {
			t.Errorf("%s is in the gentle-with-titles list: the gentle look sends nothing more than it did", s)
		}
	}
	if !strings.Contains(Scripts, "http-auth") {
		t.Error("the normal and versions scans read the sign-in prompt (http-auth)")
	}
	for _, s := range []string{"http-hp-ilo-info", "vmware-version"} {
		if !strings.Contains(Scripts, s) || !strings.Contains(TitleScripts, s) {
			t.Errorf("%s is read by the normal and by the gentle-with-titles scan", s)
		}
	}
}

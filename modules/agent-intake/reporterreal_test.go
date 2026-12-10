package agentintake_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// realBody is one request body the package reporter sent (testdata/reporter: captured on Alpine 3.23, Arch Linux, Debian 13,
// Fedora 45, openSUSE Leap 15.6 and Ubuntu 24.04 in containers, three of them with the machine's own SMBIOS fields and kernel package;
// the host names anonymised, the node keys fake), with key as its node key and every interfaces address the test's peer.
func realBody(t *testing.T, file, key string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "reporter", file))
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	body["node_key"] = key
	for _, e := range eventsOf(body) {
		if e["name"] == "interfaces" {
			for _, r := range e["snapshot"].([]any) {
				r.(map[string]any)["address"] = peerA
			}
		}
	}
	return body
}

// eventsOf is the events of a log body, none for a config body.
func eventsOf(body map[string]any) []map[string]any {
	var out []map[string]any
	data, _ := body["data"].([]any)
	for _, e := range data {
		out = append(out, e.(map[string]any))
	}
	return out
}

// The reporter's real requests are taken whole: its config fetch names its version, its one full report gives the device its OS,
// software and open services, and answers every query of the first report the reporter reads, so its next runs are hourly again
// (an empty listening_ports snapshot is an answer too). A report without a package list (no package manager the reporter reads) answers
// the packages as well, so the reporter does not send its full report at every run of the first hour.
func TestReporter_RealRequestsAreTakenWhole(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "reporter", "*-log.json"))
	if err != nil || len(files) < 6 {
		t.Fatalf("testdata: %v %v", files, err)
	}
	reporterQueries := []string{"os_version", "system_info", "interfaces", "kernel_info", "listening_ports", "deb_packages"}
	type tc struct {
		name, file string
		noList     bool
	}
	var cases []tc
	for _, f := range files {
		cases = append(cases, tc{name: strings.TrimSuffix(filepath.Base(f), "-log.json"), file: filepath.Base(f)})
	}
	cases = append(cases, tc{name: "no package manager", file: "alpine-log.json", noList: true})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			_, secret := w.token("srv", 7)
			body := realBody(t, c.file, "")
			var osRow map[string]any
			for _, e := range eventsOf(body) {
				if e["name"] == "os_version" {
					osRow = e["snapshot"].([]any)[0].(map[string]any)
				}
			}
			key := w.enrollReporter(secret, c.name+"-host", osRow["platform"].(string))
			body = realBody(t, c.file, key)
			if c.noList {
				body["data"] = slices.DeleteFunc(body["data"].([]any), func(e any) bool { return e.(map[string]any)["name"] == "apk_packages" })
			}
			cfg := realBody(t, "config.json", key)
			if r := w.post("/intake/osquery/config", peerA, cfg); r.code != 200 || r.invalid() {
				t.Fatalf("config: %d %s", r.code, r.raw)
			}
			if every, v := w.nodeRhythm(); every != 300 || v != 2 {
				t.Fatalf("config: call_every_s %d, version %d", every, v)
			}
			if r := w.post("/intake/osquery/log", peerA, body); r.code != 200 || r.invalid() {
				t.Fatalf("log: %d %s", r.code, r.raw)
			}
			d, ok := w.device(peerA)
			if !ok {
				t.Fatal("no device")
			}
			if want := osRow["name"].(string) + " " + osRow["version"].(string); d.OS == nil || d.OS.Value != want {
				t.Errorf("OS %+v, want %q", d.OS, want)
			}
			if sw := w.software(); c.noList != (len(sw) == 0) {
				t.Errorf("%d software rows", len(sw))
			}
			iv := w.reporterConfig(key, "2")
			for _, q := range reporterQueries {
				if iv[q] != 3600 {
					t.Errorf("after the full report %s is asked every %v s: the reporter would send its full report at every run", q, iv[q])
				}
			}
			if c.name == "alpine-outside-container" { // linux-virt owns the running kernel's modules: it is the Kernel row
				var kernel []string
				for _, s := range w.software() {
					if s.Vendor == "Linux" && s.Product == "Kernel" {
						kernel = append(kernel, s.Version)
					}
					if s.Product == "linux-virt" {
						t.Errorf("the kernel package is listed under its own name too")
					}
				}
				if !slices.Equal(kernel, []string{"7.0.0"}) {
					t.Errorf("Kernel rows %v", kernel)
				}
			}
		})
	}
}

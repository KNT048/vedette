package agentintake_test

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"

	agentintake "github.com/knt048/vedette/modules/agent-intake"
)

// The package reporter from version 2 (scripts/osquery.sh, for systems osquery does not run on) runs every five minutes, fetches its
// config first with its version, and reads the intervals of the queries it answers: the box drives it as it drives osquery.

// enrollReporter enrols a node the way the package reporter does (no osquery version) on the given platform, and returns its key.
func (w *world) enrollReporter(secret, host, platform string) string {
	w.t.Helper()
	body := enrollBody(secret, host)
	hd := body["host_details"].(map[string]any)
	delete(hd, "osquery_info")
	hd["os_version"] = map[string]any{"platform": platform}
	r := w.post("/intake/osquery/enroll", peerA, body)
	k, _ := r.body["node_key"].(string)
	if r.code != 200 || r.invalid() || len(k) != 43 {
		w.t.Fatalf("enroll: %d %s", r.code, r.raw)
	}
	return k
}

// reporterConfig is the config fetch the reporter starts each run with; it returns the interval of each query.
func (w *world) reporterConfig(key, version string) map[string]float64 {
	w.t.Helper()
	r := w.post("/intake/osquery/config", peerA, map[string]any{"node_key": key, "reporter": version})
	sch, _ := r.body["schedule"].(map[string]any)
	if r.code != 200 || r.invalid() || len(sch) != 10 {
		w.t.Fatalf("config: %d %s", r.code, r.raw)
	}
	out := map[string]float64{}
	for name, q := range sch {
		out[name], _ = q.(map[string]any)["interval"].(float64)
	}
	return out
}

// nodeRhythm is the stored call_every_s and reporter_version (0 for NULL) of the only node.
func (w *world) nodeRhythm() (every, version int) {
	w.t.Helper()
	if err := w.db.Reader().QueryRowContext(w.t.Context(), `SELECT call_every_s, ifnull(reporter_version, 0) FROM intake_osquery_nodes`).Scan(&every, &version); err != nil {
		w.t.Fatal(err)
	}
	return every, version
}

// alpineReport is the full report of an Alpine machine as the reporter sends it (every value a JSON string).
func alpineReport(key string) map[string]any {
	return logBody(key,
		snap("os_version", map[string]string{"name": "Alpine Linux", "version": "3.23.2", "platform": "alpine", "arch": "x86_64"}),
		snap("system_info", map[string]string{"hostname": "alpine-router", "hardware_vendor": "Default string", "hardware_model": "Default string"}),
		snap("interfaces", ifaceRow(macA, peerA)),
		snap("kernel_info", map[string]string{"version": "6.18.63-0-lts", "package": "linux-lts"}),
		snap("listening_ports", map[string]string{"port": "53", "protocol": "17", "address": "0.0.0.0", "name": "AdGuardHome"}),
		snap("apk_packages", map[string]string{"name": "openssh-server", "version": "10.2_p1-r1", "arch": "x86_64", "origin": "openssh"},
			map[string]string{"name": "linux-lts", "version": "6.18.63-r0", "arch": "x86_64", "origin": "linux-lts"}))
}

// A reporter that names its version is a polling reporter: told the rhythm of osquery, judged quiet as soon as osquery is (three missed
// five-minute fetches once the box saw its pace), its device says it is the box's reporter, and a person's ask reaches it at its next run.
func TestReporter_APollingReporterIsDrivenLikeOsquery(t *testing.T) {
	w := newWorld(t)
	_, secret := w.token("routers", 7)
	key := w.enrollReporter(secret, "alpine-router", "alpine")
	if every, v := w.nodeRhythm(); every != 3660 || v != 0 {
		t.Fatalf("enrolled: call_every_s %d, reporter %d; want the hourly rhythm until it names its version", every, v)
	}
	iv := w.reporterConfig(key, strconv.Itoa(agentintake.ReporterVersion))
	if every, v := w.nodeRhythm(); every != 300 || v != agentintake.ReporterVersion {
		t.Fatalf("after its config fetch: call_every_s %d, reporter %d", every, v)
	}
	wantIntervals(t, "first fetch", iv, map[string]float64{"os_version": 60, "system_info": 60, "interfaces": 60, "deb_packages": 60, "kernel_info": 60, "listening_ports": 60})
	if r := w.post("/intake/osquery/log", peerA, alpineReport(key)); r.code != 200 || r.invalid() {
		t.Fatalf("report: %d %s", r.code, r.raw)
	}
	// every answer of the first report came: the reporter's queries are hourly again, so its next runs send nothing
	wantIntervals(t, "first report taken", w.reporterConfig(key, "2"), map[string]float64{"os_version": 3600, "system_info": 3600, "interfaces": 3600,
		"deb_packages": 3600, "kernel_info": 3600, "listening_ports": 3600})
	d, ok := w.device(peerA)
	if !ok {
		t.Fatal("no device")
	}
	path := "/inventory/agents/devices/" + d.ID + "/report"
	if r := w.req("viewer", "GET", path); r.code != 200 || r.body["agent"] != "osquery" || r.body["program"] != "reporter" || r.body["outdated"] != false {
		t.Fatalf("GET: %d %s", r.code, r.raw)
	}
	if r := w.req("admin", "GET", "/inventory/agents"); r.code != 200 || len(r.body["nodes"].([]any)) != 1 ||
		r.body["nodes"].([]any)[0].(map[string]any)["program"] != "reporter" || r.body["nodes"].([]any)[0].(map[string]any)["outdated"] != false {
		t.Fatalf("agents list: %d %s", r.code, r.raw)
	}
	// Its runs: a config fetch every five minutes (a run a few seconds late or early is the same pace).
	for _, gap := range []time.Duration{5*time.Minute + 2*time.Second, 5*time.Minute - time.Second, 5 * time.Minute} {
		w.clock.Advance(gap)
		w.reporterConfig(key, "2")
	}
	state := func() map[string]any {
		t.Helper()
		r := w.req("viewer", "GET", path)
		if r.code != 200 {
			t.Fatalf("GET: %d %s", r.code, r.raw)
		}
		return r.body
	}
	if b := state(); b["rhythm_s"] != float64(300) {
		t.Fatalf("the learned pace: %v", b)
	}
	// The ask: allowed, and the next run's fetch reads the software queries at the first-report interval.
	if r := w.req("operator", "POST", path); r.code != 200 || r.body["asked_at"] == nil {
		t.Fatalf("ask: %d %s", r.code, r.raw)
	}
	w.clock.Advance(5 * time.Minute)
	wantIntervals(t, "asked", w.reporterConfig(key, "2"), map[string]float64{"deb_packages": 60, "kernel_info": 60, "os_version": 3600})
	if r := w.post("/intake/osquery/log", peerA, alpineReport(key)); r.code != 200 || r.invalid() {
		t.Fatalf("report: %d %s", r.code, r.raw)
	}
	if b := state(); b["asked_at"] != nil {
		t.Fatalf("its report did not answer the ask: %v", b)
	}
	// A stopped reporter is quiet after three missed runs (by the learned pace), as osquery is, not after three hours.
	w.clock.Advance(5 * time.Minute)
	w.reporterConfig(key, "2")
	w.clock.Advance(5 * time.Minute)
	w.reporterConfig(key, "2")
	w.clock.Advance(14 * time.Minute)
	if b := state(); b["state"] != "reporting" {
		t.Fatalf("14 minutes after its last run: %v", b)
	}
	w.clock.Advance(2 * time.Minute)
	if b := state(); b["state"] != "quiet" || b["stale"] != true {
		t.Fatalf("16 minutes after its last run: %v", b)
	}
}

// A reporter older than the box's (the hourly one that never fetches its config, or one that names an older version) is outdated: the
// device says so, an ask is refused with what to do, and it keeps the hourly rhythm. A version that is not one is ignored, and so is a
// version an osquery node sends.
func TestReporter_AnOlderReporterIsOutdated(t *testing.T) {
	ask := func(t *testing.T, w *world) (map[string]any, reply) {
		t.Helper()
		d, ok := w.device(peerA)
		if !ok {
			t.Fatal("no device")
		}
		path := "/inventory/agents/devices/" + d.ID + "/report"
		r := w.req("viewer", "GET", path)
		if r.code != 200 {
			t.Fatalf("GET: %d %s", r.code, r.raw)
		}
		return r.body, w.req("operator", "POST", path)
	}
	t.Run("hourly, no config", func(t *testing.T) {
		w := newWorld(t)
		_, secret := w.token("routers", 7)
		key := w.enrollReporter(secret, "alpine-router", "alpine")
		w.post("/intake/osquery/log", peerA, alpineReport(key))
		got, r := ask(t, w)
		if got["program"] != "reporter" || got["outdated"] != true || got["rhythm_s"] != float64(3660) {
			t.Fatalf("GET: %v", got)
		}
		if r.code != 409 || r.errCode() != "reporter_outdated" {
			t.Fatalf("ask: %d %s", r.code, r.raw)
		}
		if n := w.count(`SELECT count(*) FROM intake_osquery_nodes WHERE report_asked_at IS NOT NULL`); n != 0 {
			t.Fatal("a refused ask was recorded")
		}
	})
	t.Run("an older version", func(t *testing.T) {
		w := newWorld(t)
		_, secret := w.token("routers", 7)
		key := w.enrollReporter(secret, "alpine-router", "alpine")
		w.reporterConfig(key, strconv.Itoa(agentintake.ReporterVersion-1))
		w.post("/intake/osquery/log", peerA, alpineReport(key))
		if got, r := ask(t, w); got["outdated"] != true || r.code != 409 || r.errCode() != "reporter_outdated" {
			t.Fatalf("GET %v, ask %d %s", got, r.code, r.raw)
		}
		w.clock.Advance(5 * time.Minute)
		w.reporterConfig(key, strconv.Itoa(agentintake.ReporterVersion)) // the install command ran again
		if got, r := ask(t, w); got["outdated"] != false || r.code != 200 {
			t.Fatalf("updated: GET %v, ask %d %s", got, r.code, r.raw)
		}
	})
	t.Run("not a version", func(t *testing.T) {
		for _, v := range []string{"02", "-2", "2.0", "abc", "", "12345"} {
			w := newWorld(t)
			_, secret := w.token("routers", 7)
			key := w.enrollReporter(secret, "alpine-router", "alpine")
			w.reporterConfig(key, v)
			if every, got := w.nodeRhythm(); every != 3660 || got != 0 {
				t.Fatalf("reporter %q: call_every_s %d, version %d", v, every, got)
			}
		}
	})
	t.Run("osquery never becomes a reporter", func(t *testing.T) {
		w := newWorld(t)
		_, secret := w.token("srv", 7)
		key := w.enroll(secret, "srv-1", peerA)
		w.reporterConfig(key, "2")
		w.post("/intake/osquery/log", peerA, fullLog(key))
		if every, v := w.nodeRhythm(); every != 300 || v != 0 {
			t.Fatalf("osquery node: call_every_s %d, version %d", every, v)
		}
		if got, r := ask(t, w); got["program"] != "osquery" || got["outdated"] != false || r.code != 200 {
			t.Fatalf("GET %v, ask %d %s", got, r.code, r.raw)
		}
	})
}

// The box's newest reporter version is the one scripts/osquery.sh installs: its RVERSION line.
func TestReporter_VersionIsTheScripts(t *testing.T) {
	sh, err := os.ReadFile("scripts/osquery.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^RVERSION=([0-9]+)$`).FindAllSubmatch(sh, -1)
	if len(m) != 1 {
		t.Fatalf("scripts/osquery.sh has %d RVERSION= lines, want exactly one", len(m))
	}
	if v, _ := strconv.Atoi(string(m[0][1])); v != agentintake.ReporterVersion {
		t.Fatalf("the script installs reporter version %d, the box's newest is %d: change both together", v, agentintake.ReporterVersion)
	}
}

// The reporter's listening_ports rows (every value a JSON string, as osquery's are) become the device's Open services exactly as
// osquery's do.
func TestReporter_ListeningPortsAreOpenServicesLikeOsquerys(t *testing.T) {
	port := func(p, proto, addr, name string) map[string]string {
		return map[string]string{"port": p, "protocol": proto, "address": addr, "name": name}
	}
	rows := []map[string]string{
		port("22", "6", "0.0.0.0", "sshd"), port("22", "6", "::", "sshd"), port("53", "17", "0.0.0.0", "AdGuardHome"), port("53", "6", "fe80::1", "AdGuardHome"),
		port("3000", "6", "192.0.2.10", "AdGuardHome"), port("67", "17", "0.0.0.0", ""), port("8080", "6", "2001:db8::10", "caddy"),
	}
	services := func(t *testing.T, w *world) []string {
		t.Helper()
		d, ok := w.device(peerA)
		if !ok {
			t.Fatal("no device")
		}
		var out []string
		for _, s := range d.Services {
			out = append(out, s.Name+" "+strconv.Itoa(s.Port)+"/"+s.Proto+" "+s.Source)
		}
		return out
	}
	osq := newWorld(t)
	_, secret := osq.token("srv", 7)
	key := osq.enroll(secret, "srv-1", peerA)
	osq.post("/intake/osquery/log", peerA, logBody(key, snap("interfaces", ifaceRow(macA, peerA)), snap("listening_ports", rows...)))
	rep := newWorld(t)
	_, secret = rep.token("routers", 7)
	key = rep.enrollReporter(secret, "alpine-router", "alpine")
	rep.reporterConfig(key, "2")
	rep.post("/intake/osquery/log", peerA, logBody(key, snap("interfaces", ifaceRow(macA, peerA)), snap("listening_ports", rows...)))
	want := []string{"sshd 22/tcp agent", "AdGuardHome 53/tcp agent", "AdGuardHome 53/udp agent", " 67/udp agent", "AdGuardHome 3000/tcp agent", "caddy 8080/tcp agent"}
	if got := services(t, osq); !slices.Equal(got, want) {
		t.Fatalf("osquery: %q, want %q", got, want)
	}
	if got := services(t, rep); !slices.Equal(got, want) {
		t.Fatalf("the reporter: %q, want %q (osquery's)", got, want)
	}
}

// A reporter that moved behind NAT (its own interfaces do not hold the address the box sees) is not asked for its interfaces at every run
// for ever: the full report it sends for that ask unbinds it, and its next config is hourly again.
func TestReporter_BehindNATIsNotAskedEveryRun(t *testing.T) {
	w := newWorld(t)
	_, secret := w.token("routers", 7)
	key := w.enrollReporter(secret, "alpine-router", "alpine")
	w.reporterConfig(key, "2")
	if r := w.post("/intake/osquery/log", peerA, alpineReport(key)); r.code != 200 || r.invalid() {
		t.Fatalf("report: %d %s", r.code, r.raw)
	}
	w.clock.Advance(61 * time.Minute)
	const natted = "198.51.100.7"
	config := func() map[string]float64 {
		t.Helper()
		r := w.post("/intake/osquery/config", natted, map[string]any{"node_key": key, "reporter": "2"})
		sch, _ := r.body["schedule"].(map[string]any)
		if r.code != 200 || len(sch) != 10 {
			t.Fatalf("config: %d %s", r.code, r.raw)
		}
		out := map[string]float64{}
		for name, q := range sch {
			out[name], _ = q.(map[string]any)["interval"].(float64)
		}
		return out
	}
	if iv := config(); iv["interfaces"] != 60 {
		t.Fatalf("a bound machine calling from another address is not asked for its interfaces: %v", iv)
	}
	body := alpineReport(key)
	for _, e := range body["data"].([]map[string]any) {
		if e["name"] == "interfaces" {
			e["snapshot"] = []map[string]string{ifaceRow(macA, "10.0.0.5")}
		}
	}
	if r := w.post("/intake/osquery/log", natted, body); r.code != 200 || r.invalid() {
		t.Fatalf("report: %d %s", r.code, r.raw)
	}
	w.clock.Advance(5 * time.Minute)
	iv := config()
	for _, q := range []string{"os_version", "system_info", "interfaces", "kernel_info", "listening_ports", "deb_packages"} {
		if iv[q] != 3600 {
			t.Errorf("behind NAT, %s every %v s: the reporter would send its full report at every run", q, iv[q])
		}
	}
}

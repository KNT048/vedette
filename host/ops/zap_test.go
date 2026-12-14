package ops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	vexec "github.com/knt048/vedette/core/exec"
	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// zap.baseline: the argv, the egress rule and the flow of a run, against a fake podman and nft that never run anything.

const zapTestIP = "93.184.216.34"

func zapIP(t *testing.T) netip.Addr { t.Helper(); return netip.MustParseAddr(zapTestIP) }

func TestZapArgs(t *testing.T) {
	t.Parallel()
	ip := func(m func(*api.ZapBaselineArgs)) api.ZapBaselineArgs {
		a := api.ZapBaselineArgs{URL: "https://" + zapTestIP + ":8443/", Host: zapTestIP, IP: zapTestIP, Port: 8443, Kind: api.ZapKindIP}
		if m != nil {
			m(&a)
		}
		return a
	}
	dom := func(m func(*api.ZapBaselineArgs)) api.ZapBaselineArgs {
		a := api.ZapBaselineArgs{URL: "https://www.example.com/", Host: "www.example.com", IP: zapTestIP, Port: 443, Kind: api.ZapKindDomain, Domain: "example.com"}
		if m != nil {
			m(&a)
		}
		return a
	}
	for name, a := range map[string]api.ZapBaselineArgs{
		"ip":             ip(nil),
		"ip on port 80":  ip(func(a *api.ZapBaselineArgs) { a.URL, a.Port = "http://"+zapTestIP+"/", 80 }),
		"domain":         dom(nil),
		"the domain too": dom(func(a *api.ZapBaselineArgs) { a.URL, a.Host = "https://example.com/", "example.com" }),
	} {
		if _, err := zapArgs(a); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		a     api.ZapBaselineArgs
		field string
	}{
		"private IP": {ip(func(a *api.ZapBaselineArgs) {
			a.IP, a.Host, a.URL = "192.168.1.10", "192.168.1.10", "https://192.168.1.10:8443/"
		}), "args.ip"},
		"CGNAT IP":            {ip(func(a *api.ZapBaselineArgs) { a.IP = "100.64.1.1" }), "args.ip"},
		"loopback":            {dom(func(a *api.ZapBaselineArgs) { a.IP = "127.0.0.1" }), "args.ip"},
		"IPv6":                {dom(func(a *api.ZapBaselineArgs) { a.IP = "2606:2800:220:1::1" }), "args.ip"},
		"port 0":              {ip(func(a *api.ZapBaselineArgs) { a.Port = 0 }), "args.port"},
		"port 70000":          {ip(func(a *api.ZapBaselineArgs) { a.Port = 70000 }), "args.port"},
		"URL port differs":    {ip(func(a *api.ZapBaselineArgs) { a.Port = 9443 }), "args.url"},
		"URL with a path":     {dom(func(a *api.ZapBaselineArgs) { a.URL = "https://www.example.com/admin" }), "args.url"},
		"URL with a query":    {dom(func(a *api.ZapBaselineArgs) { a.URL = "https://www.example.com/?a=1" }), "args.url"},
		"URL with a user":     {dom(func(a *api.ZapBaselineArgs) { a.URL = "https://u:p@www.example.com/" }), "args.url"},
		"default port spelt":  {dom(func(a *api.ZapBaselineArgs) { a.URL = "https://www.example.com:443/" }), "args.url"},
		"ftp":                 {dom(func(a *api.ZapBaselineArgs) { a.URL = "ftp://www.example.com/" }), "args.url"},
		"URL host differs":    {dom(func(a *api.ZapBaselineArgs) { a.URL = "https://evil.example.net/" }), "args.url"},
		"name of another":     {dom(func(a *api.ZapBaselineArgs) { a.URL, a.Host = "https://example.com.evil.net/", "example.com.evil.net" }), "args.host"},
		"suffix not a label":  {dom(func(a *api.ZapBaselineArgs) { a.URL, a.Host = "https://badexample.com/", "badexample.com" }), "args.host"},
		"ip with a name":      {ip(func(a *api.ZapBaselineArgs) { a.URL, a.Host = "https://www.example.com:8443/", "www.example.com" }), "args.host"},
		"ip with a domain":    {ip(func(a *api.ZapBaselineArgs) { a.Domain = "example.com" }), "args.domain"},
		"domain not a domain": {dom(func(a *api.ZapBaselineArgs) { a.Domain = "example" }), "args.domain"},
		"unknown kind":        {ip(func(a *api.ZapBaselineArgs) { a.Kind = "cidr" }), "args.kind"},
	} {
		_, err := zapArgs(tc.a)
		var ae *server.ArgsError
		if !errors.As(err, &ae) || len(ae.Details) != 1 || ae.Details[0].Field != tc.field {
			t.Errorf("%s: %v, want a refusal of %s", name, err, tc.field)
		}
	}
}

func TestZapPassiveArgvIsFixedAndValidated(t *testing.T) {
	t.Parallel()
	wrk := "/var/lib/vedette-host/zap/wrk"
	p, err := zapArgs(api.ZapBaselineArgs{URL: "https://www.example.com/", Host: "www.example.com", IP: zapTestIP, Port: 443, Kind: api.ZapKindDomain, Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	got := p.passiveArgv(wrk)
	want := strings.Fields("--module /usr/lib/vedette/apparmor-containers.conf run --rm --pull=never --name vedette-zap --label io.vedette.owner=vedette-host --network vedette-zap --dns none" +
		" --add-host www.example.com:" + zapTestIP + " --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /home/zap:rw,noexec,nosuid,nodev,size=256m,mode=1777 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m" +
		" --tmpfs /var/tmp:rw,noexec,nosuid,nodev,size=16m --tmpfs /run:rw,noexec,nosuid,nodev,size=16m" +
		" --volume /var/lib/vedette-host/zap/wrk:/zap/wrk:rw,nosuid,nodev,noexec --user 1000:1000 --memory=1g --memory-swap=1g --pids-limit=256 --no-healthcheck" +
		" --workdir /zap/wrk " + zapImage +
		" zap.sh -cmd -silent -Xmx512m -autorun /zap/wrk/plan.yaml")
	if !slices.Equal(got, want) {
		t.Fatalf("argv\n%q\nwant\n%q", got, want)
	}
	validate := validatePodmanIn("/var/lib/vedette-host")
	if err := validate(got); err != nil {
		t.Fatalf("the validator refuses the builder: %v", err)
	}
	if validatePodman(got) == nil || validatePodmanIn("/var/lib/other")(got) == nil {
		t.Fatal("the run is accepted without its state directory")
	}
	ipPage, _ := zapArgs(api.ZapBaselineArgs{URL: "http://" + zapTestIP + ":8080/", Host: zapTestIP, IP: zapTestIP, Port: 8080, Kind: api.ZapKindIP})
	ipArgv := ipPage.passiveArgv(wrk)
	if slices.Contains(ipArgv, "--add-host") || validate(ipArgv) != nil {
		t.Fatalf("the argv of an IP page: %q", ipArgv)
	}
	set := func(a []string, i int, v string) []string { a = slices.Clone(a); a[i] = v; return a }
	at := func(a []string, s string) int { return slices.Index(a, s) }
	// zap-baseline.py has no exclude (the consoles, the repositories, the paths to skip): its run is no longer a shape the host runs.
	baseline := append(slices.Clone(got[:at(got, zapImage)+1]), "zap-baseline.py", "--autooff", "-t", "https://www.example.com/", "-m", "1", "-T", "5", "-J", "out.json", "-z",
		"-silent -Xmx512m -config spider.processform=false -config spider.postform=false -config spider.thread=1")
	for name, bad := range map[string][]string{
		"zap-baseline.py":           baseline,
		"another plan":              set(got, len(got)-1, "/zap/wrk/other.yaml"),
		"a plan outside the work":   set(got, len(got)-1, "/tmp/plan.yaml"),
		"a bigger heap":             set(got, at(got, zapBaselineHeap), "-Xmx4g"),
		"more memory":               set(got, at(got, "--memory=1g"), "--memory=8g"),
		"more processes":            set(got, at(got, zapBaselinePids), "--pids-limit=4096"),
		"a home that allows exec":   set(got, at(got, zapBaselineTmpfs), "/home/zap:rw,size=256m,mode=1777"),
		"a private add-host":        set(got, at(got, "--add-host")+1, "www.example.com:10.0.0.1"),
		"no read-only":              set(got, at(got, "--read-only"), "--privileged"),
		"another network":           set(got, at(got, "--network")+1, "host"),
		"a dotdot work dir":         set(got, at(got, "--volume")+1, "/var/lib/../../etc:/zap/wrk:rw,nosuid,nodev,noexec"),
		"the root mounted":          set(got, at(got, "--volume")+1, "/:/zap/wrk:rw,nosuid,nodev,noexec"),
		"/etc mounted":              set(got, at(got, "--volume")+1, "/etc:/zap/wrk:rw,nosuid,nodev,noexec"),
		"another state folder":      set(got, at(got, "--volume")+1, "/var/lib/vedette-host/zap:/zap/wrk:rw,nosuid,nodev,noexec"),
		"exec allowed":              set(got, at(got, "--volume")+1, "/var/lib/vedette-host/zap/wrk:/zap/wrk:rw"),
		"no label":                  set(got, at(got, "--label")+1, "io.vedette.owner=someone"),
		"another image":             set(got, at(got, zapImage), "docker.io/library/debian:latest"),
		"a rules file":              append(slices.Clone(got), "-c", "x.conf"),
		"another workdir":           set(got, at(got, "--workdir")+1, "/zap"),
		"no AppArmor module":        set(got, 1, "/tmp/x.conf"),
		"/tmp that allows exec":     set(got, at(got, "/tmp:rw,noexec,nosuid,nodev,size=256m"), "/tmp:rw,size=256m"),
		"/var/tmp that allows exec": set(got, at(got, zapVarTmpTmpfs), "/var/tmp:rw,size=16m"),
		"/run that allows exec":     set(got, at(got, zapRunTmpfs), "/run:rw,size=16m"),
		"no /run of its own":        slices.Delete(slices.Clone(got), at(got, zapRunTmpfs)-1, at(got, zapRunTmpfs)+1),
		"Firefox's driver":          append(slices.Clone(got), "--tmpfs", zapDriverTmpfs),
	} {
		if validate(bad) == nil {
			t.Errorf("%s: the validator accepts %q", name, bad)
		}
	}
	for _, a := range [][]string{zapImageExistsArgv(), zapPullArgv(), zapNetExistsArgv(), zapNetCreateArgv(), zapNetInspectArgv(), zapCtrExistsArgv(), zapCtrInspectArgv(), zapRmArgv()} {
		if err := validatePodman(a); err != nil {
			t.Errorf("%q: %v", a, err)
		}
	}
	for _, bad := range [][]string{{"rm", "--force", "vedette-core"}, {"network", "rm", "vedette-int"}, {"pull", "-q", "ghcr.io/zaproxy/zaproxy:stable"}, {"container", "inspect", "vedette-zap2"}} {
		if validatePodman(bad) == nil {
			t.Errorf("the validator accepts %q", bad)
		}
	}
}

func TestZapRulesetForOneAddressAndPort(t *testing.T) {
	t.Parallel()
	got, err := zapRuleset(zapIP(t), 8443)
	if err != nil {
		t.Fatal(err)
	}
	want := `table inet vedette_zap
delete table inet vedette_zap
table inet vedette_zap {
	chain zapfwd {
		type filter hook forward priority -10; policy accept;
		iifname "vedette-zap0" ip daddr 93.184.216.34 tcp dport 8443 accept
		iifname "vedette-zap0" drop
	}
	chain zapin {
		type filter hook input priority -10; policy accept;
		iifname "vedette-zap0" ip daddr 93.184.216.34 tcp dport 8443 accept
		iifname "vedette-zap0" drop
	}
}
`
	if got != want {
		t.Fatalf("ruleset\n%s\nwant\n%s", got, want)
	}
	for _, bad := range []struct {
		ip   string
		port int
	}{{"10.1.2.3", 80}, {"127.0.0.1", 80}, {zapTestIP, 0}, {zapTestIP, 65536}, {"2606:2800:220:1::1", 443}} {
		if _, err := zapRuleset(netip.MustParseAddr(bad.ip), bad.port); err == nil {
			t.Errorf("a rule for %s:%d", bad.ip, bad.port)
		}
	}
	for _, a := range [][]string{nftLoadArgv, nftListArgv, nftDeleteArgv} {
		if err := validateNft(a); err != nil {
			t.Errorf("%q: %v", a, err)
		}
	}
	for _, bad := range [][]string{{"flush", "ruleset"}, {"-f", "/etc/nftables.conf"}, {"delete", "table", "inet", "vedette_hp"}, {"list", "ruleset"}} {
		if validateNft(bad) == nil {
			t.Errorf("nft accepts %q", bad)
		}
	}
	// What nft -f - may read: exactly one zapRuleset (zapStep checks it; the runner's validator sees only the argv).
	if !zapRulesetOK(got) {
		t.Fatal("the generated ruleset is refused")
	}
	for name, bad := range map[string]string{
		"flush first":   "flush ruleset\n" + got,
		"an accept-all": strings.Replace(got, "\t\tiifname \"vedette-zap0\" drop\n", "", 1),
		"an include":    got + "include \"/etc/nftables.conf\"\n",
		"a private IP":  strings.ReplaceAll(got, zapTestIP, "10.0.0.1"),
		"two addresses": strings.Replace(got, zapTestIP, "1.1.1.1", 1),
		"empty":         "",
	} {
		if zapRulesetOK(bad) {
			t.Errorf("%s: accepted", name)
		}
	}
	w := newZapWorld(t, Deps{})
	if _, code, err := w.o.zapStep(t.Context(), binNft, strings.NewReader("flush ruleset\n"), nftLoadArgv...); err == nil || code != -1 || len(w.Calls()) != 0 {
		t.Fatalf("zapStep gave nft another ruleset: %d %v %q", code, err, w.Calls())
	}
}

// zapNftListing is nft -j list table inet vedette_zap as nft 1.0.9 prints the table of zapRuleset (one line, abridged metainfo).
func zapNftListing(ip string, port int, extra string) string {
	rule := func(chain string, h int, last string) string {
		return fmt.Sprintf(`{"rule":{"family":"inet","table":"vedette_zap","chain":%q,"handle":%d,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"vedette-zap0"}},%s]}}`, chain, h, last)
	}
	accept := fmt.Sprintf(`{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":%q}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%d}},{"accept":null}`, ip, port)
	return `{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},` +
		`{"table":{"family":"inet","name":"vedette_zap","handle":7}},` +
		`{"chain":{"family":"inet","table":"vedette_zap","name":"zapfwd","handle":1,"type":"filter","hook":"forward","prio":-10,"policy":"accept"}},` +
		rule("zapfwd", 3, accept) + "," + rule("zapfwd", 4, `{"drop":null}`) + "," +
		`{"chain":{"family":"inet","table":"vedette_zap","name":"zapin","handle":2,"type":"filter","hook":"input","prio":-10,"policy":"accept"}},` +
		rule("zapin", 5, accept) + "," + rule("zapin", 6, `{"drop":null}`) + extra + `]}`
}

func TestZapRulesetLoadedReadsNftsListing(t *testing.T) {
	t.Parallel()
	ip := zapIP(t)
	if !zapRulesetLoaded([]byte(zapNftListing(zapTestIP, 443, "")), ip, 443) {
		t.Fatal("the listing of the loaded table is not recognised")
	}
	for name, out := range map[string]string{
		"another port":    zapNftListing(zapTestIP, 80, ""),
		"another address": zapNftListing("1.1.1.1", 443, ""),
		"a third rule":    zapNftListing(zapTestIP, 443, `,{"rule":{"family":"inet","table":"vedette_zap","chain":"zapfwd","handle":9,"expr":[{"accept":null}]}}`),
		"no input chain":  strings.Replace(zapNftListing(zapTestIP, 443, ""), `"hook":"input"`, `"hook":"output"`, 1),
		"not JSON":        "table inet vedette_zap {",
		"empty":           `{"nftables":[]}`,
	} {
		if zapRulesetLoaded([]byte(out), ip, 443) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestZapRulesetLoadedReadsRealNft: testdata/zap-nft-1.1.6-list.json is what nft 1.1.6 (Ubuntu 26.04) printed for
// `nft -j list table inet vedette_zap` after `nft -f -` of zapRuleset(93.184.216.34, 8443), loaded twice in a throwaway network
// namespace (unshare -n). nft refused the first chain names, "fwd" and "in", as a syntax error, so no fence ever loaded (n38).
func TestZapRulesetLoadedReadsRealNft(t *testing.T) {
	t.Parallel()
	out, err := os.ReadFile(filepath.Join("testdata", "zap-nft-1.1.6-list.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !zapRulesetLoaded(out, zapIP(t), 8443) {
		t.Fatal("nft 1.1.6's listing of the loaded table is not recognised")
	}
	if zapRulesetLoaded(out, zapIP(t), 443) {
		t.Fatal("a listing of another port was accepted")
	}
}

// zapWorld is a fake podman and nft for one Ops: every argv first passes the host runner's own validator.
type zapWorld struct {
	t     *testing.T
	o     *Ops
	state string

	mu         sync.Mutex
	calls      []string
	image      bool   // the image is on the box
	pullCode   int    // exit code of podman pull
	netThere   bool   // the network exists
	netInspect string // what podman network inspect prints
	nftOK      bool   // nft -j list prints the table of the last load
	loaded     string // the ruleset of the last nft -f -
	runCode    int
	report     []byte // what the run writes as out.json (nil: nothing)
	passive    []byte // what the run writes as passive.json before it may hang (nil: nothing)
	prePassive []byte // what the run writes as passive-pre.json, the passive report before the AJAX spider (nil: nothing)
	runs       int    // podman runs so far
	linkReport bool   // the run writes out.json as a symlink
	runGate    chan struct{}
	runStarted chan struct{}
	ctr        string // the container vedette-zap: "" none, "ours" (carries the label), "foreign"
	rmCode     int    // exit code of podman rm (-1: it did not answer within its bound)
	leaveCtr   bool   // the run's container survives podman run (the client was killed at the limit)
	runOut     []byte // what podman run prints on stdout
	runErr     []byte // what podman run prints on stderr
	plan       string // the plan of the last active run, as the container would read it
	runArgv    []string
	guard      []byte // what the run's link guard writes as guard.tsv (nil: "armed", a guard that works)
	noGuard    bool   // the run writes no guard.tsv: its guard never armed
	guardJS    string // the guard the last run found in its work folder
	armJS      string // the script that arms it
	checkJS    string // the script that checks it before each report
}

const zapOurNet = `[{"name":"vedette-zap","id":"ab","driver":"bridge","network_interface":"vedette-zap0","created":"2026-11-14T10:00:00Z","subnets":[{"subnet":"10.89.3.0/24","gateway":"10.89.3.1"}],"ipv6_enabled":false,"internal":false,"dns_enabled":false,"labels":{"io.vedette.owner":"vedette-host"},"ipam_options":{"driver":"host-local"}}]`

func newZapWorld(t *testing.T, d Deps) *zapWorld {
	t.Helper()
	base := t.TempDir()
	state := filepath.Join(base, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	d.Root, d.ChainTop, d.ZapUID = base, base, os.Getuid()
	if d.FreeBytes == nil {
		d.FreeBytes = func(string) (uint64, error) { return 64 << 30, nil }
	}
	o, err := NewWithDeps(Config{StateDir: state, CoreUnit: "vedette-core.service", OwnerUID: os.Getuid()}, d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(o.Close)
	w := &zapWorld{t: t, o: o, state: state, image: true, netThere: true, netInspect: zapOurNet, nftOK: true, report: []byte(`{"site":[]}`)}
	o.zapExec = w.exec
	return w
}

func (w *zapWorld) exec(ctx context.Context, name string, stdin io.Reader, args ...string) (vexec.Result, int, error) {
	if _, ok := ctx.Deadline(); !ok {
		w.t.Errorf("%s %q runs without a deadline", name, args)
	}
	if err := ValidateHostArgv(w.state, "vedette-core.service", name, args); err != nil {
		w.t.Errorf("the host runner refuses %s %q: %v", name, args, err)
		return vexec.Result{}, -1, err
	}
	line := name + " " + strings.Join(args, " ")
	if name == binPodman && len(args) > 2 && args[2] == "run" {
		line = "podman run"
	}
	w.mu.Lock()
	w.calls = append(w.calls, line)
	w.mu.Unlock()
	switch {
	case name == binNft && slices.Equal(args, nftLoadArgv):
		b, _ := io.ReadAll(stdin)
		w.mu.Lock()
		w.loaded = string(b)
		w.mu.Unlock()
		return vexec.Result{}, 0, nil
	case name == binNft && slices.Equal(args, nftListArgv):
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.loaded == "" {
			return vexec.Result{}, 1, nil
		}
		if !w.nftOK {
			return vexec.Result{Stdout: []byte(zapNftListing("1.1.1.1", 1, ""))}, 0, nil
		}
		m := regexp.MustCompile(`ip daddr (\S+) tcp dport (\d+) accept`).FindStringSubmatch(w.loaded)
		var port int
		_, _ = fmt.Sscan(m[2], &port)
		return vexec.Result{Stdout: []byte(zapNftListing(m[1], port, ""))}, 0, nil
	case name == binNft && slices.Equal(args, nftDeleteArgv):
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.loaded == "" {
			return vexec.Result{}, 1, nil
		}
		w.loaded = ""
		return vexec.Result{}, 0, nil
	case slices.Equal(args, zapImageExistsArgv()):
		if w.image {
			return vexec.Result{}, 0, nil
		}
		return vexec.Result{}, 1, nil
	case slices.Equal(args, zapPullArgv()):
		w.mu.Lock()
		code := w.pullCode
		if code == 0 {
			w.image = true
		}
		w.mu.Unlock()
		return vexec.Result{}, code, nil
	case slices.Equal(args, zapNetExistsArgv()):
		if w.netThere {
			return vexec.Result{}, 0, nil
		}
		return vexec.Result{}, 1, nil
	case slices.Equal(args, zapNetCreateArgv()):
		w.netThere = true
		return vexec.Result{}, 0, nil
	case slices.Equal(args, zapNetInspectArgv()):
		return vexec.Result{Stdout: []byte(w.netInspect)}, 0, nil
	case slices.Equal(args, zapCtrExistsArgv()):
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.ctr != "" {
			return vexec.Result{}, 0, nil
		}
		return vexec.Result{}, 1, nil
	case slices.Equal(args, zapCtrInspectArgv()):
		w.mu.Lock()
		defer w.mu.Unlock()
		label := `"io.vedette.owner":"vedette-host"`
		if w.ctr == "foreign" {
			label = `"maintainer":"someone"`
		}
		return vexec.Result{Stdout: []byte(`[{"Id":"cc","Name":"vedette-zap","Config":{"Image":"x","Labels":{` + label + `}}}]`)}, 0, nil
	case slices.Equal(args, zapRmArgv()):
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.ctr == "foreign" {
			w.t.Error("a container that is not the host's was removed")
		}
		if w.rmCode < 0 {
			return vexec.Result{}, -1, context.DeadlineExceeded
		}
		if w.rmCode == 0 {
			w.ctr = ""
		}
		return vexec.Result{}, w.rmCode, nil
	case line == "podman run":
		if w.runStarted != nil {
			w.runStarted <- struct{}{}
		}
		wrk, _ := strings.CutSuffix(args[slices.Index(args, "--volume")+1], ":/zap/wrk:rw,nosuid,nodev,noexec")
		plan, _ := os.ReadFile(filepath.Join(wrk, zapPlanName)) //nolint:gosec // the test's own work folder
		if w.prePassive != nil {                                // the passive report before the AJAX spider
			if err := os.WriteFile(filepath.Join(wrk, zapPrePassiveReportName), w.prePassive, 0o600); err != nil {
				w.t.Error(err)
			}
		}
		if w.passive != nil { // the passive report of a run with its passive pass comes before the active scan
			if err := os.WriteFile(filepath.Join(wrk, zapPassiveReportName), w.passive, 0o600); err != nil {
				w.t.Error(err)
			}
		}
		guardJS, _ := os.ReadFile(filepath.Join(wrk, zapGuardFileName)) //nolint:gosec // the test's own work folder
		armJS, _ := os.ReadFile(filepath.Join(wrk, zapArmFileName))     //nolint:gosec // the test's own work folder
		checkJS, _ := os.ReadFile(filepath.Join(wrk, zapCheckFileName)) //nolint:gosec // the test's own work folder
		if !w.noGuard {
			g := w.guard
			if g == nil {
				g = []byte("armed\n")
			}
			if err := os.WriteFile(filepath.Join(wrk, zapGuardFile), g, 0o600); err != nil {
				w.t.Error(err)
			}
		}
		w.mu.Lock()
		w.plan, w.runArgv = string(plan), slices.Clone(args)
		w.guardJS, w.armJS, w.checkJS = string(guardJS), string(armJS), string(checkJS)
		w.runs++
		if w.leaveCtr { // the container runs while podman run does
			w.ctr = "ours"
		}
		w.mu.Unlock()
		if w.runGate != nil {
			select { // podman run is killed when its context ends; the container it started may stay (leaveCtr)
			case <-w.runGate:
			case <-ctx.Done():
				return vexec.Result{}, -1, ctx.Err()
			}
		}
		if w.leaveCtr {
			w.mu.Lock()
			w.ctr = "ours"
			w.mu.Unlock()
		}
		out := filepath.Join(wrk, zapReportName)
		switch {
		case w.linkReport:
			if err := os.Symlink("/etc/passwd", out); err != nil {
				w.t.Error(err)
			}
		case w.report != nil:
			if err := os.WriteFile(out, w.report, 0o600); err != nil {
				w.t.Error(err)
			}
		}
		return vexec.Result{Stdout: w.runOut, Stderr: w.runErr}, w.runCode, nil
	}
	w.t.Errorf("unexpected call %s", line)
	return vexec.Result{}, -1, errors.New("unexpected")
}

func (w *zapWorld) Calls() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.calls)
}

func zapDomainPage(t *testing.T) zapPage {
	t.Helper()
	p, err := zapArgs(api.ZapBaselineArgs{URL: "https://www.example.com/", Host: "www.example.com", IP: zapTestIP, Port: 443, Kind: api.ZapKindDomain, Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func zapIPPage(t *testing.T) zapPage {
	t.Helper()
	p, err := zapArgs(api.ZapBaselineArgs{URL: "http://" + zapTestIP + ":8080/", Host: zapTestIP, IP: zapTestIP, Port: 8080, Kind: api.ZapKindIP})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func nolog(string) {}

// the cleanup: container removed, rule deleted, work folder and marker gone.
func (w *zapWorld) cleanedUp(t *testing.T) {
	t.Helper()
	calls := w.Calls()
	gone := "podman " + strings.Join(zapCtrExistsArgv(), " ")
	last := -1
	for i, c := range calls {
		if c == gone {
			last = i
		}
	}
	del := slices.Index(calls[max(last, 0):], "nft delete table inet vedette_zap")
	if last < 0 || last < slices.Index(calls, "podman run") || last < slices.Index(calls, "nft -f -") || del < 0 {
		t.Errorf("the run did not end with the container proven gone, then the rule deleted: %q", calls)
	}
	if w.ctr != "" {
		t.Error("the container is still there")
	}
	if w.loaded != "" {
		t.Error("the egress rule is still loaded")
	}
	for _, f := range []string{"wrk", "active"} {
		if _, err := os.Lstat(filepath.Join(w.o.zapDir(), f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("zap/%s is still there: %v", f, err)
		}
	}
}

func TestZapBaseline_ARunIsFencedAndCleanedUp(t *testing.T) {
	t.Parallel()
	for _, code := range []int{0, 1, 2} { // ZAP's runner: the plan done, a job error, a job warning; all with a report are success
		w := newZapWorld(t, Deps{})
		w.netThere, w.runCode = false, code
		res, err := w.o.zapBaseline(t.Context(), nolog, zapDomainPage(t))
		if err != nil {
			t.Fatalf("exit %d: %v", code, err)
		}
		r, ok := res.(api.ZapBaselineResult)
		if !ok || r.ExitCode != code || r.Size != int64(len(w.report)) || !hexIDRE.MatchString(r.ReportID) {
			t.Fatalf("result %+v", res)
		}
		want := []string{
			"podman image exists " + zapImage,
			"podman container exists vedette-zap",
			"podman network exists vedette-zap",
			"podman network create --driver bridge --interface-name vedette-zap0 --disable-dns --label io.vedette.owner=vedette-host vedette-zap",
			"podman network inspect vedette-zap",
			"nft -f -",
			"nft -j list table inet vedette_zap",
			"podman run",
			"podman container exists vedette-zap",
			"nft delete table inet vedette_zap",
		}
		if got := w.Calls(); !slices.Equal(got, want) {
			t.Fatalf("exit %d: calls\n%q\nwant\n%q", code, got, want)
		}
		w.cleanedUp(t)
		f, err := w.o.zapReport(r.ReportID)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(f.Body)
		_ = f.Body.Close()
		if string(b) != string(w.report) || f.Type != "application/json" {
			t.Fatalf("the served report is %q", b)
		}
	}
}

func TestZapBaseline_AFailureStillCleansUp(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		set  func(*zapWorld)
		code string
	}{
		"exit 3": {func(w *zapWorld) { w.runCode = 3 }, api.CodeZapFailed},
		// The plan writes an empty report and ends with exit code 1 when its spider cannot fetch the page itself (ZAP 2.17.0 on a test
		// box, the port closed): a page ZAP never got is a failure, never "scanned, nothing found".
		"the page cannot be reached": {func(w *zapWorld) { // ZAP's line on stderr, when it happens
			w.runCode = 1
			w.runErr = []byte("Job spider failed to access URL http://" + zapTestIP + ":8080/ : Connect to http://" + zapTestIP + ":8080 failed: Connection refused\n")
			w.runOut = []byte("Job spider started\nJob spider requesting URL http://" + zapTestIP + ":8080/\nJob spider found 3 URLs\n")
		}, api.CodeZapFailed},
		"the page cannot be reached, said at the end": {func(w *zapWorld) { // and again on stdout, indented, under the plan's failures
			w.runCode = 1
			w.runOut = []byte("Job spider found 3 URLs\nAutomation plan failures:\n\tJob spider failed to access URL http://" + zapTestIP +
				":8080/ : Connect to http://" + zapTestIP + ":8080 failed: Connection refused\n")
		}, api.CodeZapFailed},
		"the work folder is taken": {func(w *zapWorld) { // the disk, not the fence: ZAP never runs, and the page's line is not "network fence"
			if err := os.MkdirAll(filepath.Join(w.o.zapDir(), "wrk"), 0o700); err != nil {
				w.t.Fatal(err)
			}
		}, api.CodeZapFailed},
		"out of memory":               {func(w *zapWorld) { w.runCode = 137 }, api.CodeZapFailed},
		"no report":                   {func(w *zapWorld) { w.report = nil }, api.CodeZapFailed},
		"the report is a symlink":     {func(w *zapWorld) { w.linkReport = true }, api.CodeZapFailed},
		"the report is too large":     {func(w *zapWorld) { w.report = make([]byte, api.MaxZapReport+1) }, api.CodeZapReportTooLarge},
		"the rule does not read back": {func(w *zapWorld) { w.nftOK = false }, api.CodeZapFenceFailed},
		"a network with DNS": {func(w *zapWorld) {
			w.netInspect = strings.Replace(zapOurNet, `"dns_enabled":false`, `"dns_enabled":true`, 1)
		}, api.CodeZapFenceFailed},
		"a network without our label": {func(w *zapWorld) {
			w.netInspect = strings.Replace(zapOurNet, `"vedette-host"`, `"admin"`, 1)
		}, api.CodeZapFenceFailed},
		"an unmanaged bridge": {func(w *zapWorld) {
			w.netInspect = strings.Replace(zapOurNet, `"labels"`, `"options":{"mode":"unmanaged"},"labels"`, 1)
		}, api.CodeZapFenceFailed},
		"an internal network": {func(w *zapWorld) {
			w.netInspect = strings.Replace(zapOurNet, `"internal":false`, `"internal":true`, 1)
		}, api.CodeZapFenceFailed},
		"a foreign container": {func(w *zapWorld) { w.ctr = "foreign" }, api.CodeZapFenceFailed},
	} {
		w := newZapWorld(t, Deps{})
		tc.set(w)
		_, err := w.o.zapBaseline(t.Context(), nolog, zapIPPage(t))
		var f *server.Failure
		if !errors.As(err, &f) || f.Code != tc.code {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
			continue
		}
		if slices.Contains(w.Calls(), "podman run") && (tc.code == api.CodeZapFenceFailed) {
			t.Errorf("%s: ZAP ran without its fence", name)
		}
		if w.ctr == "foreign" { // nothing of the run was made, and the container that is not the host's is left alone
			if c := w.Calls(); len(c) != 3 || c[2] != "podman container inspect vedette-zap" {
				t.Errorf("%s: calls %q", name, c)
			}
			continue
		}
		w.cleanedUp(t)
		if ents, _ := os.ReadDir(w.o.zapDir()); len(ents) != 0 {
			t.Errorf("%s: zap/ keeps %v", name, ents)
		}
	}
}

func TestZapBaseline_OneAtATime(t *testing.T) {
	t.Parallel()
	w := newZapWorld(t, Deps{})
	w.runGate, w.runStarted = make(chan struct{}), make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { _, err := w.o.zapBaseline(context.Background(), nolog, zapIPPage(t)); done <- err }()
	<-w.runStarted
	_, err := w.o.zapBaseline(t.Context(), nolog, zapDomainPage(t))
	var ref *server.Refusal
	if !errors.As(err, &ref) || ref.Code != api.CodeBusy || ref.Status != 409 {
		t.Fatalf("a second run while one runs: %v", err)
	}
	close(w.runGate)
	if err := <-done; err != nil {
		t.Fatalf("the first run: %v", err)
	}
	if _, err := w.o.zapBaseline(t.Context(), nolog, zapDomainPage(t)); err != nil {
		t.Fatalf("a run after the first ended: %v", err)
	}
}

func TestZapBaseline_AMissingImageIsPulledOnceAndSaidSo(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) { // synctest.Wait lets the download in the background end before the next call
		w := newZapWorld(t, Deps{})
		w.image, w.pullCode = false, 1
		refusal := func() string {
			t.Helper()
			_, err := w.o.zapBaseline(context.Background(), nolog, zapIPPage(t))
			var ref *server.Refusal
			if !errors.As(err, &ref) || ref.Status != 409 {
				t.Fatalf("%v, want a 409", err)
			}
			return ref.Code
		}
		if c := refusal(); c != api.CodeZapPulling {
			t.Fatalf("first call: %s", c)
		}
		synctest.Wait() // the download failed
		w.mu.Lock()
		w.pullCode = 0
		w.mu.Unlock()
		if c := refusal(); c != api.CodeZapPullFailed {
			t.Fatalf("after a failed download: %s", c)
		}
		synctest.Wait() // the second try worked
		if _, err := w.o.zapBaseline(context.Background(), nolog, zapIPPage(t)); err != nil {
			t.Fatalf("after the download: %v", err)
		}
		pulls := 0
		for _, c := range w.Calls() {
			if c == "podman "+strings.Join(zapPullArgv(), " ") {
				pulls++
			}
		}
		if pulls != 2 || !slices.Contains(w.Calls(), "podman run") {
			t.Fatalf("calls %q", w.Calls())
		}
	})
}

func TestZapBaseline_ADiskTooSmallIsNotPulledInto(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newZapWorld(t, Deps{FreeBytes: func(string) (uint64, error) { return 1 << 30, nil }})
		w.image = false
		_, _ = w.o.zapBaseline(context.Background(), nolog, zapIPPage(t))
		synctest.Wait()
		w.o.zapMu.Lock()
		reason := w.o.zapPullErr
		w.o.zapMu.Unlock()
		if !strings.Contains(reason, "MiB free") || slices.Contains(w.Calls(), "podman "+strings.Join(zapPullArgv(), " ")) {
			t.Fatalf("reason %q, calls %q", reason, w.Calls())
		}
	})
}

// zap.prepare fetches the image before the first scan needs it: a missing image's download starts at once (once, however often it
// is asked while it runs), the command answers without waiting for it, a failed download is said and tried again, and an image on the
// box is just "ready". It never runs ZAP.
func TestZapPrepare_FetchesTheImageBeforeTheFirstScan(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newZapWorld(t, Deps{})
		w.image, w.pullCode = false, 1
		pulls := func() int {
			n := 0
			for _, c := range w.Calls() {
				if c == "podman "+strings.Join(zapPullArgv(), " ") {
					n++
				}
			}
			return n
		}
		r, err := w.o.zapPrepare(context.Background(), nolog)
		if err != nil || r.State != api.ZapImagePulling || r.LastError != "" {
			t.Fatalf("first: %+v %v", r, err)
		}
		synctest.Wait() // the download failed
		w.mu.Lock()
		w.pullCode = 0
		w.mu.Unlock()
		r, err = w.o.zapPrepare(context.Background(), nolog)
		if err != nil || r.State != api.ZapImagePulling || !strings.Contains(r.LastError, "podman pull failed") {
			t.Fatalf("after a failed download: %+v %v", r, err)
		}
		synctest.Wait() // the second try worked
		r, err = w.o.zapPrepare(context.Background(), nolog)
		if err != nil || r.State != api.ZapImageReady {
			t.Fatalf("after the download: %+v %v", r, err)
		}
		if pulls() != 2 || slices.Contains(w.Calls(), "podman run") {
			t.Fatalf("calls %q", w.Calls())
		}
	})
}

func TestZapAtStart_ARunTheLastHostLeftIsCleanedUp(t *testing.T) {
	t.Parallel()
	w := newZapWorld(t, Deps{})
	if err := privDir(w.o.zapDir(), os.Getuid()); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"active", "0123456789abcdef0123456789abcdef.json"} {
		if err := os.WriteFile(filepath.Join(w.o.zapDir(), f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.loaded = "table inet vedette_zap { }"
	w.o.zapAtStart(t.Context())
	w.cleanedUp(t)
	if _, err := w.o.zapReport("0123456789abcdef0123456789abcdef"); err == nil {
		t.Fatal("a report of the last host is still served")
	}
	// No marker: a start touches neither podman nor nft.
	w2 := newZapWorld(t, Deps{})
	w2.o.zapAtStart(t.Context())
	if c := w2.Calls(); len(c) != 0 {
		t.Fatalf("a start without a marker called %q", c)
	}
}

func TestZapReport_UnknownIDs(t *testing.T) {
	t.Parallel()
	w := newZapWorld(t, Deps{})
	for _, id := range []string{"0123456789abcdef0123456789abcdef", "../../etc/passwd", ""} {
		_, err := w.o.zapReport(id)
		var re *server.ReadError
		if !errors.As(err, &re) || re.Status != 404 || re.Code != api.CodeZapReportUnknown {
			t.Errorf("%q: %v", id, err)
		}
	}
}

// The image is named in three places: pins.env (with its tag, for people), the host's constant and install.sh --uninstall.
func TestZapPinsAgree(t *testing.T) {
	t.Parallel()
	pins, err := os.ReadFile("../../deploy/containers/pins.env")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ZAP_IMAGE=ghcr\.io/zaproxy/zaproxy:(2\.[0-9]+\.[0-9]+)@(sha256:[0-9a-f]{64})$`).FindSubmatch(pins)
	if m == nil {
		t.Fatal("pins.env has no ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:<2.x.y>@sha256:<64 hex>")
	}
	if want := "ghcr.io/zaproxy/zaproxy@" + string(m[2]); zapImage != want {
		t.Errorf("zapImage = %s, pins.env says %s", zapImage, want)
	}
	sh, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sh), "\nZAP_IMAGE="+zapImage+"\n") {
		t.Errorf("install.sh does not set ZAP_IMAGE=%s", zapImage)
	}
}

// H1 of review 1: the fence outlives any container of the host that could still run. When the container cannot be removed (rm
// fails, or does not answer within its bound) the nft table and the marker stay, and the next run refuses until the cleanup works.
func TestZapBaseline_TheFenceStaysWhileTheContainerMayRun(t *testing.T) {
	t.Parallel()
	for name, rmCode := range map[string]int{"rm fails": 125, "rm times out": -1} {
		w := newZapWorld(t, Deps{})
		w.leaveCtr, w.rmCode = true, rmCode // podman run returned, its container did not go
		w.runCode = 3
		if _, err := w.o.zapBaseline(t.Context(), nolog, zapIPPage(t)); err == nil {
			t.Fatalf("%s: the run succeeded", name)
		}
		w.stillFenced(t, name)
		// The next run cleans up first, and refuses while it cannot.
		_, err := w.o.zapBaseline(t.Context(), nolog, zapDomainPage(t))
		var ref *server.Refusal
		if !errors.As(err, &ref) || ref.Code != api.CodeZapCleaningUp || ref.Status != 409 {
			t.Fatalf("%s: a run while the container may run: %v", name, err)
		}
		w.stillFenced(t, name)
		// podman answers again: the next run removes the container, then the table, and runs.
		w.mu.Lock()
		w.rmCode, w.leaveCtr, w.runCode = 0, false, 0
		w.mu.Unlock()
		if _, err := w.o.zapBaseline(t.Context(), nolog, zapDomainPage(t)); err != nil {
			t.Fatalf("%s: the run after podman recovered: %v", name, err)
		}
		w.cleanedUp(t)
	}
}

func TestZapAtStart_TheFenceStaysWhileTheContainerMayRun(t *testing.T) {
	t.Parallel()
	for name, rmCode := range map[string]int{"rm fails": 125, "rm times out": -1} {
		w := newZapWorld(t, Deps{})
		if err := privDir(w.o.zapDir(), os.Getuid()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.o.zapDir(), "active"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		w.loaded, w.ctr, w.rmCode = "table inet vedette_zap { }", "ours", rmCode
		w.o.zapAtStart(t.Context())
		w.stillFenced(t, name)
	}
}

// stillFenced: no nft delete was asked, the table is loaded and the marker is there.
func (w *zapWorld) stillFenced(t *testing.T, name string) {
	t.Helper()
	if slices.Contains(w.Calls(), "nft delete table inet vedette_zap") || w.loaded == "" {
		t.Errorf("%s: the fence was taken down while the container may run: %q", name, w.Calls())
	}
	if _, err := os.Lstat(filepath.Join(w.o.zapDir(), "active")); err != nil {
		t.Errorf("%s: the marker is gone: %v", name, err)
	}
}

func TestZapPull_AnUnreadableDiskIsNotPulledInto(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newZapWorld(t, Deps{FreeBytes: func(string) (uint64, error) { return 0, errors.New("statfs") }})
		w.image = false
		_, _ = w.o.zapBaseline(context.Background(), nolog, zapIPPage(t))
		synctest.Wait()
		w.o.zapMu.Lock()
		reason := w.o.zapPullErr
		w.o.zapMu.Unlock()
		if !strings.Contains(reason, "could not be read") || slices.Contains(w.Calls(), "podman "+strings.Join(zapPullArgv(), " ")) {
			t.Fatalf("reason %q, calls %q", reason, w.Calls())
		}
	})
}

// Review 2 L3: the runner's validator of nft sees only the argv, so the ruleset is checked in zapStep; no other code of the host may
// hand nft to the runner.
func TestZapOnlyZapStepFeedsNft(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	direct := regexp.MustCompile(`\b(execIn|exec|zx\(\)|Run)\([^)]*\bbinNft\b`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // a source file of this package
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "binNft") {
			continue
		}
		if !slices.Contains([]string{"bins.go", "exported.go", "zap.go"}, f) {
			t.Errorf("%s names nft: only zap.go runs it, through zapStep", f)
		}
		if m := direct.FindString(string(b)); m != "" {
			t.Errorf("%s runs nft without zapStep: %s", f, m)
		}
	}
}

// Only the spider's failure on the page itself (the plan's URL) is a page ZAP could not reach, on either stream, at the start of a
// line or indented under the plan's failures; another URL is not.
func TestZapPageUnreachable_OnlyThePageItself(t *testing.T) {
	t.Parallel()
	page := "http://" + zapTestIP + ":8080/"
	for name, tc := range map[string]struct {
		stdout, stderr string
		want           bool
	}{
		"stderr":          {"", "Job spider failed to access URL " + page + " : Connect to http://" + zapTestIP + ":8080 failed: Connection refused\n", true},
		"stdout summary":  {"Automation plan failures:\n\tJob spider failed to access URL " + page + " : Connection refused\n", "", true},
		"CRLF":            {"", "Job spider failed to access URL " + page + " : Read timed out\r\n", true},
		"another path":    {"", "Job spider failed to access URL " + page + "gone.html : Read timed out\n", false},
		"another site":    {"", "Job spider failed to access URL http://198.51.100.9:8080/ : Connection refused\n", false},
		"the AJAX spider": {"", "Job spiderAjax failed to access URL " + page + " : x\n", false},
		"mid-line":        {"note: Job spider failed to access URL " + page + " : x\n", "", false},
		"a good run":      {"Job spider requesting URL " + page + "\nJob spider found 11 URLs\nAutomation plan succeeded!\n", "", false},
	} {
		if got := zapPageUnreachable(vexec.Result{Stdout: []byte(tc.stdout), Stderr: []byte(tc.stderr)}, page); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// The active pass is not judged by that line: its spider may still reach the page, and core reads its report.
func TestZapActive_TheUnreachableLineDoesNotFailTheActivePass(t *testing.T) {
	t.Parallel()
	w := newZapWorld(t, Deps{})
	w.report = cleanZapReport()
	w.runCode = 1
	page := zapActivePage(t, api.ZapKindIP)
	w.runErr = []byte("Job spider failed to access URL " + page.url + " : Read timed out\n")
	if _, err := w.o.zapRun(t.Context(), nolog, page, zapPass{active: true}); err != nil {
		t.Fatalf("the active pass failed on the line: %v", err)
	}
}

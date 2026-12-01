package worker_test

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
	"github.com/knt048/vedette/modules/sensor-active/worker"
)

func externalJob(id, target string) sensorlink.Job {
	return sensorlink.Job{ID: id, Kind: sensorlink.KindNmap, Shape: "external", Rate: nmapargv.ExternalRate, Targets: []string{target}, TimeoutS: 60}
}

// The worker runs the external shape on any public address once the grammar accepts it: whether the target may be scanned is
// core's decision, never the worker's.
func TestExternalJobRunsOnAPublicAddress(t *testing.T) {
	t.Parallel()
	nm := writeNmap(t, printXML)
	r := start(t, nm, func(*worker.Config) {})
	r.core.push(externalJob(id1, "8.8.8.8"))
	if got := r.core.next(t); got.res.Status != "done" {
		t.Fatalf("result = %+v", got.res)
	}
	want := strings.Join(append([]string{"--privileged", "-sS", "-Pn", "-n", "--max-rate", "100", "--max-retries", "2", "--host-timeout", "2m", "--top-ports", "1000", "--stats-every", "5s", "-oX", "-", "8.8.8.8"}, ""), "\n")
	if nm.argvLog() != want {
		t.Fatalf("argv:\n%s\nwant:\n%s", nm.argvLog(), want)
	}
	waitFor(t, "running to clear", func() bool { return r.core.runningNow() == "" })
	ports := []int{22, 443, 666} // an -sV batch after the discovery: its job carries its ports and its host timeout
	second := externalJob(id2, "8.8.8.8")
	second.Ports, second.HostTimeoutS = ports, 75
	r.core.push(second)
	if got := r.core.next(t); got.res.Status != "done" {
		t.Fatalf("second job: %+v", got.res)
	}
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = strconv.Itoa(p)
	}
	if wantV := strings.Join(append([]string{"--privileged", "-sS", "-sV", "-Pn", "-n", "--max-rate", "100", "--max-retries", "2", "--host-timeout", "75s", "-p", strings.Join(list, ","), "--stats-every", "5s", "-oX", "-", "8.8.8.8"}, ""), "\n"); !strings.HasSuffix(nm.argvLog(), wantV) {
		t.Fatalf("argv:\n%s\nwant at the end:\n%s", nm.argvLog(), wantV)
	}
}

// An external job that is not a valid -sV batch (more than 40 ports, ports twice or descending, no host timeout or one outside
// 60..120 seconds, a host timeout on the discovery) is invalid_job before nmap starts.
func TestExternalJobWithOtherPortsIsInvalid(t *testing.T) {
	t.Parallel()
	var fortyOne []int
	for p := range 41 {
		fortyOne = append(fortyOne, 50000+p)
	}
	for name, c := range map[string]struct {
		ports []int
		host  int
	}{
		"41 ports":                {fortyOne, 90},
		"a port twice":            {[]int{22, 22}, 90},
		"descending":              {[]int{443, 22}, 90},
		"no host timeout":         {[]int{22}, 0},
		"a host timeout of 30 s":  {[]int{22}, 30},
		"a host timeout of 180 s": {[]int{22}, 180},
		"the discovery with one":  {nil, 90},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			nm := writeNmap(t, printXML)
			r := start(t, nm, func(*worker.Config) {})
			j := externalJob(id1, "8.8.8.8")
			j.Ports, j.HostTimeoutS = c.ports, c.host
			r.core.push(j)
			if got := r.core.next(t); got.res.Status != "refused" || got.res.Reason != "invalid_job" {
				t.Fatalf("result = %+v", got.res)
			}
			if nm.argvLog() != "" {
				t.Fatalf("nmap ran: %q", nm.argvLog())
			}
		})
	}
}

// The two full shapes run with the argv nmapargv builds; a full job at another rate, on a LAN address, on two addresses or on
// an nmap that is not the reviewed version is invalid_job before nmap starts.
func TestFullJobsRunOnAPublicAddress(t *testing.T) {
	t.Parallel()
	for _, kind := range []nmapargv.Kind{nmapargv.ExternalFull, nmapargv.ExternalDisruptive} {
		var ports []int
		if kind == nmapargv.ExternalDisruptive { // the deep scan's last step: the open ports of its full run
			ports = []int{22, 443}
		}
		job := func(target string, rate int) sensorlink.Job {
			return sensorlink.Job{ID: id1, Kind: sensorlink.KindNmap, Shape: kind.Name(), Rate: rate, Targets: []string{target}, TimeoutS: 60, Ports: ports}
		}
		want, err := nmapargv.BuildFor(kind, nmapargv.FullRate, ports, []netip.Addr{netip.MustParseAddr("8.8.8.8")})
		if err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]struct {
			job    sensorlink.Job
			status string
			reason string
		}{
			"a public IP":          {job("8.8.8.8", nmapargv.FullRate), "done", ""},
			"another rate":         {job("8.8.8.8", 200), "refused", "invalid_job"},
			"a LAN address":        {job("192.168.10.20", nmapargv.FullRate), "refused", "invalid_job"},
			"two public adresses":  {sensorlink.Job{ID: id1, Shape: kind.Name(), Rate: nmapargv.FullRate, Targets: []string{"8.8.8.8", "1.1.1.1"}, TimeoutS: 60}, "refused", "invalid_job"},
			"another nmap version": {job("8.8.8.8", nmapargv.FullRate), "refused", "invalid_job"}, // review r2 LOW-3
		} {
			t.Run(kind.Name()+"/"+name, func(t *testing.T) {
				t.Parallel()
				ver := nmapargv.ReviewedNmapVersion
				if name == "another nmap version" {
					ver = "7.96"
				}
				nm := writeNmapVersion(t, ver, printXML)
				r := start(t, nm, func(*worker.Config) {})
				r.core.push(c.job)
				got := r.core.next(t)
				if got.res.Status != c.status || got.res.Reason != c.reason {
					t.Fatalf("result = %+v", got.res)
				}
				ran := strings.Join(append(slices.Clone(want), ""), "\n")
				if c.status != "done" {
					ran = ""
				}
				if nm.argvLog() != ran {
					t.Fatalf("argv:\n%s\nwant:\n%s", nm.argvLog(), ran)
				}
			})
		}
	}
}

// The grammar of the external shape, checked again in the worker: one public address at the fixed rate; a private address, two
// addresses or another rate are invalid_job.
func TestExternalJobGrammar(t *testing.T) {
	t.Parallel()
	for name, j := range map[string]sensorlink.Job{
		"private target":    externalJob(id1, "192.168.10.20"),
		"cgnat target":      externalJob(id1, "100.64.0.1"),
		"two targets":       {ID: id1, Shape: "external", Rate: nmapargv.ExternalRate, Targets: []string{"8.8.8.8", "1.1.1.1"}, TimeoutS: 60},
		"another rate":      {ID: id1, Shape: "external", Rate: 1000, Targets: []string{"8.8.8.8"}, TimeoutS: 60},
		"public in normal":  {ID: id1, Shape: "normal", Rate: 100, Targets: []string{"8.8.8.8"}, TimeoutS: 60},
		"documentation net": externalJob(id1, "203.0.113.5"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			nm := writeNmap(t, printXML)
			r := start(t, nm, func(*worker.Config) {})
			r.core.push(j)
			got := r.core.next(t)
			if got.res.Status != "refused" || got.res.Reason != "invalid_job" || nm.argvLog() != "" {
				t.Fatalf("result = %+v, argv %q", got.res, nm.argvLog())
			}
		})
	}
}

package sensorlink

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIPPJobGrammar(t *testing.T) {
	t.Parallel()
	ok := IPPTarget{IP: "10.0.18.200", MAC: "00:1b:a9:12:34:56"}
	if err := CheckIPPJob(&IPPJob{Targets: []IPPTarget{ok}}); err != nil {
		t.Fatal(err)
	}
	// a printer added by hand learns its card: no MAC on the wire, and only then
	if err := CheckIPPJob(&IPPJob{Targets: []IPPTarget{{IP: ok.IP, Learn: true}}}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []IPPAnswer{{Target: ok.IP, Outcome: IPPTimeout, MAC: ok.MAC}, {Target: ok.IP, Outcome: IPPOK, Firmware: "1.2", MAC: "01:00:5e:00:00:fb"}} {
		if c := CleanIPPAnswer(a); c.MAC != "" {
			t.Errorf("%+v kept its card", a)
		}
	}
	if c := CleanIPPAnswer(IPPAnswer{Target: ok.IP, Outcome: IPPOK, Firmware: "1.2", MAC: ok.MAC}); c.MAC != ok.MAC {
		t.Errorf("an answer lost its card: %+v", c)
	}
	many := make([]IPPTarget, MaxIPPTargets+1)
	for i := range many {
		many[i] = IPPTarget{IP: "10.0.0." + string(rune('1'+i%9)), MAC: ok.MAC}
	}
	for name, j := range map[string]*IPPJob{
		"nil":         nil,
		"empty":       {},
		"too many":    {Targets: many},
		"a name":      {Targets: []IPPTarget{{IP: "printer.local", MAC: ok.MAC}}},
		"ipv6":        {Targets: []IPPTarget{{IP: "fe80::1", MAC: ok.MAC}}},
		"leading 0":   {Targets: []IPPTarget{{IP: "192.168.018.200", MAC: ok.MAC}}},
		"twice":       {Targets: []IPPTarget{ok, ok}},
		"no mac":      {Targets: []IPPTarget{{IP: ok.IP}}},
		"learn, mac":  {Targets: []IPPTarget{{IP: ok.IP, MAC: ok.MAC, Learn: true}}},
		"zero mac":    {Targets: []IPPTarget{{IP: ok.IP, MAC: "00:00:00:00:00:00"}}},
		"group mac":   {Targets: []IPPTarget{{IP: ok.IP, MAC: "01:00:5e:00:00:fb"}}},
		"upper mac":   {Targets: []IPPTarget{{IP: ok.IP, MAC: "00:1B:A9:12:34:56"}}},
		"with a port": {Targets: []IPPTarget{{IP: ok.IP + ":631", MAC: ok.MAC}}},
	} {
		if CheckIPPJob(j) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if MaxIPPSeconds != 186 {
		t.Fatalf("the job's time is %d s, want 16 targets x (two 5 s attempts + 1 s) + 10", MaxIPPSeconds)
	}
}

// The job's wire shape has the targets and nothing else; a field the protocol does not know (a port, a path) refuses the job.
func TestIPPJobRoundTrip(t *testing.T) {
	t.Parallel()
	j := Job{ID: "abc", Kind: KindIPP, TimeoutS: MaxIPPSeconds, IPP: &IPPJob{Targets: []IPPTarget{{IP: "192.168.1.20", MAC: "00:1b:a9:12:34:56"}}}}
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"id":"abc","kind":"ipp","timeout_s":186,"targets":[{"ip":"192.168.1.20","mac":"00:1b:a9:12:34:56"}]}`; string(raw) != want {
		t.Fatalf("%s", raw)
	}
	var back Job
	if err := json.Unmarshal(raw, &back); err != nil || back.IPP == nil || back.IPP.Targets[0] != j.IPP.Targets[0] || back.TimeoutS != MaxIPPSeconds {
		t.Fatalf("%v %+v", err, back)
	}
	for _, extra := range []string{`"port":631,`, `"path":"/ipp/print",`, `"scheme":"ipps",`} {
		if err := json.Unmarshal([]byte(strings.Replace(string(raw), `"targets"`, extra+`"targets"`, 1)), &back); err == nil {
			t.Errorf("%s accepted", extra)
		}
	}
	if _, err := json.Marshal(Job{ID: "x", Kind: KindIPP}); err == nil {
		t.Fatal("an ipp job without its fields was written")
	}
}

// One bad answer never refuses the result: every answer is cleaned on its own.
func TestCheckIPPAnswer(t *testing.T) {
	t.Parallel()
	ok := `{"status":"done","reason":"","exit_code":0,"truncated":false,"xml_b64":"","ipp":[` +
		`{"target":"192.168.1.20","outcome":"ok","maker":"Brother","model":"DCP-T720DW","firmware":"1.23"},` +
		`{"target":"192.168.1.21","outcome":"timeout"}]}`
	for name, c := range map[string]struct {
		body  string
		check func(r *JobResult) bool
	}{
		"ok": {ok, func(r *JobResult) bool {
			return len(r.IPP) == 2 && r.IPP[0] == IPPAnswer{Target: "192.168.1.20", Outcome: IPPOK, Maker: "Brother", Model: "DCP-T720DW", Firmware: "1.23"}
		}},
		"control in a model": {strings.Replace(ok, `DCP-T720DW`, `DCP\u0007T720DW`, 1), func(r *JobResult) bool {
			return r.IPP[0].Model == "" && r.IPP[0].Maker == "Brother" && r.IPP[0].Outcome == IPPOK
		}},
		"format char": {strings.Replace(ok, `Brother`, `Bro\u200bther`, 1), func(r *JobResult) bool { return r.IPP[0].Maker == "" }},
		"long maker":  {strings.Replace(ok, `Brother`, strings.Repeat("b", MaxIPPValue+1), 1), func(r *JobResult) bool { return r.IPP[0].Maker == "" }},
		"a phrase as firmware": {strings.Replace(ok, `"1.23"`, `"1.23 see www"`, 1), func(r *JobResult) bool {
			return r.IPP[0].Firmware == "" && r.IPP[0].Outcome == IPPNoFirmware && r.IPP[0].Maker == "Brother"
		}},
		"no digit": {strings.Replace(ok, `"1.23"`, `"MAIN"`, 1), func(r *JobResult) bool { return r.IPP[0].Outcome == IPPNoFirmware }},
		"unknown outcome": {strings.Replace(ok, `"timeout"`, `"lost"`, 1), func(r *JobResult) bool {
			return r.IPP[1].Outcome == IPPError
		}},
		"values on a failure": {strings.Replace(ok, `"outcome":"timeout"`, `"outcome":"timeout","maker":"x","firmware":"1"`, 1), func(r *JobResult) bool {
			return r.IPP[1] == IPPAnswer{Target: "192.168.1.21", Outcome: IPPTimeout}
		}},
		"firmware on no_firmware": {strings.Replace(ok, `"outcome":"ok"`, `"outcome":"no_firmware"`, 1), func(r *JobResult) bool {
			return r.IPP[0].Firmware == "" && r.IPP[0].Maker == "Brother"
		}},
		"target twice":       {strings.Replace(ok, `192.168.1.21`, `192.168.1.20`, 1), func(r *JobResult) bool { return len(r.IPP) == 1 }},
		"a name":             {strings.Replace(ok, `192.168.1.21`, `printer.local`, 1), func(r *JobResult) bool { return len(r.IPP) == 1 }},
		"on a failed result": {strings.Replace(ok, `"done"`, `"failed"`, 1), func(r *JobResult) bool { return len(r.IPP) == 0 }},
	} {
		r, err := decodeJobResult([]byte(c.body))
		if err != nil || !c.check(r) {
			t.Errorf("%s: %v %+v", name, err, r)
		}
	}
	if _, err := decodeJobResult([]byte(strings.Replace(ok, `"firmware":"1.23"`, `"firmware":"1.23","serial":"X"`, 1))); err == nil {
		t.Fatal("an answer with a field of its own was taken")
	}
}

// The worker's heartbeat says ipp; an older one leaves it out and decodes to false, and core's shape of before is unchanged.
func TestIPPHeartbeatField(t *testing.T) {
	t.Parallel()
	var hb ActiveHeartbeat
	if err := json.Unmarshal([]byte(`{"version":"1","nmap":{"present":true,"version":"7.95"},"nuclei":{"present":false,"version":"","pack":{"version":"","sha256":""}},"ipp":true}`), &hb); err != nil || !hb.IPP {
		t.Fatalf("%v %+v", err, hb)
	}
	raw, _ := json.Marshal(ActiveHeartbeat{Version: "1"})
	if strings.Contains(string(raw), "ipp") {
		t.Fatalf("an older shape grew a field: %s", raw)
	}
}

// The matcher reads the leading version of a firmware string, never its build tag; the raw string stays valid on the wire.
func TestIPPMatchVersionDropsTheBuildTag(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"1.23:7FC5": "1.23", "1.23:7fc5a0b1": "1.23", "20.44.NU25M7": "20.44.NU25M7", "2S0_2000.001.828": "2S0_2000.001.828",
		"1.23:7F": "", "1.23:XYZW": "", ":7FC5": "", "MAIN": "", "": "",
	} {
		if got := IPPMatchVersion(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
		if ValidIPPFirmware(in) != (want != "") {
			t.Errorf("%q: valid %v", in, ValidIPPFirmware(in))
		}
	}
	r, err := decodeJobResult([]byte(`{"status":"done","reason":"","exit_code":0,"truncated":false,"xml_b64":"","ipp":[{"target":"192.168.1.20","outcome":"ok","maker":"Brother","model":"DCP-T720DW","firmware":"1.23:7FC5"}]}`))
	if err != nil || r.IPP[0].Firmware != "1.23:7FC5" || r.IPP[0].Outcome != IPPOK {
		t.Fatalf("%v %+v", err, r)
	}
}

package ai_test

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/ai"
)

func deviceItems() []ai.DeviceTextItem {
	return []ai.DeviceTextItem{
		{Index: 1, Kind: "mdns", Text: "Brother DCP-T720DW series._ipp._tcp; ty=Brother DCP-T720DW; fw 1.10",
			Candidates: []ai.DeviceCandidate{{ID: "c1", Title: "Brother DCP-T720DW firmware", Product: "brother:dcp-t720dw_firmware"}}},
		{Index: 2, Kind: "ssdpserver", Text: "Linux/4.9 UPnP/1.0 MiniUPnPd/2.1"},
	}
}

// One call runs as the explain-finding job with the device_identity schema, the texts sent as device data, no memory of the box, and
// it counts against the identification's share of the daily automatic reads. A value the text does not hold leaves the module empty:
// a model guessed from the maker, a version written nowhere.
func TestIdentifyDevices_KeepsOnlyWhatTheTextHolds(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.addMemory("Our core router CORE-RTR-01 runs Junos OS 21.4R3-S6 at 10.20.0.1")
	a.fake.setAnswer(`{"items":[` +
		`{"index":1,"cannot_tell":false,"maker":"Brother","model":"DCP-T720DW","version":"1.10","product":"c1","confidence":"high","reason":"The record names it."},` +
		`{"index":2,"cannot_tell":false,"maker":"Xiaomi","model":"AX3600","version":"2.1","product":"","confidence":"low","reason":"A common router."}]}`)
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":4}`, 200, "")
	ans, err := a.svc.IdentifyDevices(a.ctx(), "system", askDevices(deviceItems()))
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.Readings) != 2 || ans.ActivityID == "" {
		t.Fatalf("answer %+v", ans)
	}
	if r := ans.Readings[0]; r.Maker != "Brother" || r.Model != "DCP-T720DW" || r.Version != "1.10" || r.Product != "c1" || len(r.Dropped) != 0 {
		t.Errorf("reading 1 %+v: every value is in the text, all kept", r)
	}
	// the text names neither Xiaomi nor AX3600; "2.1" is MiniUPnPd's version, which the text holds, so it alone stays
	if r := ans.Readings[1]; r.Maker != "" || r.Model != "" || r.Version != "2.1" || strings.Join(r.Dropped, ",") != "model,maker" {
		t.Errorf("reading 2 %+v: a maker and a model the text does not hold must be dropped", r)
	}
	for _, c := range []struct {
		text, v string
		want    bool
	}{{"fw 1.10", "1.10", true}, {"fw 1.10", "1.1", false}, {"build 1101", "110", false}, {"FW V2.1.4", "v2.1.4", true}} {
		if got := ai.ExportVersionHeld(c.text, c.v); got != c.want {
			t.Errorf("versionHeld(%q, %q) = %v, want %v", c.text, c.v, got, c.want)
		}
	}
	req := a.fake.reqs[len(a.fake.reqs)-1]
	all := req.System + req.Messages[0].Text
	if req.Schema == nil || req.Schema.Name != "device_identity" || !strings.Contains(all, "DCP-T720DW") || !strings.Contains(all, "brother:dcp-t720dw_firmware") {
		t.Errorf("request: schema %+v, want device_identity with the texts and candidates", req.Schema)
	}
	if strings.Contains(all, "CORE-RTR-01") {
		t.Error("an administrator's memory reached the provider of a device identification")
	}
	if st := a.svc.AutoReadState(a.ctx()); st.IdentifyUsed != 1 {
		t.Errorf("daily reads %+v: a device identification counts in the identification's share", st)
	}
	if rows := a.activity(); !strings.HasPrefix(rows[0].Summary, "Identify software: read 2 device texts") {
		t.Errorf("activity %+v", rows[0])
	}
}

// A product that was not offered for the text, a value beside cannot_tell, or a confidence outside the enum is a wrong format.
func TestIdentifyDevices_RefusesAnAnswerOutsideTheSchema(t *testing.T) {
	for name, answer := range map[string]string{
		"product not offered": `{"items":[{"index":1,"cannot_tell":false,"maker":"Brother","model":"","version":"","product":"c9","confidence":"high","reason":"x"},` +
			`{"index":2,"cannot_tell":true,"maker":"","model":"","version":"","product":"","confidence":"low","reason":"x"}]}`,
		"values with cannot_tell": `{"items":[{"index":1,"cannot_tell":true,"maker":"Brother","model":"","version":"","product":"","confidence":"low","reason":"x"},` +
			`{"index":2,"cannot_tell":true,"maker":"","model":"","version":"","product":"","confidence":"low","reason":"x"}]}`,
		"confidence": `{"items":[{"index":1,"cannot_tell":false,"maker":"Brother","model":"","version":"","product":"","confidence":"sure","reason":"x"},` +
			`{"index":2,"cannot_tell":true,"maker":"","model":"","version":"","product":"","confidence":"low","reason":"x"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			a.withProfile()
			a.fake.setAnswer(answer)
			if _, err := a.svc.IdentifyDevices(a.ctx(), "admin@example.com", deviceItems()); err == nil {
				t.Error("an answer outside the schema was accepted")
			}
		})
	}
}

// A kernel or toolkit named as the maker, a version range or a version with words around it are dropped; a product of a kernel vendor is
// never the device's.
func TestIdentifyDevices_DropsNonMakersAndNonVersions(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	items := []ai.DeviceTextItem{
		{Index: 1, Kind: "sysdescr", Text: "Linux (BusyBox) 4.9.0", Candidates: []ai.DeviceCandidate{{ID: "c1", Title: "Linux kernel", Product: "linux:linux_kernel"}}},
		{Index: 2, Kind: "sysdescr", Text: "Juniper EX4200 JUNOS 8.5 - 11.2 build 3"},
	}
	a.fake.setAnswer(`{"items":[` +
		`{"index":1,"cannot_tell":false,"maker":"Linux","model":"","version":"4.9.0","product":"c1","confidence":"high","reason":"x"},` +
		`{"index":2,"cannot_tell":false,"maker":"Juniper","model":"EX4200","version":"8.5 - 11.2","product":"","confidence":"medium","reason":"x"}]}`)
	ans, err := a.svc.IdentifyDevices(a.ctx(), "admin@example.com", items)
	if err != nil {
		t.Fatal(err)
	}
	if r := ans.Readings[0]; r.Maker != "" || r.Product != "" || r.Version != "4.9.0" {
		t.Errorf("reading 1 %+v: Linux is no maker and its kernel no device product", r)
	}
	if r := ans.Readings[1]; r.Maker != "Juniper" || r.Model != "EX4200" || r.Version != "" {
		t.Errorf("reading 2 %+v: a version range is no version", r)
	}
}

// The model is the device's own: the maker's name in front of it is cut, and the name of the chosen operating system is no model.
func TestIdentifyDevices_TheModelIsTheDevicesOwn(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	items := []ai.DeviceTextItem{
		{Index: 1, Kind: "ssdpserver", Text: "HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0"},
		{Index: 2, Kind: "sysdescr", Text: "VMware ESXi 8.0.3 build-24022510 VMware, Inc. x86_64",
			Candidates: []ai.DeviceCandidate{{ID: "c1", Title: "VMware ESXi", Product: "vmware:esxi"}}},
	}
	a.fake.setAnswer(`{"items":[` +
		`{"index":1,"cannot_tell":false,"maker":"HP","model":"HP-iLO-4","version":"2.77","product":"","confidence":"high","reason":"x"},` +
		`{"index":2,"cannot_tell":false,"maker":"VMware","model":"ESXi","version":"8.0.3","product":"c1","confidence":"high","reason":"x"}]}`)
	ans, err := a.svc.IdentifyDevices(a.ctx(), "admin@example.com", items)
	if err != nil {
		t.Fatal(err)
	}
	if r := ans.Readings[0]; r.Model != "iLO-4" {
		t.Errorf("reading 1 model %q, want iLO-4 without the maker", r.Model)
	}
	if r := ans.Readings[1]; r.Model != "" || r.Maker != "VMware" || r.Product != "c1" {
		t.Errorf("reading 2 %+v: ESXi is the OS, not a model", r)
	}
}

// A value the text holds is one or more whole runs of its letters and digits, side by side: "HP" is not in "PHP", nor "R7000" in
// "R7000P"; "DCP-T720DW" is in "DCP-T720DW" and "Juniper Networks" in "Juniper Networks, Inc.".
func TestIdentifyDevices_AValueIsWholeWordsOfTheText(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	items := []ai.DeviceTextItem{
		{Index: 1, Kind: "httpserver", Text: "Apache/2.4 PHP/7.4"},
		{Index: 2, Kind: "ssdpserver", Text: "NETGEAR R7000P UPnP/1.0"},
		{Index: 3, Kind: "mdns", Text: "ty=Brother DCP-T720DW"},
		{Index: 4, Kind: "sysdescr", Text: "Juniper Networks, Inc. ex2200-24t-4g Ethernet Switch"},
	}
	a.fake.setAnswer(`{"items":[` +
		`{"index":1,"cannot_tell":false,"maker":"HP","model":"","version":"","product":"","confidence":"high","reason":"x"},` +
		`{"index":2,"cannot_tell":false,"maker":"NETGEAR","model":"R7000","version":"","product":"","confidence":"high","reason":"x"},` +
		`{"index":3,"cannot_tell":false,"maker":"Brother","model":"DCP-T720DW","version":"","product":"","confidence":"high","reason":"x"},` +
		`{"index":4,"cannot_tell":false,"maker":"Juniper Networks","model":"ex2200-24t-4g","version":"","product":"","confidence":"high","reason":"x"}]}`)
	ans, err := a.svc.IdentifyDevices(a.ctx(), "admin@example.com", items)
	if err != nil {
		t.Fatal(err)
	}
	if r := ans.Readings[0]; r.Maker != "" {
		t.Errorf("reading 1 maker %q: HP is no word of PHP", r.Maker)
	}
	if r := ans.Readings[1]; r.Model != "" || r.Maker != "NETGEAR" {
		t.Errorf("reading 2 %+v: R7000 is no word of R7000P", r)
	}
	if r := ans.Readings[2]; r.Maker != "Brother" || r.Model != "DCP-T720DW" {
		t.Errorf("reading 3 %+v: both are whole words of the text", r)
	}
	if r := ans.Readings[3]; r.Maker != "Juniper Networks" || r.Model != "ex2200-24t-4g" {
		t.Errorf("reading 4 %+v: runs side by side hold a value", r)
	}
}

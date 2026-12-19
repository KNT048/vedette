package sensorlink

import (
	"strconv"
	"testing"
)

// Protocol 6: the heartbeat of the scan worker says how many nmap and nuclei jobs it runs at once. One of protocol 5 leaves it
// out and still decodes (nil: one of each kind).
func TestActiveHeartbeatSlots(t *testing.T) {
	t.Parallel()
	base := `{"version":"1.2.3","nmap":{"present":true,"version":"7.94"},"nuclei":{"present":false,"version":"","pack":{"version":"","sha256":""}},"snmp":true`
	if h, err := decodeActiveHeartbeat([]byte(base + `}`)); err != nil || h.Slots != nil {
		t.Fatalf("protocol 5: %v %+v", err, h)
	}
	h, err := decodeActiveHeartbeat([]byte(base + `,"slots":{"nmap":2,"nuclei":2}}`))
	if err != nil || h.Slots == nil || h.Slots.Nmap != 2 || h.Slots.Nuclei != 2 {
		t.Fatalf("protocol 6: %v %+v", err, h)
	}
	for name, slots := range map[string]string{
		"no nmap slot":      `{"nmap":0,"nuclei":2}`,
		"no nuclei slot":    `{"nmap":2,"nuclei":0}`,
		"negative":          `{"nmap":-1,"nuclei":2}`,
		"more than running": `{"nmap":` + strconv.Itoa(MaxRunning+1) + `,"nuclei":1}`,
		"a missing kind":    `{"nmap":2}`,
		"an unknown kind":   `{"nmap":2,"nuclei":2,"snmp":1}`,
		"a string":          `{"nmap":"2","nuclei":2}`,
	} {
		if _, err := decodeActiveHeartbeat([]byte(base + `,"slots":` + slots + `}`)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// What the worker runs at once adds up to what a poll may name.
func TestMaxRunningIsTheSumOfTheSlots(t *testing.T) {
	t.Parallel()
	if MaxRunning != MaxNmapJobs+MaxNucleiJobs+MaxSNMPJobs+MaxUPnPJobs+MaxIPPJobs || MaxNmapJobs != 2 || MaxNucleiJobs != 2 || MaxSNMPJobs != 1 || MaxUPnPJobs != 1 || MaxIPPJobs != 1 {
		t.Fatalf("MaxRunning %d, nmap %d, nuclei %d, snmp %d, upnp %d, ipp %d", MaxRunning, MaxNmapJobs, MaxNucleiJobs, MaxSNMPJobs, MaxUPnPJobs, MaxIPPJobs)
	}
}

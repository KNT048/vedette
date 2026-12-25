package capture

import (
	"strings"
	"testing"
)

// The shapes a password, a key or a community takes in a logged error: none of the secrets (all of them "hunter2") stays.
func TestScrubKnowsTheShapesOfASecret(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		`dial failed: pwd=hunter2`,
		`dial failed: pass: hunter2`,
		`env MYSQL_PWD=hunter2 refused`,
		`db_pass="hunter2" refused`,
		`login with password "hunter2" refused`,
		`login with password \"hunter2\" refused`,
		`pass=\"hunter2\"`,
		`wifi psk=hunter2`,
		`snmp: community hunter2 refused`,
		`community string "hunter2" refused`,
		`exec: [sshpass -p hunter2 ssh admin@192.0.2.1]: exit status 5`,
		`sshpass -phunter2 ssh host`,
		`run --password hunter2 --verbose`,
		`run --token=hunter2`,
		`curl -u admin:hunter2 failed`,
		`snmpwalk -v2c -c hunter2 192.0.2.1: timeout`,
		`snmpget -v3 -A hunter2 -X hunter2 192.0.2.1`,
		`Authorization: Token hunter2`,
		`authorization=ApiKey hunter2`,
		`Cookie: a=1; sid=hunter2`,
		`cannot reach admin:hunter2@192.0.2.7:22`,
	} {
		if got := Scrub(line); strings.Contains(got, "hunter2") {
			t.Errorf("%q → %q", line, got)
		}
	}
}

// What only looks alike stays readable.
func TestScrubKeepsOrdinaryWords(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		"the community feed could not be read",
		"community detections: 3 skipped",
		"bypass: not allowed",
		"ssh -p 22 failed",
		"compass: north",
		"dial tcp 192.0.2.7:22: connection refused",
		"a password is required",
	} {
		if got := Scrub(line); got != line {
			t.Errorf("%q → %q", line, got)
		}
	}
}

package server_test

import (
	"testing"

	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/server"
)

// contractOwners lists the operations whose owner according to the "Endpoints owned" section of
// modules/<id>/CONTRACT.md is NOT the module named by the route's own tag (the first path segment of
// the contract, from the generated route table). Every other operation is owned by its tag, so a
// route added under a tag needs no entry here; one that a module claims from another tag does, and
// fails TestModuleOfMatchesTheContracts until it is listed after reading the contracts. It is the
// second opinion against ModuleOf, written out by hand. Notes where the contracts overlap:
//   - GET /core/auth-options is owned by core (the login page needs it when SSO is off), which is
//     its tag, so it is not listed.
//   - /core/updates/os* and /core/network* are listed by host as "core depends on host" (host has no
//     HTTP); /core/updates/os* stay with core, /core/network* with host.
//   - POST /findings/{id}/applied and /ai sit under /findings but belong to mitigation.
var contractOwners = map[string][]string{
	"agent-intake": {
		"DELETE /inventory/agents/nodes/{id}",
		"DELETE /inventory/agents/tokens/{id}",
		"DELETE /inventory/agents/wazuh",
		"GET /install/osquery.ps1",
		"GET /install/osquery.sh",
		"GET /install/osquery/{file}",
		"GET /intake/ca.pem",
		"GET /inventory/agents",
		"GET /inventory/agents/devices/{id}/report",
		"POST /intake/osquery/config",
		"POST /intake/osquery/enroll",
		"POST /intake/osquery/log",
		"POST /intake/osquery/status",
		"POST /inventory/agents/devices/{id}/report",
		"POST /inventory/agents/tokens",
		"POST /inventory/agents/tokens/remove-unused",
		"POST /inventory/agents/tokens/{id}/sample-data",
		"POST /inventory/agents/wazuh/sample-data",
		"POST /inventory/agents/wazuh/test",
		"PUT /inventory/agents/wazuh",
	},
	"auth-oidc": {
		"GET /core/oidc",
		"POST /auth/oidc/callback",
		"POST /auth/oidc/start",
		"POST /core/oidc/test",
		"PUT /core/oidc",
	},
	"core": {
		"GET /detection/overview", // answers while any detection module is off
		"GET /runs",               // core/run: every engine's runs
		"GET /runs/engines",
		"GET /runs/forecast",
		"GET /runs/{id}",
		"GET /scanning",         // #850: Settings › Scanning answers with every engine module off (core INV-40)
		"GET /scanning/history", // History of the runs that are not vulnerability checks (core INV-40 (5))
		"PATCH /scanning/engines/{id}",
		"POST /runs/{id}/resume",
		"POST /runs/{id}/stop",
		"POST /scanning/engines/nmap-discovery/run",
		"POST /scanning/safety/estimate", // the cost of one pass of the scope as typed (the range form)
		"POST /scanning/safety/exclusions",
		"POST /scanning/safety/ranges", // #842: the inline adds of the safety block
		"PUT /scanning/safety",
	},
	"host": {
		"GET /core/network",
		"GET /core/network/span/status",
		"POST /core/network/box-address/forget",
		"POST /core/network/management/confirm",
		"POST /core/network/management/restore",
		"POST /core/network/management/revert",
		"POST /core/network/notice/dismiss",
		"POST /core/network/recorded/keep",
		"POST /core/network/recorded/restore",
		"POST /core/network/span/reapply",
		"POST /core/network/span/release",
		"PUT /core/network/box-address",
		"PUT /core/network/interfaces",
		"PUT /core/network/management",
		"PUT /core/network/ntp",
		"PUT /core/network/span",
	},
	"ids": {
		"GET /detection/alerts",
		"GET /detection/alerts/{id}",
	},
	"mcp-server": {
		"DELETE /core/mcp/tokens/{id}",
		"GET /core/mcp",
		"POST /core/mcp/tokens",
	},
	"mitigation": {
		"POST /findings/{id}/ai",
		"POST /findings/{id}/applied",
	},
	"scan-credentialed": {
		"DELETE /scans/credentialed/{id}",
		"GET /scans/credentialed",
		"POST /scans/credentialed",
		"POST /scans/credentialed/{id}/test",
	},
	"sensor-active": {
		"DELETE /inventory/snmp/devices/{id}",
		"GET /inventory/snmp",
		"GET /inventory/snmp/devices/{id}",
		"POST /inventory/snmp/devices/{id}/check",
		"POST /inventory/snmp/notices/dismiss",
		"PUT /inventory/snmp/devices/{id}",
	},
	"sensor-passive": {
		"GET /inventory/sensors",
		"PATCH /inventory/sensors/{id}",
	},
}

// Every operation of the route table is owned by its tag unless contractOwners names another module,
// and ModuleOf agrees. A changed override or a route moved to another module fails here until the
// contract is read again; an entry that no longer differs from the tag or no longer exists fails too.
func TestModuleOfMatchesTheContracts(t *testing.T) {
	t.Parallel()
	claimed := map[string]string{}
	for mod, list := range contractOwners {
		for _, key := range list {
			if prev, dup := claimed[key]; dup {
				t.Errorf("%s is claimed by both %s and %s", key, prev, mod)
			}
			claimed[key] = mod
		}
	}
	for id, op := range routes.Operations {
		key := op.Method + " " + op.Path
		want, ok := claimed[key]
		if !ok {
			want = op.Tag
		} else if want == op.Tag {
			t.Errorf("%s is listed for %s, which is its tag: remove it from contractOwners", key, want)
		}
		if got := server.ModuleOf(op); got != want {
			t.Errorf("%s (%s): ModuleOf = %q, the contract says %q (an owner other than the tag goes in contractOwners)", id, key, got, want)
		}
		delete(claimed, key)
	}
	for key, mod := range claimed {
		t.Errorf("contractOwners lists %s for %s but the route table has no such operation", key, mod)
	}
}

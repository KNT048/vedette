// Package main is the CI helper: `ci changes` decides which of the go and web jobs a pull request needs,
// `ci shard I N` prints the I-th of N stable, disjoint, complete package shards for `go test` (on a pull request only the
// shard's packages the change reaches).
// Classification is fail-safe: a path no rule names runs everything.
package main

import (
	"maps"
	"path"
	"slices"
	"strings"
)

// Result says which suites a set of changed paths can affect.
type Result struct{ Go, Web bool }

type rule struct {
	prefix string // path prefix (ends in "/") or exact path
	r      Result
}

// rules are checked in order; the first match wins. Every "none" entry is a path that no test, embed or build
// step reads: guard_test.go fails when Go or web code starts reading one.
var rules = []rule{
	// Read by a test, so they come before the broad "none" prefixes below.
	{"docs/API_CONVENTIONS.md", Result{Go: true}},                          // core/apierr, modules/core codes and connections tests
	{"docs/specs/host-api.md", Result{Go: true}},                           // modules/host contract tests
	{"docs/DEPLOYMENT.md", Result{Go: true}},                               // deploy/systemd/unit_test.go compares section 6.1 with the unit file
	{"docs/RUNBOOK.md", Result{Go: true}},                                  // deploy/deb/apparmor_test.go keeps the AppArmor repair command equal to the postinst one
	{"docs/brand/", Result{Web: true}},                                     // web/src/components/brand/Logo.test.tsx holds Logo.tsx to the brand SVGs
	{"docs/cookbook/", Result{Web: true}},                                  // web/vite.config.ts bundles the recipes for the in-app Help pages
	{"docs/INSTALL-CONTAINER.md", Result{Go: true}},                        // deploy/compose/compose_test.go keeps its backup image equal to pins.env
	{"docs/SCHEMA.sql", Result{Go: true}},                                  // cmd/vedette/schema_test.go holds it to the migrations (make schema)
	{"docs/RELEASE_KEYS.md", Result{Go: true}},                             // scripts/release/cosignplan_test.go: its cosign verify line matches the sign flags
	{"docs/specs/update-manifest.md", Result{Go: true}},                    // the same test
	{"modules/response/data/triggers.json", Result{true, true}},            // web/src/features/response/triggers.test.ts holds data.ts to it
	{"modules/core/testdata/", Result{true, true}},                         // chain_vectors.json is a vector for Go and web
	{"modules/inventory/testdata/", Result{true, true}},                    // naming.json: the naming rule's cases for Go and web
	{"modules/logs/data/events/", Result{true, true}},                      // web/src/features/logs/kinds.parity.test.ts: the setup guides send what these files read
	{"web/src/features/response/templates/", Result{true, true}},           // Go reads the *.sample.json files
	{"web/src/features/core/testdata/", Result{true, true}},                // Go reads connections_matrix.json and keys/
	{"web/src/features/exposure/contract.ts", Result{true, true}},          // modules/exposure/notice_test.go: the mock's commitment sentence equals the box's
	{"web/src/features/exposure/services.ts", Result{true, true}},          // modules/exposure/identify_test.go: the Go service names equal the GUI's (M2-7)
	{"web/src/features/logs/snippets.ts", Result{true, true}},              // modules/logs/siem_test.go: the SIEM samples equal what the formatters write
	{"web/src/features/core/bundles.ts", Result{true, true}},               // modules/core/handlers_setup_test.go
	{"web/src/features/core/ContainerOnly.tsx", Result{true, true}},        // deploy/compose/compose_test.go: its backup image equals pins.env
	{"web/src/features/inventory/agentConfig.ts", Result{true, true}},      // modules/agent-intake/schedule_test.go: the Go schedule equals the GUI list
	{"web/src/features/inventory/installScripts.ts", Result{true, true}},   // modules/agent-intake/install_test.go: the served scripts and OSQUERY_VERSION equal the GUI's
	{"web/src/features/inventory/scripts/osquery.sh", Result{true, true}},  // the same test renders the GUI template
	{"web/src/features/inventory/scripts/osquery.ps1", Result{true, true}}, // the same
	{"web/src/features/inventory/mocks.ts", Result{true, true}},            // the same test: the mock's package hashes equal deploy/osquery/PINS
	{"web/src/locales/en/core.json", Result{true, true}},                   // modules/core/auditlabels_test.go: every audit action has a label
	{"web/src/lib/zoneNames.ts", Result{true, true}},                       // core/orgtime/zonenames_test.go: the web's zone aliases equal CanonicalZone's
	{"web/src/locales/en/common.json", Result{true, true}},                 // modules/manifests_test.go: every module has a display name
	{"web/src/locales/en/findings.json", Result{true, true}},               // modules/findings/findingpage_story_test.go: the finding page story reads its own texts
	{"web/src/locales/en/inventory.json", Result{true, true}},              // modules/inventory/redact_test.go: every says kind has its source word
	{"web/src/features/inventory/contract.ts", Result{true, true}},         // the same test: every says kind is in the API's source_kind enum
	{"web/src/features/honeypot/presets.ts", Result{true, true}},           // modules/honeypot/presets_test.go: presets.go equals the GUI's presets and vendors
	{"web/src/features/findings/Recommendation.tsx", Result{true, true}},   // cmd/vedette/aipath_test.go: every fix kind the page words has an AI fact case
	{"THIRD_PARTY_NOTICES.md", Result{Go: true}},                           // make notices-check (verify-go-static) holds it to go list and web/package.json
	{"web/package.json", Result{true, true}},                               // the same check reads the web production dependencies

	// No test reads these.
	{"docs/", Result{}},
	{"skills/", Result{}},
	{".github/ISSUE_TEMPLATE/", Result{}},
	{".github/CODEOWNERS", Result{}},
	{".github/pull_request_template.md", Result{}},
	{"README.md", Result{}},
	{"CHANGELOG.md", Result{}},
	{"CONTRIBUTING.md", Result{}},
	{"SECURITY.md", Result{}},
	{"PRIVACY.md", Result{Web: true}}, // web/src/features/core/privacyFlows.test.ts holds the Privacy page to its flow table (#472)
	{"NOTICE", Result{}},
	{"LICENSE", Result{}},

	// Both sides read these (openapi drift, shared data, the CI definition itself).
	{"api/", Result{true, true}},
	{"content/", Result{true, true}},
	{"scripts/", Result{true, true}},
	{"Makefile", Result{true, true}},
	{".github/workflows/", Result{true, true}},

	// One side only.
	{"web/", Result{Web: true}},
	{"modules/", Result{Go: true}},
	{"core/", Result{Go: true}},
	{"host/", Result{Go: true}},
	{"cmd/", Result{Go: true}},
	{"internal/", Result{Go: true}},
	{"tools/", Result{Go: true}},
	{"go.mod", Result{Go: true}},
	{"go.sum", Result{Go: true}},
	{"sqlc.yaml", Result{Go: true}},
	{".golangci.yml", Result{Go: true}},
}

// Classify says what one repo-relative path (slash separated) affects. A path no rule names affects both.
func Classify(p string) Result {
	p = strings.TrimPrefix(p, "./")
	for _, r := range rules {
		if p == r.prefix || (strings.HasSuffix(r.prefix, "/") && strings.HasPrefix(p, r.prefix)) {
			return r.r
		}
	}
	return Result{true, true}
}

// ClassifyAll is the union over paths. No path at all runs everything (nothing to reason about).
func ClassifyAll(paths []string) Result {
	if len(paths) == 0 {
		return Result{true, true}
	}
	var out Result
	for _, p := range paths {
		c := Classify(p)
		out.Go = out.Go || c.Go
		out.Web = out.Web || c.Web
	}
	return out
}

// Outputs are the job switches CI reads: Go is go-static, go-lint and go-release, Tests is go-test. WebAll is false only
// for a pull request whose web-side paths all lie under web/: then web-verify runs only the tests vitest --changed reaches.
type Outputs struct{ Go, Tests, Web, WebAll, Vuln, Audit bool }

// Decide maps the event and the changed paths to job switches. diffOK is false when the diff could not be
// computed; then everything runs. A pull request is narrowed by its paths, and go-test and web-verify run only the packages
// and tests the change reaches (Affected, WebAll). The merge queue runs the full suite, Go and web, on the tree the PR
// makes together with main and the PRs queued before it, without the vulnerability scans the pull request ran: nothing
// reaches main untested on the merged tree. A push to main runs the same full suite again only to save main's Go caches
// (go-test's, go-static's, golangci-lint's), the only caches pull requests and the merge queue can restore. The daily schedule runs everything, uncached and shuffled (ci.yml passes -count=2 -shuffle=on and
// -race), plus both vulnerability scans. workflow_dispatch and any unknown event run everything.
func Decide(event string, changed []string, diffOK bool) Outputs {
	switch {
	case event == "schedule":
		return Outputs{Go: true, Tests: true, Web: true, WebAll: true, Vuln: true, Audit: true}
	case event == "push" || event == "merge_group":
		return Outputs{Go: true, Tests: true, Web: true, WebAll: true}
	case event == "pull_request" && diffOK:
		c := ClassifyAll(changed)
		webAll := len(changed) == 0
		for _, p := range changed {
			webAll = webAll || (Classify(p).Web && !strings.HasPrefix(strings.TrimPrefix(p, "./"), "web/"))
		}
		return Outputs{Go: c.Go, Tests: c.Go, Web: c.Web, WebAll: c.Web && webAll, Vuln: c.Go}
	default:
		return Outputs{Go: true, Tests: true, Web: true, WebAll: true, Vuln: true}
	}
}

// guardPackages are the packages with a test that reads the source or files of OTHER packages (a tree walk from the repository
// root, a directory of every module, a sibling package's .go files). A change in the package it reads cannot name them, so every
// pull request that changes Go-side code runs them all: the Go test cache keeps them nearly free while nothing they read has
// changed. Repo-relative, slash separated. TestEveryCrossPackageReaderIsAGuard finds such tests by scanning and fails when one
// is missing here; it also keeps the list free of names that no longer exist.
var guardPackages = []string{
	"cmd/vedette",                  // free-text and schedule-owner guards walk every module
	"cmd/vedette-sensor",           // replay and import tests read the sensor modules
	"core/api/apijson",             // no handler writes JSON outside the apijson helpers
	"core/conn",                    // connector contract walks every module's source
	"core/conn/read",               // read-only connector contract
	"core/conn/write",              // write connector contract
	"core/exec/exectest",           // every fake program a test writes goes through the fork-locked helpers
	"core/health",                  // every condition of the catalogue is reported by some package
	"core/modreg",                  // every module's manifest loads
	"core/orgtime",                 // a time shown to people goes through orgtime
	"core/outcome",                 // every route that triggers a device match returns what came of it
	"core/pki",                     // certificate handling stays inside core/pki
	"core/productid",               // product-identity helpers are used, not re-implemented
	"core/server",                  // route ownership: every operation maps to a module with a manifest
	"deploy/containers",            // builds and checks the container images from the whole tree
	"deploy/deb",                   // package contents are read from the tree
	"modules/ai",                   // untrusted text never becomes an instruction, in any module or cmd
	"modules/core",                 // every audit action any module writes has a label
	"modules/findings/closinggate", // only the closing gate decides "not affected": reads findings and every module that imports it
	"modules/host",                 // root-safety and the host contract read host/ and cmd/vedette-host
	"modules/inventory",            // one-line guards and the identify rules read other packages
	"modules/mitigation",           // the GUI's mitigation list against the repository
	"modules/scan/nucleiargv",      // leaf-package checks read the packages they must not import from
	"modules/scan/nucleiout",
	"modules/scan/pack",
	"modules/sensor-active", // no give-up timer or busy answer comes back in the engine packages
	"scripts/ci",            // the classifier's own guards
	"scripts/release",
}

// Affected says which Go packages a pull request's go-test runs: every package holding a changed file the Go side
// reads, every package that imports one of those directly (tests included), and, when any package changed at all, the
// guardPackages. dirs maps a package directory (repo relative, slash separated) to its import path; imports maps an import
// path to what it and its tests import. A non-Go file belongs to the nearest package directory above it (testdata,
// migrations, embedded files). all is true when a changed path the Go side reads lies in no package directory (go.mod, the
// Makefile, scripts, docs or web files a test reads, a deleted or new package): then every package runs.
func Affected(changed []string, dirs map[string]string, imports map[string][]string) (pkgs map[string]bool, all bool) {
	changedPkgs := map[string]bool{}
	for _, p := range changed {
		p = strings.TrimPrefix(p, "./")
		if !Classify(p).Go {
			continue
		}
		ip, found := "", false
		for d := path.Dir(p); d != "." && d != "/" && !found; d = path.Dir(d) {
			ip, found = dirs[d]
			if strings.HasSuffix(p, ".go") {
				break // a .go file belongs to its own directory only
			}
		}
		if !found {
			return nil, true
		}
		changedPkgs[ip] = true
	}
	pkgs = maps.Clone(changedPkgs)
	if len(changedPkgs) > 0 {
		for _, d := range guardPackages {
			if ip, ok := dirs[d]; ok {
				pkgs[ip] = true
			}
		}
	}
	for ip, imps := range imports {
		if slices.ContainsFunc(imps, func(imp string) bool { return changedPkgs[imp] }) {
			pkgs[ip] = true
		}
	}
	return pkgs, false
}

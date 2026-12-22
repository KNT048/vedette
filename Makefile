# Vedette: shared commands. Run `make check` before pushing; CI calls exactly the targets defined here.
# Node is pinned in web/package.json (devEngines); pnpm downloads the right version itself.
# Go is pinned in go.mod (go downloads the toolchain itself); Go tools are pinned in tools/go.mod.
.PHONY: model-aliases schema images check-min-sequence host-deb host-deb-check sensor-image core-image honeypot-image honeypot-check syslog-ports-check scan-pack scan-base-image scan-image images-check brand dev-sensors dev-sensors-down dev-sensors-smoke help oui recog recog-pen dev dev-api demo-build demo-preview cookbook-shots check check-fast verify node-version-check verify-web verify-web-pr verify-go verify-go-static test test-go test-go-shard test-go-release test-go-shards-check ci-changes ci-revert-guard ci-flaky contract lint lint-go vuln audit generate generate-sql generate-api generate-check openapi-check build web-release webui-dist webui-csp-check e2e e2e-real fixtures clean sbom vuln-scan notices-check

GO_TOOL := go tool -modfile=tools/go.mod

# Container images: every version and digest comes from deploy/containers/pins.env.
include deploy/containers/pins.env
CONTAINER ?= podman
IMAGE_VERSION ?= 0.0.0-dev
# test channel only (scripts/dev/install-artifacts.sh, #469): the public throwaway keys compiled into core; the Containerfile refuses it unless VERSION has -test.
TEST_KEYS_B64 ?=
IMAGE_TAG ?= dev
# Which kept Go cache the image builds use (RUN --mount=type=cache): "release" only for a plain version built from a clean commit that is on
# origin/main, so nothing a test version or an unmerged branch compiled can be linked into a release.
GO_CACHE = $(if $(findstring -,$(IMAGE_VERSION)),test,$(shell if [ -z "$$(git status --porcelain --untracked-files=no 2>&1)" ] && git merge-base --is-ancestor HEAD origin/main 2>/dev/null; then echo release; else echo unmerged; fi))
PIN_ARGS = $(foreach v,GOLANG_IMAGE DEBIAN_IMAGE DISTROLESS_IMAGE NUCLEI_VERSION NUCLEI_SRC_SHA256 NMAP_MIN_VERSION SCAN_PACK_VERSION OPENCANARY_VERSION SAMBA_MIN_VERSION,--build-arg $(v)=$($(v))) --build-arg VERSION=$(IMAGE_VERSION) --build-arg GO_CACHE=$(GO_CACHE)
PACK_DIR := deploy/containers/scan-base/pack
# Multi-arch images: `make images` builds sensor, scan-base and core for PLATFORMS as one manifest list per image.
PLATFORMS ?= linux/amd64,linux/arm64
# The index sequence floor compiled into the binaries that link internal/release: vedette-host, and core (for the signed
# mitigation packs; a test keeps the list exact). A plain decimal: it is the -X value of internal/release.MinSequenceText. With
# RELEASE_PREV_INDEX (the published index, a directory) it is that index's sequence, read and verified by `release min-sequence`; without
# it, 0 (development, the first release). host-deb of a real version refuses to default it (below): give RELEASE_PREV_INDEX, or
# MIN_SEQUENCE=0 for the very first release.
ifndef MIN_SEQUENCE
ifneq ($(RELEASE_PREV_INDEX),)
MIN_SEQUENCE := $(shell go run ./scripts/release min-sequence -prev-index '$(RELEASE_PREV_INDEX)' $(if $(RELEASE_KEYS),-keys-dir '$(RELEASE_KEYS)'))
else
MIN_SEQUENCE := 0
endif
endif
RELEASE_PKG := github.com/knt048/vedette/internal/release

# Build and check on Linux or macOS only (the product runs on Linux; tests use Unix syscalls). On Windows use WSL2.
ifeq ($(OS),Windows_NT)
$(error Vedette builds and checks run on Linux or macOS only. On Windows, run make inside WSL2 (Ubuntu), from the WSL file system, not /mnt/c)
endif

help:
	@echo "make dev           run the UI with sample data at http://localhost:5173"
	@echo "make dev-api      real Go backend + UI; REAL=core,inventory picks the real modules, the rest are mocks"
	@echo "make demo-build    the public read-only demo: the UI on its sample data as static files in web/dist-demo, served below DEMO_BASE (default /vedette/); demo-preview serves it at http://localhost:4173/vedette/"
	@echo "make cookbook-shots regenerate the cookbook screenshots in docs/cookbook/images from the sample data (ONLY=03 for one recipe)"
	@echo "make check-fast    optional: build, vet, lint of new lines, tests (no -race) of the changed packages, tsc/lint/vitest --changed"
	@echo "make check         check what changed against origin/main, with -race and dependent packages (optional; reproduces a red CI)"
	@echo "make verify        web + Go: type check, lint, tests, contract drift check, build (then clean up)"
	@echo "make verify-web    UI only"
	@echo "make verify-go     Go only: build, vet, generate-check, test -race (including contract), golangci-lint, govulncheck"
	@echo "make verify-go-static / test-go-shard SHARD=n / test-go-release   the parts of verify-go that CI runs in parallel"
	@echo "make generate      regenerate Go code: sqlc (core/store/coredb) + ogen (core/api), commit the result"
	@echo "make schema        rewrite docs/SCHEMA.sql: the schema of every module as a fresh install"
	@echo "make contract      go test ./modules/... -run Contract"
	@echo "make e2e           end-to-end tests with Playwright (Chromium)"
	@echo "make e2e-real      the real backend (release GUI inside core) + Playwright, web/e2e-real/; SPECS=..., E2E_WORKERS=n, HOLD=1; heavy, not in CI or check"
	@echo "make audit         scan dependencies for vulnerabilities: govulncheck + pnpm audit (at the start of each work session)"
	@echo "make recog        rebuild content/recog from the pinned commit of rapid7/recog (needs network access to raw.githubusercontent.com)"
	@echo "make recog-pen    compare IANA's enterprise numbers with the committed snapshot (prints the difference; PEN=write replaces it)"
	@echo "make oui          rebuild content/oui/oui.tsv.gz from runZero mac-tracker (needs network access to raw.githubusercontent.com)"
	@echo "make model-aliases rebuild content/catalog/model-aliases.json from NVD's CPE dictionary (needs network access to nvd.nist.gov)"
	@echo "make fixtures      pull real KEV/EPSS data for the hot board"
	@echo "make dev-sensors   core + sensor (pcap replay) + scan (fake nmap, fake nuclei) with docker compose, profile dev"
	@echo "make dev-sensors-smoke   the same, checks that a device appears via the API within a bound, then tears down"
	@echo "make container-only-smoke   the container-only install on Docker and Podman (builds images, checks ports/key/uid/caps, tears down); opt-in, slow, not in check or CI"
	@echo "make webui-dist    build the web release and copy it to internal/webui/dist (embedded by -tags webui; core-image runs it)"
	@echo "make sensor-image scan-base-image scan-image core-image  build the container images (CONTAINER=podman|docker); images-check builds and checks them by effect"
	@echo "make honeypot-image  build the honeypot image (OpenCanary + Samba); make honeypot-check builds it and checks it by effect (opt-in)"
	@echo "make images       build sensor, scan-base, core and honeypot for PLATFORMS=linux/amd64,linux/arm64 as one manifest list each, without CPU emulation; PLATFORMS=linux/amd64 needs no binfmt; no push"
	@echo "make sbom        CycloneDX SBOM (trivy) of each local image per platform and of the source, into dist/sbom/; RELEASE=1 keeps it; trivy's database cache: TRIVY_CACHE_DIR=~/.cache/vedette-trivy"
	@echo "make vuln-scan    trivy on the local images and the source: fails on a fixable HIGH/CRITICAL; exceptions only in .trivyignore.yaml with reason and date"
	@echo "make vuln-preflight    the first step of a release, before make images: the same gate on the Debian base with its pinned updates and on the source, in about a minute"
	@echo "make notices-check  THIRD_PARTY_NOTICES.md against the Go modules linked into the binaries and the web production dependencies; no GPL/AGPL"
	@echo "make release-gates VERSION=<v> RELEASE_PREV_INDEX=<prev>   step 3 of the release job, after make images and both host-deb: vuln-scan + sbom (kept in dist/sbom, dist/vuln), notices-check, check-binaries -release inside each .deb, the version label of every image platform and core's floor label, each .deb rebuilt with the floor and compared byte for byte; then dist/release/gates.json, the record release-push, release-in and release-manifest refuse to differ from; MIN_SEQUENCE=0 instead of RELEASE_PREV_INDEX for the very first release only"
	@echo "make install-artifacts [FAST=1] [TEST_VERSION=0.0.1-test.1]   the TEST release for install.sh --test-artifacts into dist/install (.deb, images, documents signed with throwaway keys); install-check runs install.sh end to end in systemd containers (opt-in)"
	@echo "make release-cosign-plan / release-manifest / release-refresh / release-sign / release-verify   the release builder, offline, on the maintainer's machine: print the cosign commands, build release-manifest.json + index.json (refuses migrations that remove, edit or insert below a migration of any earlier release tag of the same schema epoch; refuses rollback.safe=true, or a min_upgrade_from other than its own version, for a release that starts a new schema epoch, and rollback.safe=true unless rollback.min_version is set and every migration since that release, read from git, is add-only); release-refresh = the weekly index refresh without a manifest (RELEASE_PREV_INDEX = the published index); RELEASE_ADVISORY=<file.json> adds an advisory every box shows on its Updates page; sign with the pinned minisign (keys from MINISIGN_KEY / COSIGN_KEY, never argv secrets), verify with the box's verifier; output dist/release, removed after a successful verify unless RELEASE=1; see scripts/release"
	@echo "make release-container-assets   after release-manifest: the container-only files (compose.yaml, compose.sensors.yaml, compose.syslog.yaml, vedette.env with the three image digests) read from git at the tag into dist/release; release-sign signs them, release-verify requires them when install_modes lists container"
	@echo "make release-push VERSION=<v> / release-in RELEASE_CHANNEL=stable RELEASE_ROLLBACK_SAFE=false / release-publish [PUBLISH=1]   the release job's network steps: images by digest to ghcr (images.json), release.in.json, then the gh release assets with the index last"
	@echo "make release-withdraw RELEASE_PREV_INDEX=<live index> WITHDRAW_RELEASE=<v> WITHDRAW_MANIFEST=<its release-manifest.json> WITHDRAW_REASON=<line> [CHANNEL_MANIFEST=<earlier manifest> | HOLD_CHANNEL=stable]   an index that withdraws a published release or image digest; then release-sign, release-verify, release-publish (docs/RUNBOOK.md 9.1)"
	@echo "make release-deb-name VERSION=<v> / release-bake-install   part A of the release job: SemVer names of prerelease .deb before release-in; install.sh with its three lines baked and signed (MINISIGN_KEY) into dist/release"
	@echo "make release-packs PACKS_VERSION=<n.n.n>   sign the confirmed mitigation packs of content/mitigation/packs with the release minisign key before the core image is built (MINISIGN_KEY, maintainer machine)"
	@echo "make release-interop   the builder and the box's verifier against the real pinned minisign (downloads it into ~/.cache/vedette-minisign, checks deploy/tools.env)"
	@echo "release preflight: release-manifest refuses a -test. version and, with RELEASE_PREV_INDEX, an index sequence not above MIN_SEQUENCE (host-deb takes it from that index); host-deb of a real version needs RELEASE_PREV_INDEX (or MIN_SEQUENCE=0 for the first release), refuses -overlay/-tags in GOFLAGS and a dirty tree, and checks the built vedette-host (go run ./scripts/release check-binaries -release BINARY: no -tags releasetestkeys, the production key bytes inside) and sets file times from SOURCE_DATE_EPOCH (commit time)"
	@echo "make host-deb VERSION=x.y.z [ARCH=amd64|arm64]   build dist/vedette-host_<version>_<arch>.deb with nfpm; host-deb-check installs it in systemd containers (opt-in, pulls images)"
	@echo "make reaper-install install the cleaner for orphaned test/dev processes (every 10 minutes)"
	@echo "make clean         remove build output and test reports"

dev:
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web dev

# The public demo (web/src/demo): the interface on its sample data as static files with no backend, read-only, for GitHub Pages
# (.github/workflows/demo.yml). DEMO_BASE is the path it is served below: /<repository>/ on Pages.
DEMO_BASE ?= /vedette/
# The release the demo shows as running: the newest release tag the built commit carries (the workflow fetches the tags).
DEMO_VERSION ?= $(shell git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null | sed 's/^v//')
demo-build:
	pnpm --dir web install --frozen-lockfile
	VITE_DEMO=on VITE_API_MOCK=on VITE_DEMO_VERSION='$(DEMO_VERSION)' pnpm --dir web exec vite build --base '$(DEMO_BASE)' --outDir dist-demo --emptyOutDir

demo-preview: demo-build
	pnpm --dir web exec vite preview --base '$(DEMO_BASE)' --outDir dist-demo --strictPort

# The cookbook's screenshots (docs/cookbook/images), regenerated from the sample data; ONLY=03 limits it to one recipe.
cookbook-shots:
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web cookbook-shots $(ONLY)

# The real Go backend for the modules in REAL (core by default), mocks for the rest; Ctrl-C stops both.
dev-api:
	scripts/dev/dev-api.sh

# PR gate: only what changed; when a shared file changes it switches to the full verify by itself.
check:
	NOCHECKPTR='$(NOCHECKPTR)' scripts/check.sh

# Optional (not required before pushing): changed packages, no -race, no dependent
# packages, no Playwright. CI is the merge gate.
check-fast:
	scripts/check-fast.sh

verify: verify-web verify-go

# CI web-verify on a pull request: verify-web without the build. VITEST_BASE=<ref> runs only the tests a change since
# that ref reaches (vitest --changed; a change to package.json or the Vite/Vitest config reruns them all); empty runs every test
# (CI leaves it empty when a file outside web/ that the web tests read changed). main's push run and the daily run use verify-web.
verify-web-pr: node-version-check
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web exec tsc -b
	pnpm --dir web lint
	if [ -n "$(VITEST_BASE)" ]; then pnpm --dir web exec vitest run --changed "$(VITEST_BASE)" --passWithNoTests; else pnpm --dir web test; fi
	$(MAKE) openapi-check
	$(MAKE) clean

verify-web: node-version-check
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web exec tsc -b
	pnpm --dir web lint
	pnpm --dir web test
	$(MAKE) openapi-check
	pnpm --dir web build
	$(MAKE) web-release
	$(MAKE) clean

# CI outside pull requests runs verify-web in parallel jobs: verify-web-static (job web-verify) is everything but the unit tests,
# test-web-shard (job web-test) one of SHARDS parts of them (vitest --shard), so the queue's web run takes about a quarter as long.
verify-web-static: node-version-check
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web exec tsc -b
	pnpm --dir web lint
	$(MAKE) openapi-check
	pnpm --dir web build
	$(MAKE) web-release
	$(MAKE) clean

test-web-shard: node-version-check
	@case "$(SHARD)/$(SHARDS)" in [1-9]/[1-9]) ;; *) echo "test-web-shard: set SHARD and SHARDS (1-9), e.g. SHARD=1 SHARDS=4"; exit 2;; esac
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web exec vitest run --shard=$(SHARD)/$(SHARDS)

verify-go: verify-go-static
	$(MAKE) lint-go test-go vuln
	$(MAKE) clean

# CI job "go-static": everything in verify-go except golangci-lint (job go-lint), the tests and govulncheck. No
# `make contract`: go-test runs every TestContract… already (on a pull request those of the packages it reaches;
# every one on main and daily); `make contract` stays for check.
verify-go-static:
	go build ./...
	go vet ./...
	$(MAKE) generate-check test-go-shards-check
	$(MAKE) notices-check NOTICES_WEB_LICENSES=0
	bash scripts/dev/orphan-reaper-test.sh
	bash scripts/dev/lab-vm-test.sh

# All generated code is committed: sqlc queries (DATA_MODEL §6) + the ogen server. Do not edit by hand.
generate: generate-sql generate-api

# docs/SCHEMA.sql: the schema of every module as a fresh install makes it (a test fails when it is stale).
schema:
	VEDETTE_WRITE_SCHEMA=1 go test ./cmd/vedette -run '^TestSchemaFileIsCurrent$$' -count=1

generate-sql:
	$(GO_TOOL) sqlc generate

# Regenerate and compare with the committed copy: any difference (or a generated file git does not track) = red.
GENERATED := core/store/coredb core/api api/route-modules.json
generate-check: generate
	git diff --exit-code -- $(GENERATED)
	@test -z "$$(git status --porcelain -- $(GENERATED))" || { git status --porcelain -- $(GENERATED); echo "generate-check: untracked generated files"; exit 1; }

# The node-version in web/.npmrc must equal devEngines.runtime.version: a standalone pnpm checks the engine against
# its own embedded Node and skips the native bindings of oxlint/rolldown (issue #21).
node-version-check:
	@want=$$(sed -n '/"devEngines"/,/}/s/.*"version": *"\([0-9.]*\)".*/\1/p' web/package.json); \
	have=$$(sed -n 's/^node-version=//p' web/.npmrc); \
	test -n "$$want" && test "$$want" = "$$have" || { echo "web/.npmrc node-version=$$have, devEngines.runtime.version=$$want: make them equal"; exit 1; }

# api/openapi.json must be exactly what contract.ts generates.
openapi-check:
	pnpm --dir web openapi
	git diff --exit-code -- api/openapi.json

test:
	pnpm --dir web test

# Every go test with -race passes $(NOCHECKPTR). -race implies -d=checkptr for every package it builds (cmd/compile), and the
# SQLite driver (modernc.org/sqlite, libc) is C translated to Go: it computes pointers everywhere and checkptr checks each one,
# 9-15 % of the race CPU profile of the heaviest packages. Off for modernc.org/... alone, a sample of cmd/vedette's tests took
# 33-60 % less CPU. Vedette's own code and every other module keep checkptr. A later -gcflags for the same packages (for example
# -gcflags=all=...) replaces this one: go applies the last pattern that matches a package.
NOCHECKPTR = -gcflags=modernc.org/...=-d=checkptr=0

# test-go also runs internal/release, and the host's pull and embedded-keys tests (real minisign and cosign vectors, end to end), with the throwaway release keys (-tags releasetestkeys, keys_testonly.go); production never passes that tag
test-go:
	go test -race $(NOCHECKPTR) ./...
	$(MAKE) test-go-release

test-go-release:
	go test -race $(NOCHECKPTR) -tags releasetestkeys ./internal/release/...
	go test -race $(NOCHECKPTR) -tags releasetestkeys -run 'Pull|Embedded|CommittedVectors' ./modules/host/

# CI: the same `go test -race ./...` in SHARDS parallel jobs (DAILY_SHARDS in the daily run, set by its go-test matrix).
# `make test-go-shard SHARD=2` runs the second.
# RACE= drops the race detector: every go-test but the daily run's does, so main's test cache serves pull requests.
# CHANGED_BASE=<ref> (pull requests) keeps only the shard's packages that the change since <ref> reaches: the packages
# holding a changed file and their direct importers (scripts/ci Affected); a changed Go-side path outside every package runs all.
# scripts/ci splits `go list ./...` by the measured test time of scripts/ci/testtime.tsv; every package lands in
# exactly one shard. The shard's packages may come from go test's cache, except those whose tests read files through a child
# process (go build, go list), which the cache cannot see: they always run (`ci shard I N uncached`). GOTESTFLAGS adds go
# test flags (CI's daily run: -count=2 -shuffle=on and a longer -timeout, uncached).
# -timeout 18m (the job allows 20 m) is a stopgap: modules/response alone passes go test's default 10 m under -race on CI and turned
# main red (2026-11-12). The real fix is fast response tests (branch fix/storetest-sync-off, target < 120 s); then lower it.
# SKIPTESTS=1 (the default) skips the tests of scripts/ci/skip-tests.txt (slow ones, quarantined flaky ones); the daily
# schedule sets SKIPTESTS= and runs them all. -skip is a cacheable flag, so main's test cache still serves pull requests.
SHARDS ?= 4
DAILY_SHARDS = 8
RACE ?= -race
SKIPTESTS ?= 1
CHANGED_BASE ?=
test-go-shard:
	@test -n "$(SHARD)" || { echo "usage: make test-go-shard SHARD=1 (of $(SHARDS))"; exit 2; }
	@export CI_CHANGED_BASE="$(CHANGED_BASE)"; \
	c=$$(go run ./scripts/ci shard $(SHARD) $(SHARDS) cached) && u=$$(go run ./scripts/ci shard $(SHARD) $(SHARDS) uncached) && h=$$(go run ./scripts/ci shard $(SHARD) $(SHARDS) heavy) && hs=$$(go run ./scripts/ci splits skip) || exit 1; \
	skip='^$$'; if [ -n "$(SKIPTESTS)" ]; then skip=$$(go run ./scripts/ci skip) || exit 1; skip=$${skip:-^$$}; fi; \
	skipall="($$skip)|$$hs"; \
	s=0; if [ -n "$$c" ]; then go test $(RACE) $(if $(RACE),$(NOCHECKPTR)) -timeout 18m -skip "$$skipall" $(GOTESTFLAGS) $$c || s=1; fi; \
	if [ -n "$$u" ]; then go test $(RACE) $(if $(RACE),$(NOCHECKPTR)) -count=1 -timeout 18m -skip "$$skipall" $(GOTESTFLAGS) $$u || s=1; fi; \
	for hp in $$h; do case "$$hp" in Test*) ;; *) pkg="$$hp"; continue;; esac; \
		go test $(RACE) $(if $(RACE),$(NOCHECKPTR)) -timeout 18m -skip "$$skip" -run "^$$hp$$" $(GOTESTFLAGS) "$$pkg" || s=1; done; exit $$s

# SPLIT TESTS (scripts/ci splitTests): a test that weighs as much as the rest of its package runs in a shard of its own (`go test PKG
# -run ^TEST$`, the heavy lines of `ci shard I N heavy`: package and test, whitespace apart); the package's run skips it.
# The shards together must be exactly `go list ./...` (no package lost, none twice), split in SHARDS and in DAILY_SHARDS.
test-go-shards-check:
	@want=$$(go list ./... | sort) && for n in $$(echo $(SHARDS) $(DAILY_SHARDS) | tr ' ' '\n' | sort -u); do \
		got=$$(for i in $$(seq 1 $$n); do go run ./scripts/ci shard $$i $$n; done | sort) && \
		test "$$want" = "$$got" && echo "test-go-shards-check: $$n shards cover $$(echo "$$want" | wc -l | tr -d ' ') packages exactly" || { echo "test-go-shards-check: $$n shards differ from go list ./..."; exit 1; }; \
		want2=$$(go run ./scripts/ci splits | tr '\t' ' ' | sort) && got2=$$(for i in $$(seq 1 $$n); do go run ./scripts/ci shard $$i $$n heavy; done | tr '\t' ' ' | sort) && \
		test "$$want2" = "$$got2" || { echo "test-go-shards-check: $$n shards do not run each split test exactly once"; exit 1; }; \
	done

# CI change detection: prints go/web/vuln/audit switches (to $$GITHUB_OUTPUT when set) from GITHUB_EVENT_NAME and git diff HEAD^1..HEAD.
ci-changes:
	go run ./scripts/ci changes

# CI only (pull requests and the merge queue, full history): refuses a change that puts files back to their content before a main
# commit of the last 7 days (scripts/ci/revertguard.go). Locally, after `git merge origin/main`: go run ./scripts/ci revert-guard origin/main
ci-revert-guard:
	go run ./scripts/ci revert-guard

# The daily run's report, CI only (GH_TOKEN, GH_REPO): every go-test job's log of this run becomes the failed tests by package (a
# package killed by its -timeout as a timeout, with the tests then running), then every package over half of DAILY_TEST_TIMEOUT
# and every go-test job over half of DAILY_JOB_TIMEOUT, so one is seen before it is killed. The schedule adds the report to the
# one open issue labelled flaky (or a new one); a green run with nothing over half reports nothing; a manual daily run writes it
# to the job summary only. Both limits follow ci.yml's go-test job (its daily -timeout and timeout-minutes). Job logs are fetched
# with curl: they contain terminal escape sequences, which recent gh versions refuse to print.
DAILY_TEST_TIMEOUT = 40m
DAILY_JOB_TIMEOUT = 50m
ci-flaky:
	@test -n "$$GITHUB_RUN_ID" && test -n "$$GH_REPO" && test -n "$$GO_TEST_RESULT" || { echo "ci-flaky runs in CI (GITHUB_RUN_ID, GH_REPO, GH_TOKEN, GO_TEST_RESULT)"; exit 2; }
	@url="$$GITHUB_SERVER_URL/$$GH_REPO/actions/runs/$$GITHUB_RUN_ID"; \
	gh api "repos/$$GH_REPO/actions/runs/$$GITHUB_RUN_ID/jobs?per_page=100" > jobs.tsv \
		--jq '.jobs[] | select(.conclusion != "skipped" and (.name | startswith("go-test"))) | [.id, .name, .conclusion, .started_at, .completed_at] | @tsv' || exit 1; \
	: > logs.txt; for j in $$(cut -f1 jobs.tsv); do curl -fsSL -H "Authorization: Bearer $$GH_TOKEN" -H "Accept: application/vnd.github+json" \
		"$${GITHUB_API_URL:-https://api.github.com}/repos/$$GH_REPO/actions/jobs/$$j/logs" >> logs.txt || exit 1; done; \
	go run ./scripts/ci flaky "$$url" "$$GO_TEST_RESULT" $(DAILY_TEST_TIMEOUT) $(DAILY_JOB_TIMEOUT) jobs.tsv < logs.txt > flaky.md || exit 1; rm -f logs.txt jobs.tsv; \
	if [ ! -s flaky.md ]; then echo "ci-flaky: no failed test, nothing over half of its time limit"; rm -f flaky.md; exit 0; fi; \
	if [ "$$GITHUB_EVENT_NAME" != schedule ]; then cat flaky.md >> "$$GITHUB_STEP_SUMMARY"; s=$$?; rm -f flaky.md; exit $$s; fi; \
	gh label create flaky --color d93f0b --description "A test failed in the daily -count=2 -shuffle=on run" --force >/dev/null || exit 1; \
	n=$$(gh issue list --label flaky --state open --json number --jq '.[0].number') || exit 1; \
	if [ -n "$$n" ]; then gh issue comment "$$n" --body-file flaky.md; else gh issue create --title "Flaky tests (daily -count=2 -shuffle=on run)" --label flaky --body-file flaky.md; fi; \
	s=$$?; rm -f flaky.md; exit $$s

# Every INV/POST in modules/<id>/CONTRACT.md has a TestContract... (docs/MODULE_CONTRACTS.md).
# With no Go module yet, skip instead of failing with "matched no packages".
contract:
	@if [ -n "$$(go list ./modules/... 2>/dev/null)" ]; then go test ./modules/... -run Contract; else echo "contract: no Go modules yet"; fi

build:
	pnpm --dir web build

# Release SPA: VITE_API_MOCK=off build, then fail if any mock layer is in web/dist.
# web/dist is left in place for the core embed; `make clean` removes it (build-artifacts rule).
web-release:
	pnpm --dir web install --frozen-lockfile
	VITE_API_MOCK=off pnpm --dir web build
	pnpm --dir web exec node scripts/check-release.mjs dist

lint:
	pnpm --dir web lint

# Every package but the generated API server (core/api/oas, about a million lines of ogen output): golangci-lint reports nothing in
# generated files, yet analysing it was half of a cold run on the CI runner (490 s with it, 223 s without, the same issues), and
# every API change makes it cold. The packages that import it are linted as before.
lint-go:
	$(GO_TOOL) golangci-lint run $$(go list ./... | grep -v '/core/api/oas$$' | sed 's|^github.com/knt048/vedette|.|')

vuln:
	$(GO_TOOL) govulncheck ./...

# Dependency vulnerability scan: at the start of each work session (CI also scans daily on main).
audit: vuln
	pnpm --dir web audit --prod

e2e:
	pnpm --dir web e2e

# Real-backend end-to-end: builds the release GUI and the box, runs web/e2e-real/ on desktop. The script removes its build
# output on every exit path; the traces of a failed run stay in web/test-results/real until `make clean`.
e2e-real:
	bash scripts/dev/e2e-real.sh

fixtures:
	pnpm --dir web fixtures

# Brand rasters (issue #826): app icons, favicon.ico and the social preview, rendered from the SVGs by the pinned Playwright Chromium.
# The output is committed. PREVIEW=1 also writes the review pictures in docs/brand/preview/.
brand:
	pnpm --dir web exec node ../scripts/brand/render.mjs $(if $(PREVIEW),--preview)

# OUI to vendor table: fetch runZero mac-tracker's macs.json (MIT, built from 5 IEEE CSV files) at the pinned commit, check the SHA-256, keep the newest organisation for each /24 /28 /36 prefix, write a compressed file in a fixed order. The result is committed; the product downloads nothing at run time.
oui:
	go run ./scripts/oui

model-aliases:
	go run ./scripts/modelaliases

recog:
	go run ./scripts/recog

recog-pen:
	go run ./scripts/recog -pen $(or $(PEN),check)

clean:
	rm -rf bin .dev/bin dist coverage.out web/dist web/dist-demo internal/webui/dist internal/webui/licenses web/playwright-report web/test-results web/node_modules/.tmp web/node_modules/.vite $(PACK_DIR)

# Go server code generated from api/openapi.json (and api/route-modules.json from core/server ModuleOf): normalise into a temp directory, run ogen, write the role table.
# The normalised copy is not committed. Do not edit core/api/oas and core/api/routes/routes_gen.go by hand.
generate-api:
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	go run ./core/api/apigen -in api/openapi.json -spec "$$tmp/openapi.json" -routes core/api/routes/routes_gen.go && \
	go tool ogen --config core/api/ogen.yml --target core/api/oas --package oas --clean "$$tmp/openapi.json"
	go run ./core/server/routemodulesgen -out api/route-modules.json
	@go test ./core/server -run '^(TestModuleOfMatchesTheContracts|TestRouteModulesFixture)$$' >/dev/null || { go test ./core/server -run '^(TestModuleOfMatchesTheContracts|TestRouteModulesFixture)$$' | grep -v '^\(FAIL\|---\)' | head -20; echo "generate-api: a route has no owning module in core/server/modules_test.go (contractRoutes) or its module differs from ModuleOf; read the module's CONTRACT.md and fix the list"; exit 1; }

.PHONY: reaper-install reaper-uninstall
# Stop orphaned test/dev processes that overload the machine, every 10 minutes (launchd/systemd user).
reaper-install:
	scripts/dev/reaper-install.sh

reaper-uninstall:
	scripts/dev/reaper-install.sh --uninstall

# Container images (DEPLOYMENT.md 2.2, 2.4). Build context is the repository root (.dockerignore keeps it small).
sensor-image:
	$(CONTAINER) build -f deploy/containers/sensor/Containerfile $(PIN_ARGS) -t localhost/vedette-sensor:$(IMAGE_TAG) .

# The core image embeds the interface: build it on this machine (Node is pinned by devEngines), copy it where `-tags webui` embeds it from.
# The licenses of its npm packages go to internal/webui/licenses/ (outside dist, so they are not embedded in the binary; the core image copies them).
webui-dist: web-release
	rm -rf internal/webui/dist
	mkdir -p internal/webui/dist
	cp -R web/dist/. internal/webui/dist/
	rm -rf internal/webui/licenses
	go run ./scripts/weblicenses -web web -out internal/webui/licenses/web-third-party-licenses.txt

# Real-browser CSP check of the embedded interface; heavy (Chromium), not part of check/verify.
webui-csp-check: webui-dist
	bash scripts/dev/webui-csp-check.sh || { $(MAKE) clean; exit 1; }
	$(MAKE) clean

# The generated web/dist and internal/webui/dist are removed on every exit path (build-artifacts rule), a failed build included.
core-image: webui-dist check-min-sequence
	$(CONTAINER) build -f deploy/containers/core/Containerfile $(PIN_ARGS) --build-arg MIN_SEQUENCE=$(MIN_SEQUENCE) --build-arg TEST_KEYS_B64=$(TEST_KEYS_B64) -t localhost/vedette-core:$(IMAGE_TAG) . || { rm -rf web/dist internal/webui/dist internal/webui/licenses; exit 1; }
	rm -rf web/dist internal/webui/dist internal/webui/licenses

# The safe template pack: pinned download of nuclei-templates, filter, index (scripts/scanpack). Rebuilt (the folder removed first) whenever pins.env or the builder changes.
scan-pack: $(PACK_DIR)/index.json
$(PACK_DIR)/index.json: deploy/containers/pins.env $(wildcard scripts/scanpack/*.go) scripts/scanpack/reviewed.tsv $(wildcard modules/scan/pack/*.go)
	rm -rf $(PACK_DIR)
	go run ./scripts/scanpack -src-version $(NUCLEI_TEMPLATES_VERSION) -src-sha256 $(NUCLEI_TEMPLATES_SHA256) -version $(SCAN_PACK_VERSION) -out $(PACK_DIR)
	# core plans jobs against the same index (scan S5): a committed copy, embedded by content/nucleipack; a test holds it to pins.env
	cp $(PACK_DIR)/index.json content/nucleipack/index.json
	# The KEV templates waiting for a reviewer; not shipped in the image
	mv $(PACK_DIR)/review-queue.md scripts/scanpack/kev-review-queue.md
	printf 'nuclei_templates_version: %s\nnuclei_templates_sha256: %s\nscan_pack_version: %s\n' '$(NUCLEI_TEMPLATES_VERSION)' '$(NUCLEI_TEMPLATES_SHA256)' '$(SCAN_PACK_VERSION)' > content/nucleipack/index.source

# Multi-arch: one manifest list per image, every platform of PLATFORMS in it, local only (the push is the release job's).
# The Go and download stages run on this machine ($BUILDPLATFORM) and the target stages only COPY, so arm64 needs no qemu/binfmt.
# podman: `podman build --platform a,b --manifest`; docker: buildx writes an OCI archive to dist/images/ (the classic image store holds no
# manifest list) and a single platform is loaded with --load. $(1) = image name, $(2) = Containerfile, $(3) = extra build arguments. An old list of the same tag is removed first (`manifest rm`; `rmi` of a list says "tag not known"), else the build is appended to it.
ifeq ($(CONTAINER),docker)
MULTI = { mkdir -p dist/images && docker buildx build --platform $(PLATFORMS) $(if $(findstring $(comma),$(PLATFORMS)),--output type=oci$(comma)dest=dist/images/vedette-$(1)-$(IMAGE_TAG).tar,--load -t localhost/vedette-$(1):$(IMAGE_TAG)) -f $(2) $(PIN_ARGS) $(3) .; }
else
# --format oci: the gates tie the podman image ID to trivy's ImageID, which is the same digest only for an OCI image (a Docker-format build, e.g. BUILDAH_FORMAT=docker, is converted on export).
MULTI = { $(CONTAINER) manifest rm localhost/vedette-$(1):$(IMAGE_TAG) >/dev/null 2>&1 || $(CONTAINER) rmi -f localhost/vedette-$(1):$(IMAGE_TAG) >/dev/null 2>&1 || true; $(CONTAINER) build --format oci --platform $(PLATFORMS) --manifest localhost/vedette-$(1):$(IMAGE_TAG) -f $(2) $(PIN_ARGS) $(3) .; }
endif
comma := ,
images: webui-dist scan-pack check-min-sequence
	$(call MULTI,sensor,deploy/containers/sensor/Containerfile) && $(call MULTI,scan-base,deploy/containers/scan-base/Containerfile) && $(call MULTI,core,deploy/containers/core/Containerfile,--build-arg MIN_SEQUENCE=$(MIN_SEQUENCE) --build-arg TEST_KEYS_B64=$(TEST_KEYS_B64)) && $(call MULTI,honeypot,deploy/containers/honeypot/Containerfile) || { rm -rf web/dist internal/webui/dist internal/webui/licenses; exit 1; }
	rm -rf web/dist internal/webui/dist internal/webui/licenses

# The honeypot image: OpenCanary + Samba. Needs the network at build time (apt, PyPI). Its effects are checked by `make honeypot-check`.
honeypot-image:
	$(CONTAINER) build -f deploy/containers/honeypot/Containerfile $(PIN_ARGS) -t localhost/vedette-honeypot:$(IMAGE_TAG) .

# Builds the honeypot image, runs it as the unit does (no new privileges, read-only root, no capability) and checks what a connection does
# (scripts/dev/honeypot-check.sh), then removes the image and the containers. Opt-in, like images-check.
honeypot-check:
	scripts/dev/honeypot-check.sh

# Does core's published syslog port (514 -> 5514, rootful podman) keep the real sender address for UDP and TCP, and survive a core restart?
# Opt-in, run as root from your own account: `sudo make syslog-ports-check`. While it runs it changes the host: a podman network and container (with
# netavark's nftables DNAT of <LAN address>:514), a netns vedette-slc-peer with a veth pair on 10.231.77.0/30, and net.ipv4.ip_forward is read and
# written back; the trap undoes all of it. Never netplan, NetworkManager, the LAN interface or other firewall rules. Needs 514 free (scripts/dev/syslog-ports-check.sh).
syslog-ports-check:
	scripts/dev/syslog-ports-check.sh

# The published scan base: sensor binary + nuclei + the pack. NO nmap.
scan-base-image: scan-pack
	$(CONTAINER) build -f deploy/containers/scan-base/Containerfile $(PIN_ARGS) -t localhost/vedette-scan-base:$(IMAGE_TAG) .

# What vedette-host builds on the box, here for development and the check of the effect: scan-base + the pinned nmap from the OS repository.
scan-image: scan-base-image
	$(CONTAINER) build -f deploy/containers/scan/Containerfile.onbox $(PIN_ARGS) --build-arg BASE_IMAGE=localhost/vedette-scan-base:$(IMAGE_TAG) -t localhost/vedette-scan-nmap:$(IMAGE_TAG) .

# The vedette-host package: a static binary (the version flag like the core image's) and nfpm. VERSION is SemVer without a v.
# The binary goes to dist/host-deb/<arch>/, the package to dist/ (both removed by `make clean`).
ARCH ?= amd64
DEB_OUT ?= dist
# The file time inside the .deb (nfpm reads SOURCE_DATE_EPOCH): the commit time, so two builds of one commit give the same bytes.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct)
# A real release is any VERSION that is not a test one (-test. anywhere, like install.sh, or a -test suffix): only that one gets the release preflight.
RELEASE_BUILD := $(if $(or $(findstring -test.,$(VERSION)),$(filter %-test,$(VERSION))),,1)
CHECK_MIN_SEQUENCE = @printf '%s' "$(MIN_SEQUENCE)" | grep -Eq '^(0|[1-9][0-9]{0,17})$$' || { echo "MIN_SEQUENCE must be a plain decimal number (0, or no leading zero, at most 18 digits), got '$(MIN_SEQUENCE)'" >&2; exit 1; }
check-min-sequence:
	$(CHECK_MIN_SEQUENCE)
host-deb: check-min-sequence
	@printf '%s' "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$' || { echo "host-deb: VERSION must be SemVer without v (VERSION=0.1.0), got '$(VERSION)'" >&2; exit 1; }
	@case "$(ARCH)" in amd64|arm64) ;; *) echo "host-deb: ARCH must be amd64 or arm64, got '$(ARCH)'" >&2; exit 1;; esac
	@printf '%s' "$(SOURCE_DATE_EPOCH)" | grep -Eq '^[0-9]{1,12}$$' || { echo "host-deb: SOURCE_DATE_EPOCH must be Unix seconds (default: the commit time of HEAD; is this a git checkout?), got '$(SOURCE_DATE_EPOCH)'" >&2; exit 1; }
ifneq ($(RELEASE_BUILD),)
	@$(if $(or $(RELEASE_PREV_INDEX),$(filter-out file,$(origin MIN_SEQUENCE))),:,echo "host-deb: a release ($(VERSION)) needs the sequence floor of the published index: pass RELEASE_PREV_INDEX=<published index dir>, or MIN_SEQUENCE=0 for the very first release only" >&2; exit 1)
	@case " $$GOFLAGS $$(go env GOFLAGS) " in *-overlay*|*-tags*) echo "host-deb: a release ($(VERSION)) is not built with -overlay or -tags in GOFLAGS (it could embed other keys); unset GOFLAGS" >&2; exit 1;; esac
endif
	mkdir -p $(DEB_OUT)/host-deb/$(ARCH)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) GOAMD64=v1 GOARM64=v8.0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION) -X $(RELEASE_PKG).MinSequenceText=$(MIN_SEQUENCE)" -o $(DEB_OUT)/host-deb/$(ARCH)/vedette-host ./cmd/vedette-host
	GOFLAGS= go run ./scripts/release check-binaries $(if $(RELEASE_BUILD),-release) $(DEB_OUT)/host-deb/$(ARCH)/vedette-host
	go run ./scripts/hostlicenses -goos linux -goarch $(ARCH) -out $(DEB_OUT)/host-deb/$(ARCH)/third-party-licenses
	SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) VERSION=$(VERSION) ARCH=$(ARCH) BINARY=$(DEB_OUT)/host-deb/$(ARCH)/vedette-host LICENSES=$(DEB_OUT)/host-deb/$(ARCH)/third-party-licenses $(GO_TOOL) nfpm pkg --packager deb --config deploy/deb/nfpm.yaml --target $(DEB_OUT)/

# Installs the package twice in a systemd container per target OS (Debian 13, Ubuntu 24.04, pinned by digest in deploy/deb/check-pins.env)
# and checks the effects (scripts/dev/host-deb-check.sh). Pulls images and runs apt in them: opt-in, not in `make check` or CI.
host-deb-check:
	scripts/dev/host-deb-check.sh

# Supply chain: the tool is trivy, the official image pinned by digest in deploy/tools.env, run with $(CONTAINER); its vulnerability
# database (1.7 GB) lands in $(TRIVY_CACHE_DIR), on disk, never /tmp (the maintainer's own download, not a product flow). They scan the local images of `make images` (every platform of
# PLATFORMS, tag IMAGE_TAG) and the source tree. RELEASE=1 keeps dist/sbom and dist/vuln for the release job; otherwise they are removed.
include deploy/tools.env
TRIVY_CACHE_DIR ?= $(HOME)/.cache/vedette-trivy
RELEASE ?=
SUPPLY_ENV = CONTAINER=$(CONTAINER) IMAGE_TAG=$(IMAGE_TAG) PLATFORMS=$(PLATFORMS) TRIVY_IMAGE=$(TRIVY_IMAGE) TRIVY_CACHE_DIR=$(TRIVY_CACHE_DIR) RELEASE=$(RELEASE)
sbom:
	$(SUPPLY_ENV) scripts/dev/supply-chain.sh sbom

# Fails on any HIGH or CRITICAL vulnerability that has a fix, in an image or in the source; the rest is reported. Exceptions: .trivyignore.yaml only,
# and an entry without a reason, or past its date (or too far ahead), fails first (scripts/trivyignore).
vuln-scan:
	go run ./scripts/trivyignore -file .trivyignore.yaml
	$(SUPPLY_ENV) scripts/dev/supply-chain.sh scan

# The first step of a release, before `make images`: a Debian fix published since the last release, or a vulnerable module in the source, fails
# here in about a minute instead of in release-gates after the whole build. It cannot see the packages apt and pip add to the honeypot;
# vuln-scan checks the finished images all the same.
.PHONY: vuln-preflight
vuln-preflight: IMAGE_TAG := preflight
vuln-preflight:
	go run ./scripts/trivyignore -file .trivyignore.yaml
	$(call MULTI,base,deploy/containers/scan-base/Containerfile,--target updated-base)
	$(SUPPLY_ENV) scripts/dev/supply-chain.sh preflight

# THIRD_PARTY_NOTICES.md against the Go modules linked into the shipped binaries and the web production dependencies (no network). With
# NOTICES_WEB_LICENSES=1 (default) it also asks pnpm for the licenses of the whole web production tree; verify-go-static turns that off (no pnpm in the go job).
NOTICES_WEB_LICENSES ?= 1
notices-check:
	go run ./scripts/noticescheck -notices THIRD_PARTY_NOTICES.md -cmd ./cmd/vedette -cmd ./cmd/vedette-host -cmd ./cmd/vedette-sensor -web web $(if $(filter 1,$(NOTICES_WEB_LICENSES)),-web-licenses)

# The release gates: after `make images IMAGE_TAG=<v>
# IMAGE_VERSION=<v>` and `make host-deb VERSION=<v> ARCH=amd64|arm64`, all with the same RELEASE_PREV_INDEX, from a full clone at the clean tag.
# In order, stopping at the first failure: VERSION and the tree (`release gates -preflight`: SemVer, no -test., HEAD = tag v<v>, clean);
# vuln-scan (the .trivyignore.yaml dates first) and sbom of the lists tagged <v>, kept in dist/vuln and dist/sbom (RELEASE=1, part C attests
# the SBOMs); notices-check; then `release gates`: check-binaries -release on the vedette-host inside both .deb, the version label of every
# platform of the four lists (and core's floor label), and each .deb built again with the floor of RELEASE_PREV_INDEX (MIN_SEQUENCE, the
# verified sequence of that index, checked again by `release gates` since make lets a MIN_SEQUENCE from the environment win; MIN_SEQUENCE=0
# for the very first release only) and compared byte for byte (the .deb is reproducible: build it and run this with GOFLAGS unset); and the
# files inside core and scan-base, read from each platform image without running it: core's /vedette holds the production keys and
# not the throwaway ones, scan-base's nuclei is built with exactly the pinned Go and modules, its pack is SCAN_PACK_VERSION, no nmap.
# Only when all of it passed does `release gates` write $(RELEASE_OUT)/gates.json (each .deb's sha256 and size, each image platform's
# config digest, which the trivy report in dist/vuln and the SBOM in dist/sbom must name too); the first line removes an earlier one, so
# a failing step leaves none. release-push, release-in and release-manifest refuse anything that differs from it.
.PHONY: release-gates
RELEASE_GATES_ARGS = -version '$(VERSION)' -min-sequence '$(MIN_SEQUENCE)' $(if $(RELEASE_PREV_INDEX),-prev-index '$(RELEASE_PREV_INDEX)') $(RELEASE_KEYS_ARG)
# The record goes first, before any check (the floor's included), so a run that stops anywhere leaves none.
release-gates:
	rm -f '$(RELEASE_OUT)/gates.json'
	$(CHECK_MIN_SEQUENCE)
	@test "$(CONTAINER)" = podman || { echo "release-gates: reads the podman manifest lists of make images; CONTAINER=$(CONTAINER) is not supported yet" >&2; exit 1; }
	@$(if $(or $(RELEASE_PREV_INDEX),$(filter-out file,$(origin MIN_SEQUENCE))),:,echo "release-gates: the release floor is the sequence of the published index: pass RELEASE_PREV_INDEX=<published index dir>, or MIN_SEQUENCE=0 for the very first release only" >&2; exit 1)
	@printf '%s' "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$' || { echo "release-gates: VERSION must be SemVer without v (VERSION=1.0.0), got '$(VERSION)'" >&2; exit 1; }
	$(RELEASE_GO) gates -preflight $(RELEASE_GATES_ARGS)
	$(MAKE) --no-print-directory vuln-scan IMAGE_TAG='$(VERSION)' RELEASE=1 MIN_SEQUENCE='$(MIN_SEQUENCE)'
	$(MAKE) --no-print-directory sbom IMAGE_TAG='$(VERSION)' RELEASE=1 MIN_SEQUENCE='$(MIN_SEQUENCE)'
	$(MAKE) --no-print-directory notices-check MIN_SEQUENCE='$(MIN_SEQUENCE)'
	GOFLAGS= $(RELEASE_GO) gates $(RELEASE_GATES_ARGS) -platforms '$(PLATFORMS)' -deb-dir '$(DEB_OUT)' -out '$(RELEASE_OUT)'

# Builds the images one at a time and checks each by effect (scripts/dev/images-check.sh), then removes them.
images-check:
	scripts/dev/images-check.sh

# core + sensor (replays a pcap) + scan (fake nmap, fake nuclei) with docker compose, profile dev. Ctrl-C stops it; the volumes stay until `make dev-sensors-down`.
dev-sensors: scan-pack
	docker compose --env-file deploy/containers/pins.env -f deploy/compose/compose.yaml --profile dev up --build

dev-sensors-down:
	docker compose --env-file deploy/containers/pins.env -f deploy/compose/compose.yaml --profile dev down --rmi local --volumes --remove-orphans

# Up, a device that only the sensor can have seen appears in the inventory within a bound, down (not in CI yet).
dev-sensors-smoke: scan-pack
	scripts/dev/sensors-smoke.sh

# The container-only install the way docs/INSTALL-CONTAINER.md tells a customer, on Docker and on Podman: builds the three images
# locally, checks by effect (ports, key owner and mode, uid and capabilities), tears down. Slow, opt-in, not in check or CI. Run it as
# `~/vedette-wt/heavy make container-only-smoke`; SMOKE_RUNTIMES="docker" or "podman" picks one. The scan pack folder is a build output: removed after.
.PHONY: container-only-smoke
container-only-smoke:
	scripts/dev/container-only-smoke.sh; rc=$$?; rm -rf $(PACK_DIR); exit $$rc

# ---- install.sh ----------------------------------------------------------------------------------------------
# install-artifacts: the TEST release for `install.sh --test-artifacts DIR`, signed with throwaway keys made on the spot (the real keys and
# images do not exist before). The folder dist/install is the product (copy it to the box); the work folder and the local images
# are removed unless RELEASE=1; `make clean` removes dist. FAST=1: core with a placeholder interface + sensor, for install-check.
# install-check: install.sh end to end in systemd containers (Ubuntu 24.04, 26.04, Debian 13), opt-in: pulls base images, runs apt in them.
.PHONY: install-artifacts install-check
TEST_VERSION ?= 0.0.1-test.1
FAST ?=
install-artifacts:
	VERSION=$(TEST_VERSION) ARCH=$(ARCH) FAST=$(FAST) RELEASE=$(RELEASE) scripts/dev/install-artifacts.sh

install-check:
	scripts/dev/install-check.sh
# ---- Release builder: offline, on the maintainer's machine, no key in the repo, nothing pushed, no tag. Block kept apart on purpose. ----
# Flow: the maintainer tags v<version> first (the manifest reads the migrations at that ref, even for
# rollback.safe=false; or pass RELEASE_REF; the images and the .deb are built only after the tag: release-gates rebuilds the .deb at the tag) ->
# build the images and push them by digest (release-push, then release-in writes release.in.json); build the .deb with `make host-deb VERSION=<version> RELEASE_PREV_INDEX=<published index dir>` (that
# index's sequence becomes the host's floor; MIN_SEQUENCE=0 only for the very first release) -> write release.in.json (leave released_at empty: the builder fills it, and a time more than 10 minutes
# from the clock is refused; "install_modes": ["appliance", "container"]) -> release-cosign-plan (prints the cosign commands; run them) -> release-manifest
# (release-manifest.json + index.json, unsigned) -> release-container-assets (the four container-only files) -> release-sign (active key; again with RELEASE_SLOT=backup for the offline key, indexes only; RELEASE_SLOT=rescue after a leak of the active key, docs/RELEASE_KEYS.md) ->
# release-verify (the box's verifier over the output, with the keys of RELEASE_KEYS or, when unset, the ones compiled into the build).
#   RELEASE_IN     release description (default release.in.json)
#   RELEASE_PREV_INDEX  directory of the published index.json and .minisig (omit for the first release); the sequence, revocations and
#                  channels carry on from it. It is not the rollback baseline: that is rollback.min_version of release.in.json, and
#                  rollback.safe=true requires it (the rollback guard compares the migrations of git tag v<min_version> with the release's).
#                  The history guard reads every earlier release tag v<SemVer> (fetch the tags first): within one schema epoch
#                  (core/store/SCHEMA_EPOCH) no migration of an earlier release is removed or edited, whatever rollback.safe says
#   RELEASE_REF / RELEASE_BASELINE_REF  git refs of the release (default v<version>) and of the baseline (default v<min_version>); the
#                  migrations are read from git, and a modified or untracked migration file refuses the build
#   release-refresh  the weekly index refresh: no manifest; builds a new index from RELEASE_PREV_INDEX into dist/release (use a clean
#                  dist), then run release-sign and release-verify on it
#   RELEASE_ADVISORY  space-separated paths of JSON files, one new advisory each ({id, severity, title, affects, fixed_in, url}), for the
#                  index of release-manifest or release-refresh; every box shows it on its Updates page, "affected" below fixed_in, and
#                  later indexes carry it over. A release that starts a new schema epoch (min_upgrade_from = its own version) needs one
#                  for the boxes of the earlier epoch: they must install it fresh
#   RELEASE_KEYS   directory with minisign.pub, minisign-backup.pub, cosign.pub
#   COSIGN_KEY / MINISIGN_KEY  paths of the private key files (outside the repo, mode 600); passphrases are never arguments:
#                  cosign reads COSIGN_PASSWORD from your shell, minisign asks on the terminal (PASSPHRASE_STDIN=1 reads one line of stdin)
#   MINISIGN_BIN   a minisign you trust (default: the pinned one, fetched by scripts/release/minisign.sh)
.PHONY: release-cosign-plan release-manifest release-container-assets release-refresh release-sign release-verify release-interop release-packs
RELEASE_OUT := dist/release
RELEASE_IN ?= release.in.json
RELEASE_PREV_INDEX ?=
RELEASE_REF ?=
RELEASE_BASELINE_REF ?=
RELEASE_KEYS ?=
RELEASE_SLOT ?= active
RELEASE_GO = go run ./scripts/release
RELEASE_KEYS_ARG = $(if $(RELEASE_KEYS),-keys-dir $(RELEASE_KEYS))
RELEASE_ADVISORY ?=
RELEASE_ADVISORY_ARGS = $(foreach a,$(RELEASE_ADVISORY),-advisory $(a))

# One cosign sign per image (index digest of RELEASE_IN, the files release-manifest reads), then one
# cosign attest --type cyclonedx per platform SBOM of `make sbom RELEASE=1 IMAGE_TAG=<version>` onto that platform's digest in images.json
# (each SBOM's trivy ImageID must be the config digest images.json records for that platform: the image that was pushed). Printed with
# the pinned cosign (COSIGN_BIN: an absolute path), never run; the first line is `cd` to the repo. The sign and attest lines upload to ghcr with
# podman's ghcr login: run the plan as `scripts/release/cosign-auth.sh sh -eu <plan>` (cosign reads only the Docker config when one exists).
release-cosign-plan:
	@test -n "$$COSIGN_KEY" || { echo "release-cosign-plan: set COSIGN_KEY to the path of the cosign private key" >&2; exit 1; }
	@$(RELEASE_GO) cosign-plan -in $(RELEASE_IN) -images $(RELEASE_OUT)/images.json -sbom dist/sbom -key "$$COSIGN_KEY" -out $(RELEASE_OUT)/cosign -cosign "$${COSIGN_BIN:-$$(scripts/release/cosign.sh)}"

release-manifest: check-min-sequence
	$(RELEASE_GO) manifest -in $(RELEASE_IN) -cosign-dir $(RELEASE_OUT)/cosign -out $(RELEASE_OUT) -gates $(RELEASE_OUT)/gates.json $(if $(RELEASE_PREV_INDEX),-prev-index $(RELEASE_PREV_INDEX)) $(if $(RELEASE_REF),-ref $(RELEASE_REF)) $(if $(RELEASE_BASELINE_REF),-baseline-ref $(RELEASE_BASELINE_REF)) $(RELEASE_KEYS_ARG)
	$(RELEASE_GO) index -out $(RELEASE_OUT) -manifest $(RELEASE_OUT)/release-manifest.json $(if $(RELEASE_PREV_INDEX),-prev-index $(RELEASE_PREV_INDEX) -min-sequence $(MIN_SEQUENCE)) $(RELEASE_ADVISORY_ARGS) $(RELEASE_KEYS_ARG)

# Read from git at the release tag (RELEASE_REF, default v<version>), like the migrations of release-manifest.
release-container-assets:
	$(RELEASE_GO) container-assets -in $(RELEASE_IN) -out $(RELEASE_OUT) $(if $(RELEASE_REF),-ref $(RELEASE_REF))

release-refresh:
	$(RELEASE_GO) index -out $(RELEASE_OUT) -prev-index "$(RELEASE_PREV_INDEX)" $(RELEASE_ADVISORY_ARGS) $(RELEASE_KEYS_ARG)

release-sign:
	@test -n "$$MINISIGN_KEY" || { echo "release-sign: set MINISIGN_KEY to the path of the minisign secret key (outside the repo)" >&2; exit 1; }
	$(RELEASE_GO) sign -dir $(RELEASE_OUT) -key "$$MINISIGN_KEY" -minisign "$${MINISIGN_BIN:-$$(scripts/release/minisign.sh)}" -slot $(RELEASE_SLOT) $(if $(filter rescue,$(RELEASE_SLOT)),-prev-index "$(RELEASE_PREV_INDEX)" $(RELEASE_KEYS_ARG)) $(if $(PASSPHRASE_STDIN),-passphrase-stdin)

# A failed verify leaves dist/release for inspection; a good one removes it unless RELEASE=1.
release-verify:
	$(RELEASE_GO) verify -dir $(RELEASE_OUT) $(if $(RELEASE_PREV_INDEX),-prev-index $(RELEASE_PREV_INDEX)) $(RELEASE_KEYS_ARG)
	@if [ "$(RELEASE)" != 1 ]; then rm -rf $(RELEASE_OUT); rmdir dist 2>/dev/null || true; fi

# The release job's network steps. Each refuses rather than guesses.
#   release-push      the four podman manifest lists of `make images IMAGE_TAG=<VERSION> IMAGE_VERSION=<VERSION>` to REGISTRY by digest (read back
#                     by digest, the version tag pushed too and checked; a version already there is reused only with the same images), then
#                     dist/release/images.json. Each platform image must carry the version label VERSION and be the one dist/release/gates.json
#                     of release-gates names (config digest), all four checked before anything is pushed. The real registry needs a clean tree at
#                     the release tag v<VERSION> and no -test. version; REGISTRY=127.0.0.1:<port> is a rehearsal (no TLS, no git check; on macOS
#                     run the registry as a container of the podman machine, published on 127.0.0.1:<port>, so both the machine and the Mac reach
#                     it); a rehearsal needs a gates.json too.
#   release-in        release.in.json from images.json and the two dist/vedette-host_<VERSION>_<arch>.deb; RELEASE_CHANNEL (stable|beta) and
#                     RELEASE_ROLLBACK_SAFE (true|false) are required, RELEASE_ROLLBACK_MIN / RELEASE_MIN_UPGRADE_FROM optional. RELEASE_NOTES is
#                     the one line every box shows (signed into the manifest: at most 2048 bytes, no newline or other control character; read
#                     from the environment, so quotes are safe), RELEASE_NOTES_FILE a Markdown file for the GitHub release page (any number of
#                     lines; default: RELEASE_NOTES). Both can be edited in release.in.json later ("notes", "release_notes"); every step that
#                     reads it refuses notes a box would refuse.
#                     Each .deb (sha256), each image of images.json and of the local lists (config digest) must be what gates.json names
#   release-publish   verifies dist/release again (install.sh too) and prints the gh release commands; PUBLISH=1 runs them (needs RELEASE_PREV_INDEX
#                     equal to the live index, or FIRST_RELEASE=1 before any index exists; signers must be the compiled-in production keys): draft
#                     v<version>, every asset, read back, anonymous pull of every image and its cosign signature tag (sha256-<hex>.sig, holding
#                     this release's signature: a missing one is named and nothing goes public), publish, then index.json + .minisig to the
#                     release "index" LAST
#   release-withdraw  an index (into dist/release; no manifest) that withdraws a published release or image (docs/RUNBOOK.md 9.1):
#                     RELEASE_PREV_INDEX = the live index, WITHDRAW_RELEASE=<version> and/or WITHDRAW_DIGEST=sha256:..., WITHDRAW_MANIFEST=<the
#                     downloaded release-manifest.json of that release, .minisig beside it>, WITHDRAW_REASON (one line every box shows; from the
#                     environment), and for a channel whose latest is withdrawn CHANNEL_MANIFEST=<an earlier release's manifest> or
#                     HOLD_CHANNEL=<stable|beta>; WITHDRAW_ACTION=block_install for a note on the Updates page only (default: a banner on every
#                     page). Then release-sign, release-verify (says WITHDRAWAL) and release-publish, like a refresh
.PHONY: release-push release-in release-publish release-withdraw
REGISTRY ?= ghcr.io/knt048
RELEASE_CHANNEL ?=
RELEASE_ROLLBACK_SAFE ?=
RELEASE_ROLLBACK_MIN ?=
RELEASE_MIN_UPGRADE_FROM ?=
PUBLISH ?=
FIRST_RELEASE ?=
release-push:
	@test "$(CONTAINER)" = podman || { echo "release-push: pushes the podman manifest lists of make images; CONTAINER=$(CONTAINER) is not supported yet" >&2; exit 1; }
	$(RELEASE_GO) push -version '$(VERSION)' -registry '$(REGISTRY)' -platforms '$(PLATFORMS)' -out $(RELEASE_OUT)

release-in:
	$(RELEASE_GO) in -images $(RELEASE_OUT)/images.json -out $(RELEASE_IN) -deb-dir $(DEB_OUT) -channel '$(RELEASE_CHANNEL)' -rollback-safe '$(RELEASE_ROLLBACK_SAFE)' -rollback-min-version '$(RELEASE_ROLLBACK_MIN)' -min-upgrade-from '$(RELEASE_MIN_UPGRADE_FROM)' -notes "$$RELEASE_NOTES" $(if $(RELEASE_NOTES_FILE),-release-notes-file '$(RELEASE_NOTES_FILE)')

WITHDRAW_RELEASE ?=
WITHDRAW_DIGEST ?=
WITHDRAW_MANIFEST ?=
WITHDRAW_ACTION ?=
CHANNEL_MANIFEST ?=
HOLD_CHANNEL ?=
release-withdraw:
	$(RELEASE_GO) index -out $(RELEASE_OUT) -prev-index "$(RELEASE_PREV_INDEX)" -revoke-reason "$$WITHDRAW_REASON" $(foreach v,$(WITHDRAW_RELEASE),-revoke-release '$(v)') $(foreach d,$(WITHDRAW_DIGEST),-revoke-digest '$(d)') $(foreach m,$(WITHDRAW_MANIFEST),-revoked-manifest '$(m)') $(foreach m,$(CHANNEL_MANIFEST),-channel-manifest '$(m)') $(foreach c,$(HOLD_CHANNEL),-hold-channel '$(c)') $(if $(WITHDRAW_ACTION),-revoke-action '$(WITHDRAW_ACTION)') $(RELEASE_KEYS_ARG)

release-publish:
	$(RELEASE_GO) publish -dir $(RELEASE_OUT) -in $(RELEASE_IN) $(if $(RELEASE_PREV_INDEX),-prev-index $(RELEASE_PREV_INDEX)) $(RELEASE_KEYS_ARG) $(if $(filter 1,$(FIRST_RELEASE)),-first-release) $(if $(filter 1,$(PUBLISH)),-run)

# Part A of the release job. release-deb-name: after both host-deb runs and before release-in, nfpm's prerelease name
# vedette-host_1.0.0~beta.1_<arch>.deb becomes the SemVer one (a plain 1.0.0 needs nothing; idempotent). release-bake-install: after
# release-container-assets, install.sh read from git at the tag (RELEASE_REF) with its three lines baked from release-manifest.json,
# signed with MINISIGN_KEY (the key that signs the manifest) into install.sh.minisig, "file:install.sh version:<v>", checked with the
# keys of RELEASE_KEYS or the compiled-in ones.
.PHONY: release-deb-name release-bake-install
release-deb-name:
	$(RELEASE_GO) deb-name -version '$(VERSION)' -dir $(DEB_OUT)

release-bake-install:
	@test -n "$$MINISIGN_KEY" || { echo "release-bake-install: set MINISIGN_KEY to the path of the minisign secret key (outside the repo)" >&2; exit 1; }
	$(RELEASE_GO) bake-install -dir $(RELEASE_OUT) -in $(RELEASE_IN) $(if $(RELEASE_REF),-ref $(RELEASE_REF)) -key "$$MINISIGN_KEY" -minisign "$${MINISIGN_BIN:-$$(scripts/release/minisign.sh)}" $(RELEASE_KEYS_ARG) $(if $(PASSPHRASE_STDIN),-passphrase-stdin)

# The confirmed mitigation packs that ship in the core image: signed before the image is built, on the maintainer's machine.
# PACKS_VERSION: dotted numbers newer than content/mitigation/packs/VERSION. The result (VERSION, packs.list, packs.minisig) is committed.
release-packs:
	@test -n "$$MINISIGN_KEY" || { echo "release-packs: set MINISIGN_KEY to the path of the minisign secret key (outside the repo)" >&2; exit 1; }
	@test -n "$(PACKS_VERSION)" || { echo "release-packs: set PACKS_VERSION (dotted numbers, such as 2026.12.2.1)" >&2; exit 1; }
	$(RELEASE_GO) packs -dir content/mitigation/packs -version "$(PACKS_VERSION)" -key "$$MINISIGN_KEY" -minisign "$${MINISIGN_BIN:-$$(scripts/release/minisign.sh)}" $(RELEASE_KEYS_ARG) $(if $(PASSPHRASE_STDIN),-passphrase-stdin)

# The builder and the verifier against the real, pinned minisign (fails when the tool is missing, unlike `go test`, which skips).
release-interop:
	scripts/release/minisign.sh > /dev/null
	VEDETTE_REQUIRE_MINISIGN=1 go test -count=1 -run 'Interop|Pin' ./scripts/release

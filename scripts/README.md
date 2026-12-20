# scripts

Build, check and release tools of the repository. Most run through a `make` target (`make help` lists them); the target is named
next to each entry. The installer a customer runs is `install.sh` at the root of the repository, not here.

## Everyday checks

- `check.sh` (`make check`) and `check-fast.sh` (`make check-fast`): a quick check of only what changed against `origin/main`.
  CI runs the full suite.
- `ci/` (Go, run by `.github/workflows/ci.yml`): which jobs a change needs (`classify.go`), the list of known flaky tests
  (`skip-tests.txt`, `skip.go`, `flaky.go`), the migration guard (`migrateguard.go`), the guard against a change that drops another
  change's code (`revertguard.go`), and the test times that split the Go tests into CI shards (`testtime.tsv`).

## Generated content (committed)

| Tool | Target | What it writes |
|---|---|---|
| `oui/` | `make oui` | `content/oui/oui.tsv.gz`, MAC prefix to company, from a pinned copy of the IEEE registries |
| `recog/` | `make recog` | `content/recog`, Rapid7 Recog fingerprint files (BSD-2-Clause), pinned |
| `modelaliases/` | `make model-aliases` | `content/catalog/model-aliases.json`, short model names from NVD's CPE dictionary titles |
| `scanpack/` | `make scan-pack` | the safe nuclei template pack (KEV sets, one CVE per template) the `scan` image carries |
| `brand/` | `make brand` | the brand's raster files (app icons, favicon, social preview) from the SVG sources |
| `weblicenses/` | through `make webui-dist` | the web interface's third-party license file in the core image |
| `hostlicenses/` | through `make host-deb` | the third-party license file of the `vedette-host` package |

## Release and supply chain

- `release/` (Go): the release build tool, `go run ./scripts/release cosign-plan|manifest|index|sign|verify`, through
  `make release-*` ([docs/RELEASE_KEYS.md](../docs/RELEASE_KEYS.md), [docs/specs/update-manifest.md](../docs/specs/update-manifest.md));
  `release/minisign.sh` prints the path of the pinned minisign (downloads it if missing).
- `noticescheck/` (`make notices-check`): fails when `THIRD_PARTY_NOTICES.md` does not match what the shipped binaries link and
  what `web/package.json` ships.
- `trivyignore/` (run by `make vuln-scan`): checks the dated, reasoned exceptions in `.trivyignore.yaml`.
- `dev/supply-chain.sh` (`make sbom`, `make vuln-scan`): CycloneDX SBOMs and the vulnerability gate, with a pinned trivy image.
- `testchannel/` and `dev/install-artifacts.sh` (`make install-artifacts`): a TEST release signed with throwaway keys, for
  `install.sh --test-artifacts`.
- `site.sh`: puts the GitHub Pages site together (the project page in `site/` and the read-only demo), run by
  `.github/workflows/demo.yml`.

## Checks by effect (heavy, opt-in)

| Script | Target | What it checks |
|---|---|---|
| `dev/install-check.sh` | `make install-check` | `install.sh` end to end in a systemd container per supported OS (Ubuntu 24.04, Ubuntu 26.04, Debian 13) |
| `dev/host-deb-check.sh` | `make host-deb-check` | the `vedette-host` package's install and refusals in a systemd container |
| `dev/images-check.sh` | `make images-check` | the `sensor` and `scan` images: version, pinned nuclei, template pack |
| `dev/honeypot-check.sh` | `make honeypot-check` | the honeypot image runs OpenCanary with the files core writes, and each trap logs a hit |
| `dev/container-only-smoke.sh` | `make container-only-smoke` | the container-only install as [docs/INSTALL-CONTAINER.md](../docs/INSTALL-CONTAINER.md) describes it |
| `dev/sensors-smoke.sh` | `make dev-sensors-smoke` | the compose dev stack: a device only the sensor can see reaches the inventory |
| `dev/syslog-ports-check.sh` | `make syslog-ports-check` | core's published syslog port keeps the real sender address |
| `dev/webui-csp-check.sh` | `make webui-csp-check` | the release interface in headless Chromium, with no CSP violation |
| `dev/e2e-real.sh` | `make e2e-real` | the browser specs of `web/e2e-real/` against the real backend |

## Development helpers

- `dev/dev-api.sh` (`make dev-api`): the Go backend and Vite together, with the modules in `$REAL` served by the backend and the
  others by the mock.
- `dev/lab-vm.sh`, `dev/lab-vm-test.sh`, `dev/lab-win.sh`: lab VMs under plain QEMU/KVM (Ubuntu 24.04 and Debian 13 cloud images, and
  a Windows Server evaluation VM for the osquery agent).
- `dev/syslogpeer/` (Go): the listener and sender that `dev/syslog-ports-check.sh` builds and runs; a dev tool, never shipped.
- `dev/podman-oci.sh`: sourced by `supply-chain.sh` and `install-artifacts.sh` (pushes an image to a local OCI layout).
- `dev/orphan-reaper.sh`: stops orphaned test/dev processes that overload the machine (Playwright, headless Chromium, vitest,
  `go test` binaries and golangci-lint at once; vite that has been orphaned for more than 2 hours); it looks at the **root of the
  tree**: it climbs from a matching process through launchers (pnpm/npm/npx/yarn/tsx/vite...) to the root, and the whole tree is
  stopped when the root's parent is init/launchd or `systemd --user` (a generic shell/node is never climbed through); the test
  `dev/orphan-reaper-test.sh` (run in `make verify-go-static`); `make reaper-install` (`dev/reaper-install.sh`) installs it to run
  every 10 minutes (macOS launchd, Linux systemd user), log `~/Library/Logs/vedette-orphan-reaper.log`.
- `dev/home-summary-measure.sh`: measures Home on a real box: `GET /findings/overview` and the three lists Home would otherwise read
  (p50/p95/max ms, bytes, N runs; `COLD=k` adds k computations after the 60 s TTL), and the RSS of core before/after the run on the
  box itself; `BASE=https://127.0.0.1:8443 EMAIL=… N=50 scripts/dev/home-summary-measure.sh` (the password is prompted for or given
  in `PASSWORD`, a viewer account is enough). Page load: `web/e2e/qa/home-load.mjs`. RSS is comparable only when the box is quiet
  (no feed pull running).

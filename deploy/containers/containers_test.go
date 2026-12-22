// Package containers checks the text of the Containerfiles and their pins. It builds nothing: the effect (the image runs, the
// binaries are the pinned ones) is checked by `make images-check`, which builds and runs them.
package containers

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec" //nolint:depguard // the test runs go and make with fixed argv, no shell; SYS-1 is about the product
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/ops"
)

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func pins(t *testing.T) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, l := range strings.Split(read(t, "pins.env"), "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.ContainsAny(v, " \t\"'$") {
			t.Fatalf("pins.env line %q: KEY=VALUE only, no spaces, quotes or $ (make includes the file)", l)
		}
		m[k] = v
	}
	return m
}

var (
	digestRef = regexp.MustCompile(`^[a-z0-9./-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Every pin is a version or a hash, never "latest", and every image is named by digest: a rebuilt tag cannot change what we ship.
func TestPinsAreExact(t *testing.T) {
	t.Parallel()
	p := pins(t)
	for _, k := range []string{"DEBIAN_IMAGE", "GOLANG_IMAGE", "DISTROLESS_IMAGE", "ZAP_IMAGE"} {
		if !digestRef.MatchString(p[k]) {
			t.Errorf("%s=%q must be repo[:tag]@sha256:<64 hex>", k, p[k])
		}
	}
	for _, k := range []string{"NUCLEI_SRC_SHA256", "NUCLEI_TEMPLATES_SHA256"} {
		if !sha256RE.MatchString(p[k]) {
			t.Errorf("%s=%q must be a lower-case SHA-256", k, p[k])
		}
	}
	for _, k := range []string{"NUCLEI_VERSION", "NUCLEI_TEMPLATES_VERSION"} {
		if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(p[k]) {
			t.Errorf("%s=%q must be MAJOR.MINOR.PATCH", k, p[k])
		}
	}
	if !regexp.MustCompile(`^[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,4}$`).MatchString(p["SCAN_PACK_VERSION"]) {
		t.Errorf("SCAN_PACK_VERSION=%q must be AAAA.M.N (modules/scan/pack)", p["SCAN_PACK_VERSION"])
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(p["OPENCANARY_VERSION"]) {
		t.Errorf("OPENCANARY_VERSION=%q must be MAJOR.MINOR.PATCH", p["OPENCANARY_VERSION"])
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(p["OPENVAS_VERSION"]) {
		t.Errorf("OPENVAS_VERSION=%q must be MAJOR.MINOR.PATCH (the gvmd release shown under Packages managed)", p["OPENVAS_VERSION"])
	}
	if !regexp.MustCompile(`^[^@:]+/[^@:/]+:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$`).MatchString(p["ZAP_IMAGE"]) {
		t.Errorf("ZAP_IMAGE=%q must be repo:MAJOR.MINOR.PATCH@sha256:<digest> (the tag is the version shown under Packages managed)", p["ZAP_IMAGE"])
	}
	if !regexp.MustCompile(`^[0-9]+:[0-9]+\.[0-9]+$`).MatchString(p["SAMBA_MIN_VERSION"]) {
		t.Errorf("SAMBA_MIN_VERSION=%q is the Debian floor, epoch:major.minor, of the Samba the build takes from the repository", p["SAMBA_MIN_VERSION"])
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+$`).MatchString(p["NMAP_MIN_VERSION"]) {
		t.Errorf("NMAP_MIN_VERSION=%q is the floor, major.minor, of the nmap the box installs", p["NMAP_MIN_VERSION"])
	}
	if _, has := p["NMAP_VERSION"]; has {
		t.Error("nmap is not pinned to an exact version: security fixes must flow in")
	}
	// the golang build image is the Go of go.mod
	goMod := read(t, "../../go.mod")
	m := regexp.MustCompile(`(?m)^go ([0-9]+\.[0-9]+\.[0-9]+)$`).FindStringSubmatch(goMod)
	if m == nil || !strings.HasPrefix(p["GOLANG_IMAGE"], "docker.io/library/golang:"+m[1]+"-") {
		t.Errorf("GOLANG_IMAGE=%q must be the Go of go.mod (%v)", p["GOLANG_IMAGE"], m)
	}
	for k, v := range p {
		if strings.Contains(strings.ToLower(v), "latest") {
			t.Errorf("%s=%q: nothing is pinned to latest", k, v)
		}
	}
}

// No Containerfile has a FROM that is not an ARG filled from pins.env (digest-pinned) or an earlier stage, and none runs as root at the
// end: the unit says User= with the host's sensor uid, and the image's own default is the same kind of user.
func TestContainerfilesUsePinnedBasesAndEndNonRoot(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"sensor/Containerfile", "scan-base/Containerfile", "core/Containerfile", "scan/Containerfile.onbox", "honeypot/Containerfile"} {
		text := read(t, f)
		stages := map[string]bool{}
		lastUser := ""
		for _, l := range strings.Split(text, "\n") {
			fields := strings.Fields(l)
			if len(fields) == 0 {
				continue
			}
			switch strings.ToUpper(fields[0]) {
			case "FROM":
				if strings.HasPrefix(fields[1], "--") { // --platform=$BUILDPLATFORM
					fields = append(fields[:1], fields[2:]...)
				}
				if !strings.HasPrefix(fields[1], "${") && !stages[fields[1]] {
					t.Errorf("%s: %q is not an ARG from pins.env or an earlier stage", f, l)
				}
				if len(fields) == 4 && strings.EqualFold(fields[2], "AS") {
					stages[fields[3]] = true
				}
				lastUser = ""
			case "USER":
				lastUser = fields[1]
			}
		}
		if lastUser == "" || lastUser == "0" || strings.HasPrefix(lastUser, "0:") || lastUser == "root" {
			t.Errorf("%s: the last stage must end with a numeric non-root USER, got %q", f, lastUser)
		}
	}
}

// The sensor image: the binary at the path the unit's HealthCmd runs, started in exec form (no shell in the image), built static
// with the SemVer version put in by -ldflags.
func TestSensorImageFitsItsUnit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ file, svc string }{{"sensor/Containerfile", "sensor"}, {"scan-base/Containerfile", "scan"}} {
		text := read(t, tc.file)
		unit, err := ops.RenderUnit(tc.svc, "sha256:"+strings.Repeat("a", 64), true, 10001, 10002, 10003, 10004)
		if err != nil {
			t.Fatal(err)
		}
		var health []string
		for _, l := range strings.Split(string(unit), "\n") {
			if v, ok := strings.CutPrefix(l, "HealthCmd="); ok {
				if err := json.Unmarshal([]byte(v), &health); err != nil {
					t.Fatalf("%s: %v", tc.svc, err)
				}
			}
		}
		if len(health) == 0 || !strings.Contains(text, "COPY --from=build /out/vedette-sensor "+health[0]+"\n") {
			t.Errorf("%s: the image must hold the binary at %q, the path of the unit's HealthCmd", tc.file, health)
		}
		for _, want := range []string{`ENTRYPOINT ["/vedette-sensor"]`, "CGO_ENABLED=0", "-X main.version=${VERSION}", "-trimpath"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %q", tc.file, want)
			}
		}
		if strings.Contains(text, "ENTRYPOINT /") || strings.Contains(text, "CMD /") {
			t.Errorf("%s: shell form of ENTRYPOINT or CMD", tc.file)
		}
	}
}

// docs/LEGAL.md: nmap is never in an image the project builds and publishes. The published scan-base holds the
// sensor binary, nuclei and the template pack only; vedette-host adds nmap on the box (scan/Containerfile.onbox, slice SP-6).
func TestNmapIsOnlyInTheOnBoxContainerfile(t *testing.T) {
	t.Parallel()
	nmap := regexp.MustCompile(`(?i)\bnmap\b`)
	for _, f := range []string{"sensor/Containerfile", "scan-base/Containerfile", "core/Containerfile"} {
		for _, l := range strings.Split(read(t, f), "\n") {
			if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") {
				continue
			}
			if nmap.MatchString(l) {
				t.Errorf("%s installs or names nmap: %q", f, l)
			}
		}
	}
	on := read(t, "scan/Containerfile.onbox")
	if !strings.Contains(on, "apt-get install -y --no-install-recommends nmap;") || !strings.Contains(on, "FROM ${BASE_IMAGE}") ||
		!strings.Contains(on, "dpkg --compare-versions") || !strings.Contains(on, "NMAP_MIN_VERSION") {
		t.Error("the on-box Containerfile must be FROM the signed scan-base, install the current nmap and check the version floor by effect")
	}
	if strings.Contains(on, "nmap=") {
		t.Error("the on-box Containerfile must not pin an exact nmap version")
	}
}

// nuclei is built from the source archive of the pinned tag, checked against the pinned SHA-256 before it is unpacked, with our
// patched go.mod/go.sum, and lands where the worker looks for it; the pack lands where the worker (index) and nucleiargv (templates) expect it.
func TestScanBaseVerifiesNucleiAndPlacesThePack(t *testing.T) {
	t.Parallel()
	text := read(t, "scan-base/Containerfile")
	for _, want := range []string{"sha256sum -c", "NUCLEI_SRC_SHA256", "scan-base/nuclei/go.mod", "scan-base/nuclei/go.sum", "GOFLAGS=-mod=readonly", "./cmd/nuclei", "/usr/local/bin/nuclei",
		"/usr/share/vedette/nuclei-templates", "/usr/local/share/vedette/nuclei-pack/index.json"} {
		if !strings.Contains(text, want) {
			t.Errorf("scan-base/Containerfile: missing %q", want)
		}
	}
	if !strings.Contains(text, "ARG SCAN_PACK_VERSION") || !strings.Contains(text, `index.json is not pack version ${SCAN_PACK_VERSION}`) {
		t.Error("scan-base must fail when index.json is not the pinned pack version (a stale pack)")
	}
	// The worker's own-IP fence speaks HTTPS, so the image carries the CA bundle and its copyright, checked present
	// in the pinned Go image when it is built.
	for _, want := range []string{"COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt",
		"COPY --from=build /usr/share/doc/ca-certificates/copyright", "test -s /etc/ssl/certs/ca-certificates.crt"} {
		if !strings.Contains(text, want) {
			t.Errorf("scan-base/Containerfile: missing %q (the CA bundle of the own-IP fence)", want)
		}
	}
	if strings.Contains(text, "nuclei -update") || strings.Contains(text, "-ut") {
		t.Error("no template download or update in the image")
	}
}

// containerStage is one FROM ... of a Containerfile: its FROM line and the text after it.
type containerStage struct{ from, body string }

func stagesOf(text string) []containerStage {
	var out []containerStage
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(l)), "FROM ") {
			out = append(out, containerStage{from: l})
			continue
		}
		if len(out) > 0 {
			out[len(out)-1].body += l + "\n"
		}
	}
	return out
}

func (s containerStage) hasRun() bool {
	for _, l := range strings.Split(s.body, "\n") {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(l)), "RUN ") {
			return true
		}
	}
	return false
}

// Multi-arch without CPU emulation: a stage that runs anything (RUN) is on the build machine, so cross-compiling needs
// no qemu; the last stage, the one of the target architecture, only COPYs. A Go build stage compiles for TARGETOS/TARGETARCH.
func TestPublishedImagesBuildWithoutEmulation(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"sensor/Containerfile", "scan-base/Containerfile", "core/Containerfile", "honeypot/Containerfile"} {
		stages := stagesOf(read(t, f))
		if len(stages) < 2 {
			t.Fatalf("%s: expected a build stage and a final stage", f)
		}
		for i, s := range stages {
			last := i == len(stages)-1
			if last {
				if s.hasRun() {
					t.Errorf("%s: the final (target-arch) stage has a RUN, which would need CPU emulation on a foreign architecture: %q", f, s.from)
				}
				if strings.Contains(s.from, "BUILDPLATFORM") {
					t.Errorf("%s: the final stage must be the target platform: %q", f, s.from)
				}
				continue
			}
			// a stage with no RUN (the honeypot's `base`, read only for its dpkg status) runs nothing, so it needs no emulation either
			if s.hasRun() && !strings.Contains(s.from, "--platform=$BUILDPLATFORM ") {
				t.Errorf("%s: stage %q runs on the target platform; every stage before the last must be --platform=$BUILDPLATFORM", f, s.from)
			}
			if strings.Contains(s.body, "go build") {
				for _, want := range []string{"ARG TARGETOS\n", "ARG TARGETARCH\n", `GOOS="${TARGETOS}"`, `GOARCH="${TARGETARCH}"`, "CGO_ENABLED=0"} {
					if !strings.Contains(s.body, want) {
						t.Errorf("%s: Go stage %q is missing %q", f, s.from, want)
					}
				}
			}
		}
	}
	// nuclei is one source archive for every architecture, compiled for the target (checked above with the other Go stages)
	scan := read(t, "scan-base/Containerfile")
	if strings.Contains(scan, "nuclei_${NUCLEI_VERSION}_linux_") || !strings.Contains(scan, "archive/refs/tags/v${NUCLEI_VERSION}.tar.gz") {
		t.Error("scan-base: nuclei must be built from the tag archive, not taken from the release binaries")
	}
}

// The index sequence floor goes only where internal/release is linked: vedette-host, and core (the signed mitigation
// packs), which takes MIN_SEQUENCE too (Containerfile, Makefile core-image and images, compose). The sensor does not link it.
func TestOnlyHostLinksTheReleasePackage(t *testing.T) {
	t.Parallel()
	for bin, want := range map[string]bool{"vedette": true, "vedette-sensor": false, "vedette-host": true} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "list", "-deps", "./cmd/"+bin) //nolint:gosec // test: fixed argv
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), "GOFLAGS=-mod=readonly")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list %s: %v", bin, err)
		}
		if got := strings.Contains(string(out), "\ngithub.com/knt048/vedette/internal/release\n"); got != want {
			t.Errorf("%s links internal/release = %v, want %v: the Makefile and the Containerfiles pass MIN_SEQUENCE to vedette-host and core only", bin, got, want)
		}
	}
}

// MIN_SEQUENCE: a plain decimal, validated by make, and put on the vedette-host link line next to main.version.
func TestMinSequenceFlag(t *testing.T) {
	t.Parallel()
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "make", append([]string{"--no-print-directory"}, args...)...) //nolint:gosec // test: fixed argv
		cmd.Dir = "../.."
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, bad := range []string{"", "-1", "007", "1.5", "0x10", "1 2", "1234567890123456789", "7;id", "$(id)"} {
		if out, err := run("check-min-sequence", "MIN_SEQUENCE="+bad); err == nil {
			t.Errorf("MIN_SEQUENCE=%q was accepted: %s", bad, out)
		}
	}
	for _, good := range []string{"0", "7", "1234567890123456"} {
		if out, err := run("check-min-sequence", "MIN_SEQUENCE="+good); err != nil {
			t.Errorf("MIN_SEQUENCE=%q was refused: %v %s", good, err, out)
		}
	}
	// core links internal/release too: both image targets hand the floor to its build, the other images get none
	for _, target := range []string{"core-image", "images"} {
		out, err := run("-n", target, "MIN_SEQUENCE=7")
		if err != nil {
			t.Fatal(target, err, out)
		}
		for _, line := range strings.FieldsFunc(out, func(r rune) bool { return r == '\n' || r == '&' }) { // images: one recipe line, builds joined by &&
			core := strings.Contains(line, "deploy/containers/core/Containerfile")
			if has := strings.Contains(line, "--build-arg MIN_SEQUENCE=7"); core != has && (core || strings.Contains(line, "/Containerfile")) {
				t.Errorf("make %s: MIN_SEQUENCE on a build line: core=%v has=%v: %s", target, core, has, line)
			}
		}
		if !strings.Contains(out, "core/Containerfile") || !strings.Contains(out, "--build-arg MIN_SEQUENCE=7") {
			t.Errorf("make %s does not pass MIN_SEQUENCE to the core build:\n%s", target, out)
		}
	}
	out, err := run("-n", "host-deb", "VERSION=1.2.3", "MIN_SEQUENCE=7")
	if err != nil {
		t.Fatal(err, out)
	}
	if !strings.Contains(out, "-X main.version=1.2.3 -X github.com/knt048/vedette/internal/release.MinSequenceText=7\"") {
		t.Errorf("host-deb does not pass MIN_SEQUENCE to the linker:\n%s", out)
	}
	// by effect: a binary linked with exactly that -X token (cut from the make output) holds the number
	_, tail, _ := strings.Cut(out, "-X github.com/knt048/vedette/internal/release.MinSequenceText=")
	token := "github.com/knt048/vedette/internal/release.MinSequenceText=" + strings.SplitN(tail, "\"", 2)[0]
	bin := filepath.Join(t.TempDir(), "release.test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "test", "-c", "-ldflags", "-X "+token, "-o", bin, "./internal/release") //nolint:gosec // test: the token is cut from our own make output
	build.Dir = "../.."
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go test -c: %v\n%s", err, b)
	}
	runBin := exec.CommandContext(ctx, bin, "-test.run", "^TestMinSequenceTextIsWhatTheLinkerSet$", "-test.v") //nolint:gosec // test: the binary we just built
	runBin.Env = append(os.Environ(), "VEDETTE_WANT_MIN_SEQUENCE=7")
	if b, err := runBin.CombinedOutput(); err != nil || !strings.Contains(string(b), "--- PASS") {
		t.Errorf("the linker flag did not reach MinSequenceText: %v\n%s", err, b)
	}
	if out, err = run("-n", "host-deb", "VERSION=1.2.3"); err != nil || !strings.Contains(out, "MinSequenceText=0\"") {
		t.Errorf("host-deb must default MIN_SEQUENCE to 0: %v\n%s", err, out)
	}
}

// The release preflight is wired into the targets (the effects are tested in scripts/release): host-deb checks the binary it built and
// gives nfpm a fixed file time; release-manifest passes the floor of the host to the index step.
func TestHostDebPreflightWiring(t *testing.T) {
	t.Parallel()
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "make", append([]string{"--no-print-directory", "-n"}, args...)...) //nolint:gosec // test: fixed argv
		cmd.Dir = "../.."
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run("host-deb", "VERSION=1.2.3", "SOURCE_DATE_EPOCH=1700000000", "MIN_SEQUENCE=0")
	if err != nil {
		t.Fatal(err, out)
	}
	for _, want := range []string{"GOFLAGS= go run ./scripts/release check-binaries -release dist/host-deb/amd64/vedette-host", "SOURCE_DATE_EPOCH=1700000000 VERSION=1.2.3"} {
		if !strings.Contains(out, want) {
			t.Errorf("host-deb: %q missing:\n%s", want, out)
		}
	}
	if strings.Index(out, "go build") > strings.Index(out, "check-binaries") {
		t.Error("host-deb checks the binary before it is built")
	}
	// Refusals run for real: they stop before anything is built, so they are cheap.
	runReal := func(env []string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "make", append([]string{"--no-print-directory", "host-deb", "DEB_OUT=" + t.TempDir()}, args...)...) //nolint:gosec // test: fixed argv
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	refused := func(why string, env []string, args ...string) {
		t.Helper()
		if out, err := runReal(env, args...); err == nil || !strings.Contains(out, why) || strings.Contains(out, "go build") {
			t.Errorf("%v %v: want a refusal with %q before the build: %v\n%s", env, args, why, err, out)
		}
	}
	refused("SOURCE_DATE_EPOCH must be Unix seconds", nil, "VERSION=1.2.3", "SOURCE_DATE_EPOCH=yesterday", "MIN_SEQUENCE=0")
	refused("needs the sequence floor", []string{"MIN_SEQUENCE="}, "VERSION=1.2.3", "SOURCE_DATE_EPOCH=1700000000")
	refused("-overlay or -tags", []string{"GOFLAGS=-overlay=/nonexistent.json"}, "VERSION=1.2.3", "SOURCE_DATE_EPOCH=1700000000", "MIN_SEQUENCE=0")
	refused("-overlay or -tags", []string{"GOFLAGS=-p=2 -tags=releasetestkeys"}, "VERSION=1.2.3", "SOURCE_DATE_EPOCH=1700000000", "MIN_SEQUENCE=0")
	// a test version needs none of it (checked without building: the dry run prints the recipe the shell would run)
	if out, err = run("host-deb", "VERSION=1.2.3-test.1", "SOURCE_DATE_EPOCH=1700000000"); err != nil || strings.Contains(out, "needs the sequence floor") || strings.Contains(out, "check-binaries -release") {
		t.Errorf("a -test. version must skip the release preflight: %v\n%s", err, out)
	}
	if out, err = run("release-manifest", "RELEASE_PREV_INDEX=/nonexistent", "MIN_SEQUENCE=4"); err != nil || !strings.Contains(out, "-prev-index /nonexistent -min-sequence 4") {
		t.Errorf("release-manifest must pass MIN_SEQUENCE to the index step: %v\n%s", err, out)
	}
}

// make release-gates: the floor rule of host-deb before anything runs, then the gates in order, the floor and its index
// handed to the Go checks (which compare them, since make lets an environment MIN_SEQUENCE win), sbom and vuln kept (RELEASE=1).
func TestReleaseGatesWiring(t *testing.T) {
	t.Parallel()
	run := func(env []string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "make", append([]string{"--no-print-directory"}, args...)...) //nolint:gosec // test: fixed argv
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), append([]string{"CONTAINER=podman", "RELEASE_PREV_INDEX=", "MAKEFLAGS=", "MAKELEVEL="}, env...)...) // not the caller's
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(nil, "-n", "release-gates", "VERSION=1.0.0", "RELEASE_PREV_INDEX=/nonexistent", "MIN_SEQUENCE=4")
	if err != nil {
		t.Fatal(err, out)
	}
	last := -1
	for _, want := range []string{
		"gates -preflight -version '1.0.0' -min-sequence '4' -prev-index '/nonexistent'",
		"vuln-scan IMAGE_TAG='1.0.0' RELEASE=1", "RELEASE=1 scripts/dev/supply-chain.sh scan",
		"sbom IMAGE_TAG='1.0.0' RELEASE=1", "RELEASE=1 scripts/dev/supply-chain.sh sbom",
		"go run ./scripts/noticescheck",
		"GOFLAGS= go run ./scripts/release gates -version '1.0.0' -min-sequence '4' -prev-index '/nonexistent'",
	} {
		i := strings.Index(out, want)
		if i <= last {
			t.Errorf("release-gates: %q missing or out of order:\n%s", want, out)
		}
		last = i
	}
	// refusals run for real and stop before any scan
	for _, c := range []struct {
		why  string
		env  []string
		args []string
	}{
		{"the release floor", []string{"MIN_SEQUENCE="}, []string{"VERSION=1.0.0"}},
		{"VERSION must be SemVer", nil, []string{"VERSION=v1.0.0", "MIN_SEQUENCE=0"}},
		{"CONTAINER=docker is not supported", []string{"CONTAINER=docker"}, []string{"VERSION=1.0.0", "MIN_SEQUENCE=0"}},
	} {
		if out, err := run(c.env, append([]string{"release-gates"}, c.args...)...); err == nil || !strings.Contains(out, c.why) || strings.Contains(out, "trivy") || strings.Contains(out, "go run") {
			t.Errorf("%v %v: want a refusal with %q before anything runs: %v\n%s", c.env, c.args, c.why, err, out)
		}
	}
}

// The release tools are pinned like the images: trivy by tag and by the digest of the multi-arch index, never "latest".
func TestToolPinsAreExact(t *testing.T) {
	t.Parallel()
	got := map[string]string{}
	for _, l := range strings.Split(read(t, "../tools.env"), "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.ContainsAny(v, " \t\"'$") {
			t.Fatalf("tools.env line %q: KEY=VALUE only, no spaces, quotes or $ (make includes the file)", l)
		}
		got[k] = v
	}
	if !regexp.MustCompile(`^docker\.io/aquasec/trivy:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$`).MatchString(got["TRIVY_IMAGE"]) {
		t.Errorf("TRIVY_IMAGE=%q must be docker.io/aquasec/trivy:<MAJOR.MINOR.PATCH>@sha256:<64 hex>", got["TRIVY_IMAGE"])
	}
}

// The core image carries the pinned osquery packages: the build stage reads deploy/osquery/PINS (not a copy of the
// numbers), downloads from the official release, checks each file against its pinned SHA-256 before anything is copied, and the final stage
// copies the folder to the default of -osquery-dir. Nothing is downloaded when the box runs.
func TestCoreImageShipsThePinnedOsqueryPackages(t *testing.T) {
	t.Parallel()
	text := read(t, "core/Containerfile")
	stages := stagesOf(text)
	var osq, final string
	for _, s := range stages {
		if strings.Contains(s.from, " AS osquery") {
			osq = s.body
		}
	}
	final = stages[len(stages)-1].body
	if osq == "" {
		t.Fatal("core/Containerfile has no osquery stage")
	}
	for _, want := range []string{
		"COPY deploy/osquery/PINS /pins/osquery.pins", ". /pins/osquery.pins", "https://github.com/osquery/osquery/releases/download/${OSQUERY_VERSION}/",
		"${OSQUERY_DEB_AMD64_SHA256}  /out/${deb}\" | sha256sum -c -", "${OSQUERY_RPM_X86_64_SHA256}  /out/${rpm}\" | sha256sum -c -", "${OSQUERY_MSI_SHA256}  /out/${msi}\" | sha256sum -c -",
		"${OSQUERY_DEB_ARM64_SHA256}  /out/${deba}\" | sha256sum -c -", "${OSQUERY_RPM_AARCH64_SHA256}  /out/${rpma}\" | sha256sum -c -",
		"set -eu", "curl -fsSL --proto '=https' --proto-redir '=https' --max-time 600 -o",
		// the names the box serves (modules/agent-intake install.go mirrorFiles) and the scripts ask for
		`deb="osquery_${OSQUERY_VERSION}-1.linux_amd64.deb"`, `rpm="osquery-${OSQUERY_VERSION}-1.linux.x86_64.rpm"`, `msi="osquery-${OSQUERY_VERSION}.msi"`,
		`deba="osquery_${OSQUERY_VERSION}-1.linux_arm64.deb"`, `rpma="osquery-${OSQUERY_VERSION}-1.linux.aarch64.rpm"`,
	} {
		if !strings.Contains(osq, want) {
			t.Errorf("core/Containerfile osquery stage: missing %q", want)
		}
	}
	if strings.Contains(osq, "|| true") || regexp.MustCompile(`(?m)^ARG OSQUERY`).MatchString(text) {
		t.Error("core/Containerfile osquery stage: the pins come from deploy/osquery/PINS only, and a failed check must fail the build")
	}
	if !strings.Contains(final, "COPY --from=osquery /out/ /usr/share/vedette/osquery/\n") {
		t.Error("core/Containerfile: the final stage must copy the verified osquery folder to /usr/share/vedette/osquery/")
	}
	if !strings.Contains(read(t, "../../.dockerignore"), "\n!deploy/osquery\n") {
		t.Error(".dockerignore must let deploy/osquery into the build context")
	}
	if _, err := os.Stat("../osquery/PINS"); err != nil {
		t.Error("deploy/osquery/PINS is missing")
	}
}

// Every image carries the third-party license file: the build stage runs scripts/hostlicenses over the main package of the binary in
// the same RUN as the go build, the final stage copies it to /usr/share/doc/vedette/, the build context lets the generator in, and the core image
// ships the osquery license texts pinned by hash.
func TestEveryImageShipsItsThirdPartyLicenses(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"core", "sensor", "scan-base", "honeypot"} {
		text := read(t, f+"/Containerfile")
		if !strings.Contains(text, "go run ./scripts/hostlicenses ") || !strings.Contains(text, "-out /out/licenses/third-party-licenses") {
			t.Errorf("%s/Containerfile: the build stage does not generate the third-party license file", f)
		}
		if !strings.Contains(text, "COPY --from=build /out/licenses/ /usr/share/doc/vedette/\n") {
			t.Errorf("%s/Containerfile: the final stage does not copy the license file to /usr/share/doc/vedette/", f)
		}
	}
	// the notices of the data the core binary embeds (Recog, IANA's enterprise numbers, the IEEE OUI table's source) travel with it
	core := read(t, "core/Containerfile")
	for _, n := range []string{"content/recog/LICENSE.recog /out/licenses/data/recog-LICENSE", "content/recog/LICENSE.iana-pen /out/licenses/data/iana-enterprise-numbers-LICENSE", "content/oui/LICENSE.mac-tracker /out/licenses/data/mac-tracker-LICENSE"} {
		if !strings.Contains(core, "install -D -m 0644 "+n) {
			t.Errorf("core/Containerfile does not ship %s", n)
		}
	}
	// scan-base also lists the modules linked into nuclei: the same generator, inside the nuclei source tree, offline from the
	// modules of its go.sum, shipped next to nuclei-LICENSE.md in both licence folders.
	scan := read(t, "scan-base/Containerfile")
	for _, want := range []string{
		"COPY --from=build /tools/hostlicenses /usr/local/bin/hostlicenses",
		"GOFLAGS=-mod=readonly GOPROXY=off \\\n    hostlicenses -goos \"${TARGETOS}\" -goarch \"${TARGETARCH}\" -pkg ./cmd/nuclei -name nuclei -out /out/third-party-licenses",
		"COPY --from=nuclei /out/third-party-licenses /usr/local/share/vedette/licenses/nuclei-third-party-licenses\n",
		"COPY --from=nuclei /out/third-party-licenses /usr/share/doc/vedette/nuclei-third-party-licenses\n",
	} {
		if !strings.Contains(scan, want) {
			t.Errorf("scan-base/Containerfile: the licences of nuclei's modules lack %q", want)
		}
	}
	core, pins := read(t, "core/Containerfile"), read(t, "../osquery/PINS")
	if !strings.Contains(core, "-name vedette-core -tags webui") {
		t.Error("core/Containerfile: the license list must be made with the same -tags webui as the binary")
	}
	if !strings.Contains(read(t, "../../.dockerignore"), "\n!scripts/hostlicenses\n") {
		t.Error(".dockerignore must let scripts/hostlicenses into the build context")
	}
	for _, n := range []string{"LICENSE", "LICENSE-Apache-2.0", "LICENSE-GPL-2.0"} {
		b, err := os.ReadFile("../osquery/" + n) //nolint:gosec // test: fixed file names
		if err != nil {
			t.Fatal(err)
		}
		if sum := fmt.Sprintf("%x", sha256.Sum256(b)); !strings.Contains(pins, sum) {
			t.Errorf("deploy/osquery/PINS does not pin the SHA-256 of %s (%s)", n, sum)
		}
		if !strings.Contains(core, "deploy/osquery/"+n) {
			t.Errorf("core/Containerfile does not copy deploy/osquery/%s", n)
		}
	}
}

// The core image carries its data and credentials directories, owned by the user it runs as, so the container-only compose can mount
// new named volumes on them without a root step. The directories are made in the build stage (the final stage has no RUN),
// 0750 each, and copied as the contents of /out/dirs/var/lib/ into /var/lib, so they keep that mode on buildah too. The parent
// /var/lib/vedette-creds is 0755: on the appliance core runs as core_uid (not 65532) and must traverse it to the creds volumes below.
func TestCoreImageOwnsItsVolumeDirectories(t *testing.T) {
	t.Parallel()
	text := read(t, "core/Containerfile")
	stages := stagesOf(text)
	build, final := stages[0].body, stages[len(stages)-1].body
	for _, d := range []string{
		"mkdir -p -m 0750 /out/dirs/var/lib/vedette /out/dirs/var/lib/vedette-creds/passive /out/dirs/var/lib/vedette-creds/active;",
		"chmod 0755 /out/dirs/var/lib/vedette-creds /out/dirs/var/lib\n",
	} {
		if !strings.Contains(build, d) {
			t.Errorf("core/Containerfile: the build stage does not contain %q", strings.TrimSpace(d))
		}
	}
	if l := "COPY --from=build --chown=65532:65532 /out/dirs/var/lib/ /var/lib/\n"; !strings.Contains(final, l) {
		t.Errorf("core/Containerfile: the final stage must contain %q (the directories are entries of the copy and keep 0750)", strings.TrimSpace(l))
	}
	if regexp.MustCompile(`(?m)chmod 07[0-4]0 [^\n]*/out/dirs/var/lib/vedette-creds( |;|\\|$)`).MatchString(build) {
		t.Error("core/Containerfile: /var/lib/vedette-creds must stay traversable (0755) for core_uid on the appliance")
	}
	if strings.Contains(final, "--chmod=0750 /out/dirs/") {
		t.Error("core/Containerfile: a COPY --chmod of a directory to a new destination gives that destination 0755 on buildah")
	}
	if regexp.MustCompile(`(?m)^COPY .* /$`).MatchString(final) {
		t.Error("core/Containerfile: a COPY to / rewrites the owner of the existing parents (/var, /var/lib)")
	}
	if !strings.Contains(final, "USER 65532:65532\n") {
		t.Error("core/Containerfile: the image's user is 65532:65532, the owner of the directories and the uid of the compose file")
	}
}

// The dev compose builds the images too (make dev-sensors): every build argument without a default in the Containerfiles must be
// passed by its x-build-args, or the build fails there and nowhere else.
func TestDevComposePassesEveryBuildArg(t *testing.T) {
	compose := read(t, "../compose/compose.yaml")
	for _, f := range []string{"scan-base/Containerfile", "sensor/Containerfile", "core/Containerfile"} {
		for _, m := range regexp.MustCompile(`(?m)^ARG ([A-Z0-9_]+)$`).FindAllStringSubmatch(read(t, f), -1) {
			if strings.HasPrefix(m[1], "TARGET") { // set by the builder
				continue
			}
			if !strings.Contains(compose, "  "+m[1]+": ") {
				t.Errorf("%s: ARG %s is not in deploy/compose/compose.yaml x-build-args", f, m[1])
			}
		}
	}
}

type securityDeb struct{ pkg, src, version, snapshot, sha256AMD64, sha256ARM64 string }

// securityDebs parses deploy/containers/security-debs.lock and checks every line: six fields, each of its shape, a package once.
func securityDebs(t *testing.T) []securityDeb {
	t.Helper()
	name := regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*$`)
	version := regexp.MustCompile(`^([0-9]+:)?[A-Za-z0-9.+~-]+$`)
	snapshot := regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)
	var out []securityDeb
	seen := map[string]bool{}
	for i, l := range strings.Split(read(t, "security-debs.lock"), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) != 6 {
			t.Errorf("security-debs.lock line %d: want 6 fields (package source version snapshot sha256-amd64 sha256-arm64), got %q", i+1, l)
			continue
		}
		d := securityDeb{f[0], f[1], f[2], f[3], f[4], f[5]}
		if !name.MatchString(d.pkg) || !name.MatchString(d.src) || !version.MatchString(d.version) || !snapshot.MatchString(d.snapshot) ||
			!sha256RE.MatchString(d.sha256AMD64) || !sha256RE.MatchString(d.sha256ARM64) {
			t.Errorf("security-debs.lock line %d: %q: a field is not a Debian package/source name, an exact version (epoch included if it has one), "+
				"a snapshot.debian.org timestamp (yyyymmddThhmmssZ) or a lower-case SHA-256", i+1, l)
		}
		if seen[d.pkg] {
			t.Errorf("security-debs.lock line %d: %s is in the lock twice", i+1, d.pkg)
		}
		seen[d.pkg] = true
		out = append(out, d)
	}
	return out
}

// Every line of the lock is well formed, and every package it lays over the base is named in the two Debian rows of
// THIRD_PARTY_NOTICES.md (the only other place a package of the lock is written).
func TestSecurityDebsLockIsWellFormed(t *testing.T) {
	t.Parallel()
	notices := read(t, "../../THIRD_PARTY_NOTICES.md")
	var rows []string
	for _, l := range strings.Split(notices, "\n") {
		if strings.HasPrefix(l, "| Base images: Debian 13") || strings.HasPrefix(l, `| Debian 13 "trixie" slim |`) {
			rows = append(rows, l)
		}
	}
	if len(rows) != 2 {
		t.Fatalf("THIRD_PARTY_NOTICES.md: want the base-images row and the honeypot Debian row, found %d", len(rows))
	}
	for _, d := range securityDebs(t) {
		for _, r := range rows {
			if !strings.Contains(r, "`"+d.pkg+"`") {
				t.Errorf("THIRD_PARTY_NOTICES.md: the row %.40q... does not name `%s` (security-debs.lock)", r, d.pkg)
			}
		}
	}
	if strings.Contains(read(t, "pins.env"), "_SHA256_ARM64") {
		t.Error("pins.env: a Debian security update is pinned in security-debs.lock, not by variables")
	}
}

// The two published images on DEBIAN_IMAGE (scan-base, honeypot) lay the security updates of the lock over the base, on the build
// machine (security-deb.sh checks every hash and writes the dpkg status), and scan-base's final stage copies the result; the build
// context lets the script and the lock in. No build argument carries a package of the lock: the lock file is the one place.
func TestDebianImagesTakeThePinnedSecurityUpdates(t *testing.T) {
	t.Parallel()
	call := `sh /usr/local/bin/security-deb.sh /target/security-debs.lock "${TARGETARCH}" /target/base `
	for _, f := range []string{"scan-base/Containerfile", "honeypot/Containerfile"} {
		text := read(t, f)
		for _, want := range []string{
			call, "COPY deploy/containers/security-deb.sh /usr/local/bin/security-deb.sh\n",
			"COPY deploy/containers/security-debs.lock /target/security-debs.lock\n",
			// the base of the target architecture, read only: the script compares what a package ships outside /usr with it
			"RUN --mount=type=bind,from=base,target=/target/base ",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %q", f, want)
			}
		}
		if strings.Count(text, "security-deb.sh /target/security-debs.lock") != 1 {
			t.Errorf("%s: security-deb.sh must run once, over the whole lock", f)
		}
		for _, d := range securityDebs(t) {
			if strings.Contains(text, d.version) || strings.Contains(text, d.sha256AMD64) {
				t.Errorf("%s: names %s's pin, which belongs in security-debs.lock only", f, d.pkg)
			}
		}
	}
	stages := stagesOf(read(t, "scan-base/Containerfile"))
	if final := stages[len(stages)-1]; final.from != "FROM base" || !strings.Contains(final.body, "COPY --from=security /overlay/ /\n") {
		t.Errorf("scan-base: the final stage must be FROM base and copy the security overlay, got %q", final.from)
	}
	// what make vuln-preflight scans before the build: the same base and overlay the images ship
	if !strings.Contains(read(t, "scan-base/Containerfile"), "\nFROM base AS updated-base\nCOPY --from=security /overlay/ /\n\n") {
		t.Error("scan-base: the updated-base stage must be the base with the security overlay and nothing else")
	}
	if !strings.Contains(read(t, "scan-base/Containerfile"), call+"/overlay\n") {
		t.Error("scan-base: the security stage must write /overlay")
	}
	hp := read(t, "honeypot/Containerfile")
	if !strings.Contains(hp, "COPY --from=base /var/lib/dpkg/status /target/status\n") ||
		!strings.Contains(hp, call+"/rootfs; \\\n    cp /rootfs/var/lib/dpkg/status /target/updated-status; \\\n") ||
		!strings.Contains(hp, "-o Dir::State::status=/target/updated-status ") || !strings.Contains(hp, "assemble.py debs /dl /target/updated-status /rootfs") {
		t.Error("honeypot: apt and assemble.py must work from the updated status, /target/status stays the base's (for the inventory)")
	}
	di := read(t, "../../.dockerignore")
	for _, f := range []string{"security-deb.sh", "security-debs.lock"} {
		if !strings.Contains(di, "\n!deploy/containers/"+f+"\n") {
			t.Errorf(".dockerignore must let deploy/containers/%s into the build context", f)
		}
	}
	for _, f := range []string{"../../scripts/dev/images-check.sh", "../../scripts/dev/honeypot-check.sh"} {
		text := read(t, f)
		if !strings.Contains(text, "done <deploy/containers/security-debs.lock\n") {
			t.Errorf("%s must check every package of security-debs.lock in the built image", f)
		}
		// no trigger runs over the overlay: every library the built image's ld.so.cache names must be where ldconfig finds it there
		if !strings.Contains(text, `ldconfig -p -C /tmp/ld.so.cache | grep " => " | sort >/tmp/now && [ -s /tmp/shipped ] && [ -z "$(comm -23 /tmp/shipped /tmp/now)" ]`) {
			t.Errorf("%s must compare the image's ld.so.cache with one ldconfig regenerates in it", f)
		}
	}
}

// security-deb.sh refuses, before any download and without creating its output, a malformed lock and a base that already has a pinned
// version or a newer one (the line must be retired, never downgrade the base), a base of another architecture, a package the base
// lacks, a package of the base built from a locked source that the lock leaves out, one hash twice for a package of one architecture
// (a hash pasted twice) and two hashes for a package for all architectures (it has one .deb). An empty lock gives the base's status as it
// is. Offline: every case ends before the network is reached. Needs dpkg (--compare-versions), as on CI's Ubuntu.
func TestSecurityDebRefusesBeforeDownloading(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg is not installed (Debian/Ubuntu only)")
	}
	debs := securityDebs(t)
	if len(debs) == 0 {
		t.Skip("security-debs.lock is empty")
	}
	d := debs[0]
	line := func(pkg, src, ver string) string {
		return strings.Join([]string{pkg, src, ver, d.snapshot, d.sha256AMD64, d.sha256ARM64}, " ") + "\n"
	}
	ok := "# a comment\n\n" + line("libfoo1", "foo", "1.2-1+deb13u1")
	stanza := func(pkg, arch, v, extra string) string {
		return "Package: " + pkg + "\nStatus: install ok installed\n" + extra + "Architecture: " + arch + "\nVersion: " + v + "\n\n"
	}
	run := func(lock, status string) (string, string, error) {
		dir := t.TempDir()
		lf, base, out := filepath.Join(dir, "lock"), filepath.Join(dir, "base"), filepath.Join(dir, "out")
		if err := os.WriteFile(lf, []byte(lock), 0o600); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(base, "var/lib/dpkg/status"), status, 0o644)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		//nolint:gosec // fixed argv: the repository's script and paths this test made
		b, err := exec.CommandContext(ctx, "sh", "security-deb.sh", lf, "amd64", base, out).CombinedOutput()
		return string(b), out, err
	}
	for _, c := range []struct{ name, lock, status, want string }{
		{"base at the pinned version", ok, stanza("libfoo-dev", "amd64", "1:1.0", "") + stanza("libfoo1", "amd64", "1.2-1+deb13u1", ""), "DEBIAN_IMAGE carries the fix"},
		{"base newer than the pin", ok, stanza("libfoo1", "amd64", "1.2-1+deb13u2", ""), "DEBIAN_IMAGE carries the fix"},
		{"a later line at the pinned version", ok + line("bar", "bar", "2.0-1"), stanza("libfoo1", "amd64", "1.0", "") + stanza("bar", "amd64", "2.0-1", ""), "DEBIAN_IMAGE carries the fix"},
		{"base of another architecture", ok, stanza("libfoo1", "arm64", "1.0", ""), "is not for amd64"},
		{"package matched as text, not as a regex", ok, stanza("libfoo1X", "amd64", "1.0", ""), "not in the base image's dpkg status"},
		{"a package of the same source left out", ok, stanza("libfoo1", "amd64", "1.0", "Source: foo\n") + stanza("foo-legacy", "amd64", "1.0", "Source: foo (1.0)\n"), "foo-legacy, built from foo"},
		{"five fields", "libfoo1 foo 1.2-1 " + d.snapshot + " " + d.sha256AMD64 + "\n", stanza("libfoo1", "amd64", "1.0", ""), "want 6 fields"},
		{"bad version", line("libfoo1", "foo", "1.2_1"), stanza("libfoo1", "amd64", "1.0", ""), "bad version"},
		{"bad hash", strings.Replace(ok, d.sha256AMD64, strings.ToUpper(d.sha256AMD64), 1), stanza("libfoo1", "amd64", "1.0", ""), "bad amd64 SHA-256"},
		{"a package twice", ok + line("libfoo1", "foo", "1.3-1"), stanza("libfoo1", "amd64", "1.0", ""), "in the lock twice"},
		{"one hash twice for a package of one architecture", strings.Replace(ok, d.sha256ARM64, d.sha256AMD64, 1), stanza("libfoo1", "amd64", "1.0", ""),
			"the amd64 and arm64 hashes are the same, though the base's libfoo1 is for amd64 only"},
		{"two hashes for a package for all architectures", ok, stanza("libfoo1", "all", "1.0", ""), "its amd64 and arm64 hashes must be the same"},
	} {
		b, out, err := run(c.lock, c.status)
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(b, c.want) {
			t.Errorf("%s: want exit 1 and %q, got %v: %s", c.name, c.want, err, b)
		}
		if strings.Contains(b, "http://") {
			t.Errorf("%s: tried a download: %s", c.name, b)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%s: the output folder exists (%v)", c.name, err)
		}
	}
	// an empty lock (every update retired): the base's status, unchanged, and nothing else
	base := stanza("libfoo1", "amd64", "1.0", "")
	b, out, err := run("# nothing pinned\n", base)
	if err != nil {
		t.Fatalf("empty lock: %v: %s", err, b)
	}
	if got, _ := os.ReadFile(filepath.Join(out, "var/lib/dpkg/status")); string(got) != base { //nolint:gosec // test: the temp folder the test made
		t.Errorf("empty lock: the status is %q, want the base's", got)
	}
	// the refusal of a fixed base names every place to clean up: the lock line and the notices
	for _, place := range []string{"(1) deploy/containers/security-debs.lock", "(2) THIRD_PARTY_NOTICES.md"} {
		if !strings.Contains(read(t, "security-deb.sh"), place) {
			t.Errorf("security-deb.sh's refusal must name %q", place)
		}
	}
}

// writeFile writes a test file, its folders first, with exactly the mode given (whatever the umask; os.ModeSetuid included). A folder
// whose mode the test relies on is made first with mkdirMode.
func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode.Perm()); err != nil { //nolint:gosec // G703: a path under the test's temp folder
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// mkdirMode makes a test folder (and its parents, 0750) and sets exactly this mode on it.
func mkdirMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// security-deb.sh takes a package whose files outside /usr are what the base already has, so dpkg would leave them as they are: a
// conffile byte-identical to the base's (not written; the status records its md5sum, as dpkg does) and a directory of the same mode,
// with the base's own maintainer scripts. It refuses, after the download, a changed conffile, a conffile of another mode, a file
// outside /usr that is not a conffile, a directory of another mode or that the base lacks, conffiles that are not the base's, a base
// conffile with a flag, a changed or new maintainer script, a path the new version drops, a symlink out of /usr or outside it, a sticky
// file, a setuid file outside /usr, and a setuid file under /usr unless the base has it with the same mode and owner (taken only then,
// which needs root to build a root-owned base; as another user the same case is refused). A package the base holds for all
// architectures (one _all.deb, one hash twice) is taken like one for amd64. The .deb is built here with dpkg-deb and served by a local HTTP proxy (apt-helper honours http_proxy): nothing leaves
// the machine. Needs dpkg, dpkg-deb and apt-helper, as on CI's Ubuntu.
func TestSecurityDebTakesOnlyWhatTheBaseAlreadyHas(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"dpkg", "dpkg-deb", "/usr/lib/apt/apt-helper"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed (Debian/Ubuntu only)", tool)
		}
	}
	const (
		conf    = "a=1\n"
		confMD5 = "d5e29449b9e66d5b4bb0d6ce48fbbcb1" // md5sum of conf
		script  = "#!/bin/sh\nexit 0\n"
	)
	// the base: libfoo1 1.0-1 with the conffile /etc/foo.conf, the folder /var/cache/foo (0700) and a postinst
	mkBase := func(base string) {
		mkdirMode(t, filepath.Join(base, "etc"), 0o755)
		writeFile(t, filepath.Join(base, "etc/foo.conf"), conf, 0o644)
		mkdirMode(t, filepath.Join(base, "var"), 0o755)
		mkdirMode(t, filepath.Join(base, "var/cache"), 0o755)
		mkdirMode(t, filepath.Join(base, "var/cache/foo"), 0o700)
		writeFile(t, filepath.Join(base, "var/lib/dpkg/status"), "Package: libfoo1\nStatus: install ok installed\nArchitecture: amd64\nMulti-Arch: same\n"+
			"Source: foo\nVersion: 1.0-1\nConffiles:\n /etc/foo.conf "+confMD5+"\nDescription: test\n a library\n\n", 0o644)
		writeFile(t, filepath.Join(base, "var/lib/dpkg/info/libfoo1:amd64.list"),
			"/.\n/etc\n/etc/foo.conf\n/usr\n/usr/lib\n/usr/lib/libfoo.so.1\n/usr/lib/libfoo.so\n/var\n/var/cache\n/var/cache/foo\n", 0o644)
		writeFile(t, filepath.Join(base, "var/lib/dpkg/info/libfoo1:amd64.postinst"), script, 0o755)
	}
	// the update: the same conffile, folder and postinst, a new library, and a symlink that goes up and stays in /usr (like ld.so)
	mkRoot := func(root string) {
		mkdirMode(t, filepath.Join(root, "DEBIAN"), 0o755) // dpkg-deb refuses a control folder below 0755
		mkdirMode(t, root, 0o755)
		writeFile(t, filepath.Join(root, "DEBIAN/control"), "Package: libfoo1\nSource: foo\nVersion: 1.0-1+deb13u1\nArchitecture: amd64\n"+
			"Multi-Arch: same\nMaintainer: Test <test@example.org>\nDescription: test\n a library\n", 0o644)
		writeFile(t, filepath.Join(root, "DEBIAN/conffiles"), "/etc/foo.conf\n", 0o644)
		writeFile(t, filepath.Join(root, "DEBIAN/postinst"), script, 0o755)
		mkdirMode(t, filepath.Join(root, "etc"), 0o755)
		writeFile(t, filepath.Join(root, "etc/foo.conf"), conf, 0o644)
		mkdirMode(t, filepath.Join(root, "usr"), 0o755)
		mkdirMode(t, filepath.Join(root, "usr/lib"), 0o755)
		mkdirMode(t, filepath.Join(root, "usr/lib64"), 0o755)
		writeFile(t, filepath.Join(root, "usr/lib/libfoo.so.1"), "new\n", 0o644)
		symlink(t, "libfoo.so.1", filepath.Join(root, "usr/lib/libfoo.so"))
		symlink(t, "../lib/libfoo.so.1", filepath.Join(root, "usr/lib64/ld.so"))
		mkdirMode(t, filepath.Join(root, "var"), 0o755)
		mkdirMode(t, filepath.Join(root, "var/cache"), 0o755)
		mkdirMode(t, filepath.Join(root, "var/cache/foo"), 0o700)
	}
	env := []string{}
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); !strings.HasSuffix(strings.ToLower(k), "_proxy") {
			env = append(env, e)
		}
	}
	// runArch builds the update for amd64 or for all architectures (then the base holds it for all, with no Multi-Arch: same)
	runArch := func(arch string, change func(base, root string)) (string, string) {
		dir := t.TempDir()
		file := "libfoo1_1.0-1+deb13u1_" + arch + ".deb"
		base, root, deb, out := filepath.Join(dir, "base"), filepath.Join(dir, "root"), filepath.Join(dir, file), filepath.Join(dir, "out")
		mkBase(base)
		mkRoot(root)
		if arch == "all" {
			for _, f := range []string{filepath.Join(base, "var/lib/dpkg/status"), filepath.Join(root, "DEBIAN/control")} {
				text := strings.Replace(string(must(os.ReadFile(f))), "Architecture: amd64\nMulti-Arch: same\n", "Architecture: all\n", 1) //nolint:gosec // test: the temp folder
				writeFile(t, f, text, 0o644)
			}
			for _, m := range []string{"list", "postinst"} {
				info := filepath.Join(base, "var/lib/dpkg/info")
				if err := os.Rename(filepath.Join(info, "libfoo1:amd64."+m), filepath.Join(info, "libfoo1."+m)); err != nil {
					t.Fatal(err)
				}
			}
		}
		change(base, root)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		//nolint:gosec // fixed argv: dpkg-deb on folders this test made
		if b, err := exec.CommandContext(ctx, "dpkg-deb", "--root-owner-group", "-Zgzip", "--build", root, deb).CombinedOutput(); err != nil {
			t.Fatalf("dpkg-deb --build: %v: %s", err, b)
		}
		body, err := os.ReadFile(deb) //nolint:gosec // test: the file this test built
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		other := strings.Repeat("0", 64)
		if arch == "all" {
			other = fmt.Sprintf("%x", sum)
		}
		lock := fmt.Sprintf("libfoo1 foo 1.0-1+deb13u1 20261208T173612Z %x %s\n", sum, other)
		if err := os.WriteFile(filepath.Join(dir, "lock"), []byte(lock), 0o600); err != nil { //nolint:gosec // G703: the test's temp folder, a fixed name
			t.Fatal(err)
		}
		// the proxy: the .deb for its pool path on deb.debian.org, nothing else
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Host != "deb.debian.org" || r.URL.Path != "/debian-security/pool/updates/main/f/foo/"+file {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(body)
		}))
		defer proxy.Close()
		//nolint:gosec // fixed argv: the repository's script and paths this test made
		cmd := exec.CommandContext(ctx, "sh", "security-deb.sh", filepath.Join(dir, "lock"), "amd64", base, out)
		cmd.Env = append(env, "http_proxy="+proxy.URL)
		b, err := cmd.CombinedOutput()
		if err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 1 {
				t.Fatalf("security-deb.sh: want exit 0 or 1, got %v: %s", err, b)
			}
			return "exit 1: " + string(b), out
		}
		return string(b), out
	}
	run := func(change func(base, root string)) (string, string) { return runArch("amd64", change) }

	// accepted: only /usr and the dpkg database are written; the status keeps the conffile's md5sum, before Description as dpkg writes it
	b, out := run(func(_, _ string) {})
	if strings.HasPrefix(b, "exit 1: ") || !strings.Contains(b, "libfoo1 1.0-1 -> 1.0-1+deb13u1 (amd64)") {
		t.Fatalf("an update whose conffile and folders are the base's: want it laid over the base, got %s", b)
	}
	if got, err := os.ReadFile(filepath.Join(out, "usr/lib/libfoo.so.1")); err != nil || string(got) != "new\n" { //nolint:gosec // test: the temp folder
		t.Errorf("usr/lib/libfoo.so.1: %q, %v", got, err)
	}
	if got, err := os.Readlink(filepath.Join(out, "usr/lib64/ld.so")); err != nil || got != "../lib/libfoo.so.1" {
		t.Errorf("usr/lib64/ld.so: %q, %v", got, err)
	}
	for _, p := range []string{"etc", "var/cache"} {
		if _, err := os.Lstat(filepath.Join(out, p)); !os.IsNotExist(err) {
			t.Errorf("%s is in the output (%v): nothing outside /usr but the dpkg database may be written", p, err)
		}
	}
	st := string(must(os.ReadFile(filepath.Join(out, "var/lib/dpkg/status")))) //nolint:gosec // test: the temp folder
	if want := "Package: libfoo1\nStatus: install ok installed\nSource: foo\nVersion: 1.0-1+deb13u1\n"; !strings.Contains(st, want) {
		t.Errorf("status: want %q in %q", want, st)
	}
	if want := "Conffiles:\n /etc/foo.conf " + confMD5 + "\nDescription: test\n"; !strings.Contains(st, want) {
		t.Errorf("status: want %q in %q", want, st)
	}
	for _, f := range []string{"postinst", "conffiles", "list"} {
		if _, err := os.Stat(filepath.Join(out, "var/lib/dpkg/info/libfoo1:amd64."+f)); err != nil {
			t.Errorf("info file libfoo1:amd64.%s: %v", f, err)
		}
	}

	member := "a member is not a plain root-owned directory, file or relative symlink into /usr"
	for _, c := range []struct {
		name   string
		change func(base, root string)
		want   string
	}{
		{"a changed conffile", func(_, root string) { writeFile(t, filepath.Join(root, "etc/foo.conf"), "a=2\n", 0o644) },
			"the conffile /etc/foo.conf differs from the base's"},
		{"a conffile of another mode", func(_, root string) { writeFile(t, filepath.Join(root, "etc/foo.conf"), conf, 0o600) },
			"the conffile /etc/foo.conf has another mode than the base's"},
		{"a file outside /usr that is no conffile, though the base's own", func(base, root string) {
			writeFile(t, filepath.Join(base, "etc/other"), "x\n", 0o644)
			writeFile(t, filepath.Join(root, "etc/other"), "x\n", 0o644)
		}, "/etc/other is a file outside /usr that is not a conffile"},
		{"a folder of another mode", func(_, root string) { mkdirMode(t, filepath.Join(root, "var/cache/foo"), 0o755) },
			"the directory /var/cache/foo is drwxr-xr-x, the base's is drwx------"},
		{"a folder the base lacks", func(_, root string) { mkdirMode(t, filepath.Join(root, "opt"), 0o755) },
			"/opt is outside /usr and not a directory of the base"},
		{"a new conffile", func(base, root string) {
			writeFile(t, filepath.Join(base, "etc/new.conf"), conf, 0o644)
			writeFile(t, filepath.Join(root, "etc/new.conf"), conf, 0o644)
			writeFile(t, filepath.Join(root, "DEBIAN/conffiles"), "/etc/foo.conf\n/etc/new.conf\n", 0o644)
		}, "are not the base's"},
		{"a base conffile with a flag", func(base, _ string) {
			p := filepath.Join(base, "var/lib/dpkg/status")
			writeFile(t, p, strings.Replace(string(must(os.ReadFile(p))), confMD5+"\n", confMD5+" obsolete\n", 1), 0o644) //nolint:gosec // test: the temp folder
		}, "carry a flag"},
		{"a changed maintainer script", func(_, root string) {
			writeFile(t, filepath.Join(root, "DEBIAN/postinst"), "#!/bin/sh\nldconfig\n", 0o755)
		}, "its postinst is not the base's"},
		{"a maintainer script the base lacks", func(_, root string) { writeFile(t, filepath.Join(root, "DEBIAN/preinst"), script, 0o755) },
			"its preinst is not the base's"},
		{"a path the new version drops", func(base, _ string) {
			p := filepath.Join(base, "var/lib/dpkg/info/libfoo1:amd64.list")
			writeFile(t, p, string(must(os.ReadFile(p)))+"/usr/lib/libfoo.so.0\n", 0o644) //nolint:gosec // test: the temp folder
		}, "drops what the base's has, which a COPY cannot delete: /usr/lib/libfoo.so.0"},
		{"an absolute symlink", func(_, root string) { symlink(t, "/etc/passwd", filepath.Join(root, "usr/lib/abs")) }, member},
		{"a relative symlink out of /usr", func(_, root string) { symlink(t, "../../etc/passwd", filepath.Join(root, "usr/lib/up")) }, member},
		{"a symlink outside /usr", func(_, root string) { symlink(t, "../usr/lib/libfoo.so.1", filepath.Join(root, "etc/link")) },
			"/etc/link is a symlink outside /usr"},
		{"a setuid file the base lacks", func(_, root string) { writeFile(t, filepath.Join(root, "usr/lib/suid"), "x\n", 0o755|os.ModeSetuid) },
			"/usr/lib/suid is setuid, setgid or not owned by root:root, and the base has no regular file there"},
		{"a setuid file over the base's plain one", func(base, root string) {
			writeFile(t, filepath.Join(base, "usr/lib/suid"), "x\n", 0o755)
			writeFile(t, filepath.Join(root, "usr/lib/suid"), "x\n", 0o755|os.ModeSetuid)
		}, "/usr/lib/suid is -rwsr-xr-x root/root in the .deb, the base's is -rwxr-xr-x "},
		{"a setgid file the base has setuid", func(base, root string) {
			writeFile(t, filepath.Join(base, "usr/lib/suid"), "x\n", 0o755|os.ModeSetuid)
			writeFile(t, filepath.Join(root, "usr/lib/suid"), "x\n", 0o755|os.ModeSetgid)
		}, "/usr/lib/suid is -rwxr-sr-x root/root in the .deb, the base's is -rwsr-xr-x "},
		{"a setuid file outside /usr, though the base's own", func(base, root string) {
			writeFile(t, filepath.Join(base, "etc/suid"), "x\n", 0o755|os.ModeSetuid)
			writeFile(t, filepath.Join(root, "etc/suid"), "x\n", 0o755|os.ModeSetuid)
		}, member},
		{"a sticky file", func(_, root string) { writeFile(t, filepath.Join(root, "usr/lib/sticky"), "x\n", 0o644|os.ModeSticky) }, member},
	} {
		if b, _ := run(c.change); !strings.HasPrefix(b, "exit 1: ") || !strings.Contains(b, c.want) {
			t.Errorf("%s: want exit 1 and %q, got %s", c.name, c.want, b)
		}
	}

	// a setuid file the base has with the same mode and owner (passwd's /usr/bin/passwd): taken with its mode, as root; as another
	// user the base's copy is that user's, not root's, so the same update is refused on the owner
	b, out = run(func(base, root string) {
		writeFile(t, filepath.Join(base, "usr/lib/suid"), "x\n", 0o755|os.ModeSetuid)
		writeFile(t, filepath.Join(root, "usr/lib/suid"), "y\n", 0o755|os.ModeSetuid)
	})
	if os.Geteuid() == 0 {
		if strings.HasPrefix(b, "exit 1: ") {
			t.Fatalf("a setuid file the base has with the same mode and owner: want it laid over the base, got %s", b)
		}
		if fi, err := os.Stat(filepath.Join(out, "usr/lib/suid")); err != nil || fi.Mode() != 0o755|os.ModeSetuid {
			t.Errorf("usr/lib/suid in the output: %v, %v; want -rwsr-xr-x", fi, err)
		}
	} else if !strings.HasPrefix(b, "exit 1: ") || !strings.Contains(b, "/usr/lib/suid is -rwsr-xr-x root/root in the .deb, the base's is -rwsr-xr-x ") {
		t.Errorf("a setuid file the base has with the same mode but another owner: want exit 1 on the owner, got %s", b)
	}

	// a package for all architectures: the _all.deb, one hash twice, the info files without :<arch>
	b, out = runArch("all", func(_, _ string) {})
	if strings.HasPrefix(b, "exit 1: ") || !strings.Contains(b, "libfoo1 1.0-1 -> 1.0-1+deb13u1 (amd64)") {
		t.Fatalf("an update for all architectures: want it laid over the base, got %s", b)
	}
	st = string(must(os.ReadFile(filepath.Join(out, "var/lib/dpkg/status")))) //nolint:gosec // test: the temp folder
	if want := "Package: libfoo1\nStatus: install ok installed\nSource: foo\nVersion: 1.0-1+deb13u1\nArchitecture: all\n"; !strings.Contains(st, want) {
		t.Errorf("status: want %q in %q", want, st)
	}
	for _, f := range []string{"postinst", "list"} {
		if _, err := os.Stat(filepath.Join(out, "var/lib/dpkg/info/libfoo1."+f)); err != nil {
			t.Errorf("info file libfoo1.%s: %v", f, err)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/knt048/vedette/host/api"
)

// Greenbone's own tags when a pinned image is gone (gbComposeUp).
//
// compose.yaml pins every image that runs Greenbone's code by the digest of its index (deploy/containers/pins.env), but Greenbone
// publishes only moving tags (stable, latest, edge, main-*) and removes an artifact from its registry about two weeks after a tag
// moves on (four of the twelve pins of one release were gone 16 days after they were taken). A box that has the pinned images
// keeps running them; a box that enables OpenVAS after that would never start it. So when compose up fails and compose's stderr says
// that a pinned digest is not in the registry (gbMissing), the host writes a third compose file, <state>/greenbone/compose.tags.yaml,
// which sets the image of every pinned service to Greenbone's own tag of the official file (the tag before the digest in
// compose.yaml, ":latest" where the official file names none), and runs up once more with the three files. Every pinned image goes
// to its tag together, even those still in the registry: gvmd, ospd-openvas, openvas-scanner and pg-gvm are released together and
// Greenbone's stable tags are the set it tests together; a mix of pinned and moved images is not. The decision is logged with the
// services, audited (greenbone_images_by_tag) and kept: every compose call of the host names the third file from then on (gbc),
// for as long as the file holds exactly what the host writes for the compose.yaml installed now (its SHA-256 is in the file's first
// line). A Vedette update that ships a new compose.yaml (new pins) therefore tries its pins again: the next up removes the stale file.
// The host never decides it from anything but compose's own failure on a pinned digest: a network or disk failure keeps the pins.
//
// Trust: this runs the official file as Greenbone publishes it (tags, no digests), from the same registry over TLS. It does not widen
// what the box trusts: the weekly feed update already pulls Greenbone's four feed data images by tag from this registry, and those
// write the vulnerability tests that the scanner executes; a registry able to serve a malicious tag could already reach the scanner
// that way. What the pins add (a reviewed, reproducible set) is lost only on a box where it can no longer be had. A later hardening,
// not part of this: verify Greenbone's cosign signatures (the registry carries a .sig tag beside each image) of every image, pinned,
// tagged and feed, before compose runs it. The data flow does not change (PRIVACY.md flow 16: the same registry, an image name and
// its tag or digest).

const (
	gbTagsName = "compose.tags.yaml" // in <state>/greenbone, beside the GMP password file
	gbTagsHead = "# vedette-host: Greenbone's own tags of the pinned images, for the compose.yaml of SHA-256 "
	gbTagsMax  = 64 << 10 // the third file is a few hundred bytes
	gbFileMax  = 1 << 20  // compose.yaml is about 10 KB
	// The head and the tail of a failed step's stderr that reach the log (gbStderr): compose prints the error last.
	gbErrHead = 1 << 10
	gbErrTail = 3 << 10
)

var (
	// gbPinnedRE is a pinned image of compose.yaml: Greenbone's repository, its tag (optional), the digest of its index.
	gbPinnedRE  = regexp.MustCompile(`^(` + regexp.QuoteMeta(gbRegistry) + `[a-z0-9][a-z0-9-]{0,63})(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@(sha256:[0-9a-f]{64})$`)
	gbServiceRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	gbDigestRE  = regexp.MustCompile(`sha256:[0-9a-f]{64}`)
)

// gbPin is one pinned service of compose.yaml: its pinned image, the same by Greenbone's tag, and the digest.
type gbPin struct {
	Service, Pinned, Tagged, Digest string
}

// gbPins reads the pinned images of compose.yaml, ordered by service. An image without a digest is one of the feed data images,
// which keep Greenbone's tag (compose.yaml says why). Anything pinned that is not Greenbone's refuses the whole file.
func gbPins(compose []byte) ([]gbPin, error) {
	var f struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(compose, &f); err != nil {
		return nil, fmt.Errorf("ops: read compose.yaml: %w", err)
	}
	var pins []gbPin
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range f.Services {
			if !yield(k) {
				return
			}
		}
	}) {
		image := f.Services[name].Image
		if !strings.Contains(image, "@") {
			continue
		}
		m := gbPinnedRE.FindStringSubmatch(image)
		if m == nil || !gbServiceRE.MatchString(name) {
			return nil, fmt.Errorf("ops: compose.yaml: the service %q pins an image that is not Greenbone's", name)
		}
		tag := m[2]
		if tag == "" {
			tag = ":latest"
		}
		pins = append(pins, gbPin{Service: name, Pinned: image, Tagged: m[1] + tag, Digest: m[3]})
	}
	if len(pins) == 0 {
		return nil, errors.New("ops: compose.yaml pins no image")
	}
	return pins, nil
}

// gbMissing names the pinned services whose digest compose's stderr reports as not in the registry: a line that holds one of the
// pinned digests and "not found" (Harbor, Greenbone's registry: "artifact community/<repo>@<digest> not found") or "manifest
// unknown" (the registry API's error code). The digests are matched as Greenbone's registry prints them, lower-case.
func gbMissing(stderr []byte, pins []gbPin) []string {
	var out []string
	for line := range strings.Lines(string(stderr)) {
		low := strings.ToLower(line)
		if !strings.Contains(low, "not found") && !strings.Contains(low, "manifest unknown") && !strings.Contains(low, "manifest_unknown") {
			continue
		}
		for _, d := range gbDigestRE.FindAllString(line, -1) {
			for _, p := range pins {
				if p.Digest == d && !slices.Contains(out, p.Service) {
					out = append(out, p.Service)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// gbTagsText is the third compose file for the compose.yaml of SHA-256 sum: the image of each pinned service by Greenbone's tag.
func gbTagsText(sum string, pins []gbPin) []byte {
	var b strings.Builder
	b.WriteString(gbTagsHead + sum + "\n")
	b.WriteString("# Greenbone no longer serves an image that file pins; these services run Greenbone's own tags instead. A newer compose.yaml\n")
	b.WriteString("# tries its pins again. Written by vedette-host, never edited by hand.\n")
	b.WriteString("services:\n")
	for _, p := range pins {
		b.WriteString("  " + p.Service + ":\n    image: " + p.Tagged + "\n")
	}
	return []byte(b.String())
}

// gbTagsPath is the third compose file in a state directory (the runner's validator names it from its own state directory).
func gbTagsPath(stateDir string) string { return filepath.Join(stateDir, gbPasswordDir, gbTagsName) }

// gbWithTags is a compose argv (gbComposeArgv's shape) with the third file after Vedette's override.
func gbWithTags(args []string, tags string) []string {
	out := slices.Clone(args[:7])
	out = append(out, "-f", tags)
	return append(out, args[7:]...)
}

// gbComposeRead reads the installed compose.yaml: its SHA-256 and its pins.
func (o *Ops) gbComposeRead() (string, []gbPin, error) {
	b, err := gbReadFile(o.path(gbComposeFile), gbFileMax)
	if err != nil {
		return "", nil, err
	}
	pins, err := gbPins(b)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), pins, nil
}

// gbTagsOn says whether the third file holds, byte for byte, what the host writes for the compose.yaml installed now.
func (o *Ops) gbTagsOn() bool {
	b, err := gbReadFile(gbTagsPath(o.cfg.StateDir), gbTagsMax)
	if err != nil {
		return false
	}
	sum, pins, err := o.gbComposeRead()
	return err == nil && string(b) == string(gbTagsText(sum, pins))
}

// gbc is a compose argv as this box runs it: with the third file once Greenbone's tags were decided for this compose.yaml.
func (o *Ops) gbc(args []string) []string {
	if o.gbTagsOn() {
		return gbWithTags(args, gbTagsPath(o.cfg.StateDir))
	}
	return args
}

// gbTagsStale removes a third file that no longer holds for the installed compose.yaml (a Vedette update brought new pins), so the
// up tries the pins again. Run at the start of an up.
func (o *Ops) gbTagsStale(ctx context.Context, logf func(string)) {
	tags := gbTagsPath(o.cfg.StateDir)
	if _, err := os.Lstat(tags); err != nil || o.gbTagsOn() {
		return
	}
	if err := os.Remove(tags); err != nil {
		o.log.ErrorContext(ctx, "greenbone: could not remove the earlier choice of Greenbone's tags", "file", tags, "error", err.Error())
		return
	}
	o.log.InfoContext(ctx, "greenbone: compose.yaml changed since Greenbone's tags were chosen; its pinned images are tried again", "file", tags)
	logf("compose.yaml has new image pins: OpenVAS starts from them again")
}

// gbComposeUp runs compose up -d (step names it on the page). When it fails because Greenbone's registry no longer has a pinned image
// and the tags are not on yet, it turns them on (gbTagsDecide) and runs up once more.
func (o *Ops) gbComposeUp(ctx context.Context, logf func(string), step string) error {
	_, stderr, code, err := o.gbStepE(ctx, gbUpLimit, binPodman, o.gbc(gbUpArgv())...)
	if err == nil && code != 0 && ctx.Err() == nil && !o.gbTagsOn() && o.gbTagsDecide(ctx, logf, stderr) {
		_, stderr, code, err = o.gbStepE(ctx, gbUpLimit, binPodman, o.gbc(gbUpArgv())...)
	}
	if err != nil || code != 0 {
		return o.gbFailed(ctx, step, code, err, stderr)
	}
	return nil
}

// gbTagsDecide writes the third file when stderr (of a failed compose up with the pins) names a pinned digest the registry does not
// have, logs and audits it, and says whether it did.
func (o *Ops) gbTagsDecide(ctx context.Context, logf func(string), stderr []byte) bool {
	sum, pins, err := o.gbComposeRead()
	if err != nil {
		o.log.ErrorContext(ctx, "greenbone: could not read the pins of compose.yaml", "error", err.Error())
		return false
	}
	missing := gbMissing(stderr, pins)
	if len(missing) == 0 {
		return false
	}
	dir, tags := o.stateFile(gbPasswordDir), gbTagsPath(o.cfg.StateDir)
	if err := privDir(dir, o.cfg.OwnerUID); err != nil {
		o.log.ErrorContext(ctx, "greenbone: could not write the choice of Greenbone's tags", "error", err.Error())
		return false
	}
	if err := writeFileAtomic(tags, gbTagsText(sum, pins), 0o600); err != nil {
		o.log.ErrorContext(ctx, "greenbone: could not write the choice of Greenbone's tags", "error", err.Error())
		return false
	}
	services, images := make([]string, 0, len(pins)), make([]string, 0, len(pins))
	for _, p := range pins {
		services = append(services, p.Service)
		images = append(images, p.Tagged)
	}
	o.log.WarnContext(ctx, "greenbone: pinned images are no longer in Greenbone's registry; every pinned service runs Greenbone's own tag instead, until compose.yaml changes",
		"missing", strings.Join(missing, " "), "services", strings.Join(services, " "), "compose_sha256", sum)
	o.note(api.CmdGreenboneUp, "greenbone_images_by_tag", map[string]any{"missing": missing, "services": services, "images": images, "compose_sha256": sum})
	logf("Greenbone's registry no longer has the pinned image of " + strings.Join(missing, ", ") + ": starting every OpenVAS image from Greenbone's own tag instead")
	return true
}

// gbStderr is a failed step's stderr for the log: at most gbErrHead bytes of its head and gbErrTail of its tail, valid UTF-8,
// control characters other than newline and tab replaced. The output is the program's: untrusted.
func gbStderr(b []byte) string {
	s := strings.TrimSpace(string(b))
	if n := len(s); n > gbErrHead+gbErrTail {
		s = s[:gbErrHead] + fmt.Sprintf("\n[%d bytes left out]\n", n-gbErrHead-gbErrTail) + s[n-gbErrTail:]
	}
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// gbReadFile reads a regular file of at most maxBytes bytes, never through a symlink.
func gbReadFile(name string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the host's own files
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("ops: %s is not a regular file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("ops: %s is larger than %d bytes", name, maxBytes)
	}
	return b, nil
}

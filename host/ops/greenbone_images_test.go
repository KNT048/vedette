package ops

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/host/server"
)

// OpenVAS: Greenbone's own tags when a pinned image is gone from its registry, what a failed step printed on stderr, and the cap
// of the scanner's log.

// gbNotes records the audit notes of the host.
type gbNotes struct {
	codes   []string
	details []map[string]any
}

func (n *gbNotes) Note(_, code string, detail map[string]any) error {
	n.codes = append(n.codes, code)
	n.details = append(n.details, detail)
	return nil
}

// shippedCompose puts the compose.yaml this repository ships in the world's fake root and returns its pins.
func (w *gbWorld) shippedCompose() []gbPin {
	w.t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "greenbone", "compose.yaml"))
	if err != nil {
		w.t.Fatal(err)
	}
	w.setCompose(b)
	pins, err := gbPins(b)
	if err != nil {
		w.t.Fatal(err)
	}
	return pins
}

func (w *gbWorld) setCompose(b []byte) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.base, gbComposeFile), b, 0o644); err != nil { //nolint:gosec // a fake compose file
		w.t.Fatal(err)
	}
}

func pinOf(pins []gbPin, service string) gbPin {
	for _, p := range pins {
		if p.Service == service {
			return p
		}
	}
	return gbPin{}
}

// The pins of the shipped compose.yaml: every image that runs code, with Greenbone's tag of the official file (":latest" where it
// names none), never a feed data image.
func TestGreenbonePinsOfTheShippedComposeFile(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "greenbone", "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pins, err := gbPins(b)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"gvmd": "gvmd:stable", "configure-openvas": "openvas-scanner:stable", "openvasd": "openvas-scanner:stable",
		"ospd-openvas": "ospd-openvas:stable", "pg-gvm": "pg-gvm:stable", "pg-gvm-migrator": "pg-gvm-migrator:stable",
		"redis-server": "redis-server:latest", "gpg-data": "gpg-data:latest", "gsa": "gsa:stable-slim", "gsad": "gsad:stable",
		"gvm-config": "gvm-config:latest", "nginx": "nginx:latest", "gvm-tools": "gvm-tools:latest", "openvas": "openvas-scanner:stable",
	}
	got := map[string]string{}
	for _, p := range pins {
		got[p.Service] = strings.TrimPrefix(p.Tagged, gbRegistry)
		if !strings.HasPrefix(p.Pinned, strings.SplitN(p.Tagged, ":", 2)[0]) || !strings.HasSuffix(p.Pinned, "@"+p.Digest) {
			t.Errorf("%s: pinned %q, tagged %q, digest %q do not belong together", p.Service, p.Pinned, p.Tagged, p.Digest)
		}
	}
	if len(got) != len(want) {
		t.Errorf("pins %v, want %v", got, want)
	}
	for s, tag := range want {
		if got[s] != tag {
			t.Errorf("%s: Greenbone's tag %q, want %q", s, got[s], tag)
		}
	}
	for _, s := range gbFeedServices {
		if _, ok := got[s]; ok {
			t.Errorf("the feed service %s is pinned", s)
		}
	}
}

// A compose.yaml whose pins are not Greenbone's (another registry, a service name of another shape) gives no tags at all.
func TestGreenbonePinsRefuseWhatIsNotGreenbones(t *testing.T) {
	t.Parallel()
	d := "@sha256:" + strings.Repeat("ab", 32)
	for name, text := range map[string]string{
		"other registry":   "services:\n  gvmd:\n    image: docker.io/library/nginx:stable" + d + "\n",
		"service name":     "services:\n  \"gvmd x\":\n    image: " + gbRegistry + "gvmd:stable" + d + "\n",
		"short digest":     "services:\n  gvmd:\n    image: " + gbRegistry + "gvmd:stable@sha256:abc\n",
		"no pinned images": "services:\n  notus-data:\n    image: " + gbRegistry + "notus-data\n",
		"not yaml":         "services: [\n",
	} {
		if pins, err := gbPins([]byte(text)); err == nil {
			t.Errorf("%s: pins %v, want a refusal", name, pins)
		}
	}
}

// Which failures of compose up mean "a pinned artifact is no longer in Greenbone's registry": only a line that names one of the
// pinned digests and says it is not there.
func TestGreenboneMissingPins(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "greenbone", "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pins, err := gbPins(b)
	if err != nil {
		t.Fatal(err)
	}
	scanner, gvmd := pinOf(pins, "openvasd").Digest, pinOf(pins, "gvmd").Digest
	other := "sha256:" + strings.Repeat("0", 64)
	for _, c := range []struct {
		name, stderr string
		want         []string
	}{
		{"harbor's answer", " openvasd Error unknown: artifact community/openvas-scanner@" + scanner + " not found\n", []string{"configure-openvas", "openvas", "openvasd"}},
		{"the registry's code", "Error response from daemon: " + gbRegistry + "gvmd@" + gvmd + ": manifest unknown\n", []string{"gvmd"}},
		{"upper case", "ERROR: GVMD@" + strings.ToUpper(gvmd[7:]) + " MANIFEST_UNKNOWN", nil}, // a digest is lower-case hex
		{"two", "artifact community/gvmd@" + gvmd + " not found\nartifact community/openvas-scanner@" + scanner + " not found\n", []string{"configure-openvas", "gvmd", "openvas", "openvasd"}},
		{"a digest that is not pinned", "artifact community/gvmd@" + other + " not found\n", nil},
		{"the network", "Error: pinging container registry registry.community.greenbone.net: dial tcp: i/o timeout\n", nil},
		{"a pinned digest, another error", "Error: writing blob " + gvmd + ": no space left on device\n", nil},
		{"not found on another line", "pulling " + gvmd + "\nError: container gvmd not found\n", nil},
		{"empty", "", nil},
	} {
		if got := gbMissing([]byte(c.stderr), pins); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A fresh box whose pinned scanner image Greenbone has removed: compose up fails on it, the host writes the third compose file with
// Greenbone's own tags of every pinned image, logs and audits it, and runs up once more with it. Every compose call from then on
// names the third file (the gvmd restart of gbLean, ps, the down, the feed update), until compose.yaml changes: a Vedette update
// with new pins tries the pins again.
func TestGreenboneUp_AGonePinStartsGreenbonesTagsOfTheWholeSet(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newGBWorld(t, ubuntu2604)
		w.socketOn = true
		notes := &gbNotes{}
		w.o.noteOnly = notes
		pins := w.shippedCompose()
		w.pinGone = pinOf(pins, "openvasd").Digest
		if err := w.up(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		tags := gbTagsPath(w.o.cfg.StateDir)
		up, upTags := gbP(gbUpArgv()), gbP(gbWithTags(gbUpArgv(), tags))
		c := w.Calls()
		if i := slices.Index(c, up); i < 0 || i+1 >= len(c) || c[i+1] != upTags || w.count(up) != 1 || w.count(upTags) != 1 {
			t.Fatalf("calls %q: want compose up with the pins once, then once with Greenbone's tags", c)
		}
		if i := slices.Index(c, upTags); slices.Contains(c[i+1:], gbP(gbPsArgv())) || !slices.Contains(c[i+1:], gbP(gbWithTags(gbPsArgv(), tags))) {
			t.Fatalf("calls %q: compose ps after the fallback must name the third file", c)
		}
		b, err := os.ReadFile(tags) //nolint:gosec // the test's own state directory
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pins {
			if !bytes.Contains(b, []byte("\n  "+p.Service+":\n    image: "+p.Tagged+"\n")) {
				t.Errorf("the third file does not run %s from %s:\n%s", p.Service, p.Tagged, b)
			}
		}
		if bytes.Contains(b, []byte("@sha256:")) || bytes.Count(b, []byte("image: ")) != len(pins) {
			t.Errorf("the third file names something else than the pinned services by tag:\n%s", b)
		}
		if st, err := os.Lstat(tags); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Errorf("the third file: %v %v, want closed to group and others", st, err)
		}
		if !strings.Contains(w.logs(), "no longer in Greenbone's registry") || !strings.Contains(w.logs(), "openvasd") || !strings.Contains(w.logs(), "gvmd") {
			t.Errorf("the log does not name the decision and the services: %s", w.logs())
		}
		if !slices.Equal(notes.codes, []string{"greenbone_images_by_tag"}) {
			t.Fatalf("audit notes %q", notes.codes)
		}
		if s, _ := notes.details[0]["services"].([]string); len(s) != len(pins) {
			t.Errorf("the note's services %v, want every pinned service", notes.details[0])
		}

		// Sticky for this compose.yaml: the next up, the down and the feed update all run with the third file, no try of the pins.
		w.calls = nil
		if err := w.up(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := w.down(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := w.o.gbOp(t.Context(), false, gbSyncLimit, func(ctx context.Context) error { return w.o.gbSyncFeed(ctx, nolog) }); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		for _, l := range w.Calls() {
			if strings.HasPrefix(l, "podman compose -p ") && !strings.Contains(l, " -f "+tags+" ") {
				t.Errorf("a compose call without the third file once it was decided: %s", l)
			}
		}
		if len(notes.codes) != 1 {
			t.Errorf("audit notes %q: the decision is noted once", notes.codes)
		}

		// A Vedette update with new pins: they are tried again; the third file is gone.
		w.pinGone, w.running = "", "gvmd\nospd-openvas\npg-gvm\nredis-server\nopenvasd\n" // the fake's compose up starts nothing the down stopped
		w.setCompose(append(append([]byte(nil), mustRead(t, filepath.Join(w.base, gbComposeFile))...), "# a newer release\n"...))
		w.calls = nil
		if err := w.up(t.Context()); err != nil {
			t.Fatalf("%v; calls %q; log %s", err, w.Calls(), w.logs())
		}
		synctest.Wait()
		if w.count(up) != 1 || w.count(upTags) != 0 {
			t.Fatalf("calls %q: a new compose.yaml must try its pins", w.Calls())
		}
		if _, err := os.Lstat(tags); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the third file of the earlier compose.yaml is still there: %v", err)
		}
	})
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A third file the host did not write for this compose.yaml (edited, or a symlink) is never used: the pins run.
func TestGreenboneUp_AThirdFileOfAnotherShapeIsNotUsed(t *testing.T) {
	t.Parallel()
	for _, c := range []string{"edited", "symlink"} {
		w := newGBWorld(t, ubuntu2604)
		w.socketOn = true
		pins := w.shippedCompose()
		tags := gbTagsPath(w.o.cfg.StateDir)
		if err := os.MkdirAll(filepath.Dir(tags), 0o700); err != nil {
			t.Fatal(err)
		}
		sum, _, err := w.o.gbComposeRead()
		if err != nil {
			t.Fatal(err)
		}
		good := gbTagsText(sum, pins)
		switch c {
		case "edited":
			if err := os.WriteFile(tags, bytes.Replace(good, []byte(":stable\n"), []byte(":edge\n"), 1), 0o600); err != nil {
				t.Fatal(err)
			}
		case "symlink":
			other := filepath.Join(t.TempDir(), "tags.yaml")
			if err := os.WriteFile(other, good, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, tags); err != nil {
				t.Fatal(err)
			}
		}
		if w.o.gbTagsOn() {
			t.Errorf("%s: the third file is taken", c)
		}
		if err := w.up(t.Context()); err != nil {
			t.Fatal(err)
		}
		if w.count(gbP(gbUpArgv())) != 1 {
			t.Errorf("%s: calls %q, want compose up with the pins", c, w.Calls())
		}
		w.o.gbResyncStopNow()
	}
}

// Any other failure of compose up is not a reason to leave the pins: one try, and the box log has what compose printed.
func TestGreenboneUp_AnotherFailureIsLoggedWithWhatComposePrinted(t *testing.T) {
	t.Parallel()
	w := newGBWorld(t, ubuntu2604)
	w.socketOn = true
	w.shippedCompose()
	w.upStderr = "Error response from daemon: rootlessport listen tcp 0.0.0.0:80: bind: address already in use\n"
	var f *server.Failure
	if err := w.up(t.Context()); !errors.As(err, &f) || !strings.Contains(f.Message, "The box log has the details") {
		t.Fatalf("%v, want the up's failure", err)
	}
	if w.count(gbP(gbUpArgv())) != 1 || slices.ContainsFunc(w.Calls(), func(l string) bool { return strings.Contains(l, gbTagsName) }) {
		t.Fatalf("calls %q: want one compose up with the pins", w.Calls())
	}
	if _, err := os.Lstat(gbTagsPath(w.o.cfg.StateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a third file after another failure: %v", err)
	}
	if !strings.Contains(w.logs(), "address already in use") {
		t.Fatalf("the log does not have compose's stderr: %s", w.logs())
	}
}

// What a failed step printed on stderr reaches the log, bounded (its head and its tail); the login's never does.
func TestGreenboneStderrIsLoggedBounded(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, in    string
		has, hasNot []string
		maxLen      int
	}{
		{"short", "Error: no such image\n", []string{"Error: no such image"}, nil, 64},
		{"long", "HEAD-LINE\n" + strings.Repeat("progress line\n", 2000) + "the real error at the end\n",
			[]string{"HEAD-LINE", "the real error at the end", "bytes left out"}, nil, gbErrHead + gbErrTail + 64},
		{"control characters", "red \x1b[31merror\x1b[0m\x00 end", []string{"red ?[31merror?[0m? end"}, []string{"\x1b", "\x00"}, 64},
		{"invalid utf-8", "bad \xff\xfe byte", []string{"bad ?"}, []string{"\xff"}, 64},
	} {
		got := gbStderr([]byte(c.in))
		for _, s := range c.has {
			if !strings.Contains(got, s) {
				t.Errorf("%s: %q does not hold %q", c.name, got, s)
			}
		}
		for _, s := range c.hasNot {
			if strings.Contains(got, s) {
				t.Errorf("%s: %q holds %q", c.name, got, s)
			}
		}
		if len(got) > c.maxLen {
			t.Errorf("%s: %d bytes, want at most %d", c.name, len(got), c.maxLen)
		}
	}
	// the login step: its output is dropped where the step runs, whatever logs it later
	w := newGBWorld(t, ubuntu2604)
	w.logins = -1
	_, stderr, code, err := w.o.gbStepE(t.Context(), time.Minute, binPodman, gbLoginArgv(gbTestPW)...)
	if err != nil || code == 0 || stderr != nil {
		t.Fatalf("the login step: stderr %q code %d err %v, want its stderr dropped", stderr, code, err)
	}
	w.mu.Lock()
	w.loginStderr = "password " + gbTestPW + " refused"
	w.mu.Unlock()
	_, stderr, _, _ = w.o.gbStepE(t.Context(), time.Minute, binPodman, gbLoginArgv(gbTestPW)...)
	if stderr != nil {
		t.Fatalf("the login step kept its stderr %q", stderr)
	}
	// a failed systemctl step, as an example of the others: its stderr is in the log
	w.socketStartStderr = "Failed to start podman.socket: Unit podman.socket is masked."
	if err := w.up(t.Context()); err == nil {
		t.Fatal("a socket that does not start is not a failure")
	}
	if !strings.Contains(w.logs(), "Unit podman.socket is masked") || strings.Contains(w.logs(), gbTestPW) {
		t.Fatalf("log: %s", w.logs())
	}
}

// ---- the scanner's log ----

func writeSize(t *testing.T, name string, size int64) {
	t.Helper()
	f, err := os.Create(name) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil { // sparse: the size is what counts
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func sizeOf(t *testing.T, name string) int64 {
	t.Helper()
	st, err := os.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// The truncation in place: only a regular file of one name, never through a symlink the container planted, never blocking on a FIFO.
func TestGreenboneLogTruncate(t *testing.T) {
	t.Parallel()
	const bound = 1 << 20
	for _, c := range []struct {
		name    string
		make    func(t *testing.T, dir, file string) (outside string)
		cut     bool
		wantErr bool
		after   int64 // the size of the log after, -1: not looked at
	}{
		{"missing", func(*testing.T, string, string) string { return "" }, false, false, -1},
		{"under the bound", func(t *testing.T, _, f string) string { writeSize(t, f, bound); return "" }, false, false, bound},
		{"over the bound", func(t *testing.T, _, f string) string { writeSize(t, f, bound+1); return "" }, true, false, 0},
		{"a symlink to a host file", func(t *testing.T, _, f string) string {
			out := filepath.Join(t.TempDir(), "shadow")
			writeSize(t, out, 2*bound)
			if err := os.Symlink(out, f); err != nil {
				t.Fatal(err)
			}
			return out
		}, false, true, -1},
		{"a dangling symlink", func(t *testing.T, _, f string) string {
			if err := os.Symlink(filepath.Join(t.TempDir(), "new"), f); err != nil {
				t.Fatal(err)
			}
			return ""
		}, false, true, -1},
		{"a hard link", func(t *testing.T, dir, f string) string {
			out := filepath.Join(dir, "other")
			writeSize(t, out, 2*bound)
			if err := os.Link(out, f); err != nil {
				t.Fatal(err)
			}
			return out
		}, false, true, -1},
		{"a FIFO", func(t *testing.T, _, f string) string {
			if err := syscall.Mkfifo(f, 0o666); err != nil {
				t.Fatal(err)
			}
			return ""
		}, false, true, -1},
		{"a directory", func(t *testing.T, _, f string) string {
			if err := os.Mkdir(f, 0o755); err != nil { //nolint:gosec // what a container could make
				t.Fatal(err)
			}
			return ""
		}, false, true, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			file := filepath.Join(dir, gbLogName)
			outside := c.make(t, dir, file)
			var before int64
			if outside != "" {
				before = sizeOf(t, outside)
			}
			size, cut, err := gbLogTruncate(file, bound)
			if cut != c.cut || (err != nil) != c.wantErr {
				t.Fatalf("cut %t err %v, want cut %t, an error %t", cut, err, c.cut, c.wantErr)
			}
			if c.cut && size != bound+1 {
				t.Errorf("size before %d, want %d", size, bound+1)
			}
			if c.after >= 0 && sizeOf(t, file) != c.after {
				t.Errorf("size after %d, want %d", sizeOf(t, file), c.after)
			}
			if outside != "" && sizeOf(t, outside) != before {
				t.Errorf("the file behind the link changed: %d → %d", before, sizeOf(t, outside))
			}
		})
	}
}

// A writer that opened the log in append mode (as gvm-libs does) goes on at the new end after the truncation, without a hole.
func TestGreenboneLogTruncateKeepsAnAppendingWriter(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), gbLogName)
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o666) //nolint:gosec // what the scanner does
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(bytes.Repeat([]byte("x"), 4096)); err != nil {
		t.Fatal(err)
	}
	if _, cut, err := gbLogTruncate(file, 1024); !cut || err != nil {
		t.Fatalf("cut %t err %v", cut, err)
	}
	if _, err := f.WriteString("after\n"); err != nil {
		t.Fatal(err)
	}
	if got := string(mustRead(t, file)); got != "after\n" {
		t.Fatalf("the log holds %q after the truncation, want only the new line", got)
	}
}

// At every up, and every gbLogEvery while OpenVAS runs, the host looks at the scanner's log in its volume and empties it past the
// bound, with one log line; the down ends the looks.
func TestGreenboneUp_CapsTheScannerLogWhileOpenVASRuns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newGBWorld(t, ubuntu2604)
		w.socketOn = true
		log := filepath.Join(w.logDir, gbLogName)
		writeSize(t, log, gbLogMax+1)
		if err := w.up(t.Context()); err != nil {
			t.Fatal(err)
		}
		if sizeOf(t, log) != 0 {
			t.Fatalf("the log is %d bytes after up", sizeOf(t, log))
		}
		c := w.Calls()
		if i := slices.Index(c, gbP(gbUpArgv())); i < 0 || i+1 >= len(c) || c[i+1] != gbP(gbLogMountArgv()) {
			t.Fatalf("calls %q: want the look at the log right after compose up", c)
		}
		if n := strings.Count(w.logs(), "the scanner's log passed its bound"); n != 1 || !strings.Contains(w.logs(), "size_before=67108865") {
			t.Fatalf("%d log lines: %s", n, w.logs())
		}
		writeSize(t, log, gbLogMax)
		<-time.After(gbLogEvery + time.Second)
		synctest.Wait()
		if sizeOf(t, log) != gbLogMax {
			t.Fatal("a log at the bound was emptied")
		}
		writeSize(t, log, 2*gbLogMax)
		<-time.After(gbLogEvery)
		synctest.Wait()
		if sizeOf(t, log) != 0 || strings.Count(w.logs(), "the scanner's log passed its bound") != 2 {
			t.Fatalf("the periodic look did not empty the log: %d bytes; %s", sizeOf(t, log), w.logs())
		}
		if err := w.down(t.Context()); err != nil {
			t.Fatal(err)
		}
		looks := w.count(gbP(gbLogMountArgv()))
		writeSize(t, log, 2*gbLogMax)
		<-time.After(3 * gbLogEvery)
		synctest.Wait()
		if w.count(gbP(gbLogMountArgv())) != looks || sizeOf(t, log) != 2*gbLogMax {
			t.Fatal("the looks went on after the down")
		}
	})
}

// A volume podman does not have, or a mountpoint of another shape, is not a failure of the up and touches nothing.
func TestGreenboneUp_TheLogLookNeverFailsTheUp(t *testing.T) {
	t.Parallel()
	for _, mount := range []string{"", "relative/_data", "/var/lib/../../etc", "/a\n/b"} {
		w := newGBWorld(t, ubuntu2604)
		w.socketOn = true
		w.logDir = mount
		if err := w.up(t.Context()); err != nil {
			t.Fatalf("%q: %v", mount, err)
		}
		w.o.gbResyncStopNow()
	}
}

// gbResyncStopNow ends the background work of a test's up (the re-sync of the login and the looks at the log).
func (o *Ops) gbResyncStopNow() {
	o.gbMu.Lock()
	defer o.gbMu.Unlock()
	if o.gbResyncStop != nil {
		o.gbResyncStop()
		o.gbResyncStop = nil
	}
	if o.gbLogStop != nil {
		o.gbLogStop()
		o.gbLogStop = nil
	}
}

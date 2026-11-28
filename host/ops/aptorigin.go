package ops

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/host/api"
)

// The archive each installed package version comes from (GET /v1/state/packages, Archive and RepoHost): apt keeps the package list
// of every archive it reads in /var/lib/apt/lists, one file per archive, component and architecture
// ("archive.example.org_debian_dists_stable_main_binary-amd64_Packages"), next to the archive's Release file, whose Origin field
// names who publishes it ("Debian", "Ubuntu", a vendor's or a PPA's own label). A version that one or more lists of one Origin hold
// is that archive's; a version no list holds (a .deb installed by hand, a version the archive no longer lists) or that lists of
// different Origins hold has none. This is how apt-cache policy and ubuntu-security-status tell where a version comes from. Files
// only, no process; a list that cannot be read is skipped, so the package list never depends on it.

// aptListsDir is apt's list directory under the root.
const aptListsDir = "var/lib/apt/lists"

// Bounds of the read: the lists of a few dozen archives; a file or a line beyond them is skipped.
const (
	maxAptLists     = 256
	maxAptListBytes = 512 << 20
	maxAptLine      = 1 << 20
	maxReleaseLines = 200
)

// pkgKey is one installed package version.
type pkgKey struct{ name, version string }

// aptSource is where one version comes from; conflict says lists of different Origins hold it.
type aptSource struct {
	origin, host string
	conflict     bool
}

// withArchives fills Archive and RepoHost of the installed packages in list from apt's lists. ctx stops the read between files.
func (o *Ops) withArchives(ctx context.Context, list []api.Package) {
	want := make(map[pkgKey]bool, len(list))
	for _, p := range list {
		want[pkgKey{p.Name, p.Version}] = true
	}
	found := o.aptSources(ctx, want)
	for i, p := range list {
		if s, ok := found[pkgKey{p.Name, p.Version}]; ok && !s.conflict {
			list[i].Archive, list[i].RepoHost = s.origin, s.host
		}
	}
}

// aptSources reads apt's package lists for the versions in want.
func (o *Ops) aptSources(ctx context.Context, want map[pkgKey]bool) map[pkgKey]aptSource {
	dir := o.path(aptListsDir)
	files, err := filepath.Glob(filepath.Join(dir, "*_Packages"))
	if err != nil || len(files) == 0 {
		return nil
	}
	slices.Sort(files)
	if len(files) > maxAptLists {
		files = files[:maxAptLists]
	}
	out := map[pkgKey]aptSource{}
	for _, f := range files {
		if ctx.Err() != nil {
			return out
		}
		origin := releaseOrigin(f)
		host := listHost(filepath.Base(f))
		if origin == "" {
			continue // an archive that names no publisher says nothing about who built its packages
		}
		readList(f, want, func(k pkgKey) {
			s, ok := out[k]
			switch {
			case !ok:
				out[k] = aptSource{origin: origin, host: host}
			case s.origin != origin:
				s.conflict = true
				out[k] = s
			}
		})
	}
	return out
}

// listHost is the host a list file was fetched from: apt names the file after the archive's address with "/" as "_", the user and
// password left out, a port as "%3a<port>". "" when it is no host name.
func listHost(base string) string {
	h, _, _ := strings.Cut(base, "_")
	h, _, _ = strings.Cut(h, "%")
	return observe.URLHost(h)
}

// releaseOrigin is the Origin of the archive a list file belongs to: the InRelease or Release file of the longest prefix of the list's
// name (the suite's, "…_dists_stable_InRelease"; a flat archive's own), "" when there is none or it names no Origin.
func releaseOrigin(list string) string {
	prefix := strings.TrimSuffix(list, "_Packages")
	for {
		for _, name := range []string{prefix + "_InRelease", prefix + "_Release"} {
			if o, ok := readOrigin(name); ok {
				return o
			}
		}
		i := strings.LastIndexByte(filepath.Base(prefix), '_')
		if i < 0 {
			return ""
		}
		prefix = prefix[:len(prefix)-len(filepath.Base(prefix))+i]
	}
}

// readOrigin reads the Origin field of a Release file (a clear-signed InRelease too: the fields come after its header). ok is false when
// the file cannot be opened.
func readOrigin(name string) (origin string, ok bool) {
	f, err := os.Open(name) //nolint:gosec // a file of apt's list directory, found by its fixed name pattern
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), maxAptLine)
	for n := 0; n < maxReleaseLines && sc.Scan(); n++ {
		if v, found := bytes.CutPrefix(sc.Bytes(), []byte("Origin:")); found {
			return strings.TrimSpace(string(v)), true
		}
	}
	return "", true
}

// readList calls hit for each stanza of a Packages file whose Package and Version are in want. A file too big or with a line too long
// is read up to there.
func readList(name string, want map[pkgKey]bool, hit func(pkgKey)) {
	f, err := os.Open(name) //nolint:gosec // a file of apt's list directory, found by its fixed name pattern
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > maxAptListBytes {
		return
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxAptLine)
	var k pkgKey
	done := func() {
		if k.name != "" && want[k] {
			hit(k)
		}
		k = pkgKey{}
	}
	for sc.Scan() {
		line := sc.Bytes()
		switch {
		case len(line) == 0:
			done()
		case bytes.HasPrefix(line, []byte("Package:")):
			k.name = strings.TrimSpace(string(line[len("Package:"):]))
		case bytes.HasPrefix(line, []byte("Version:")):
			k.version = strings.TrimSpace(string(line[len("Version:"):]))
		}
	}
	done()
}

package ops

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// GET /v1/state/packages (INV-9): the box's own package list for the inventory. One fixed dpkg-query, no shell, no
// argument from the request; the structure is parsed fail-closed: a line without its 8 fields, a status dpkg does not
// have, too many lines, no installed package, a cut output or a failed exit and the whole read fails (core keeps what it
// had). An installed package whose own fields break dpkg's rules is left out, counted and logged (parsePackages). A
// package half-way through an install or removal (apt running, or an interrupted run) makes the list no snapshot of the
// box: 409 packages_changing, which core reads as "keep the list, read again next time".

// argsDpkgQueryList is the one dpkg-query of the package list: tab-separated name, version, architecture, source
// package, its source version, status, homepage and maintainer, one package per line (dpkg-query reads the \t and \n escapes of the format
// itself). The maintainer is last: it is the packager's free text, so a tab in it stays inside its own field.
var argsDpkgQueryList = []string{"-W", `-f=${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Status}\t${Homepage}\t${Maintainer}\n`}

// pkgFields is the number of fields of one line of argsDpkgQueryList.
const pkgFields = 8

// maxPackagesOutput bounds dpkg-query's output: MaxPackages lines of at most about 800 bytes.
const maxPackagesOutput = 16 << 20

var (
	// debPkgNameRE is Debian policy 5.6.1 (dpkg enforces it): lower case, digits, + - ., at least two characters,
	// starting alphanumeric ("g++" ends with "+", so this is not apt's pkgNameRE).
	debPkgNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	// debVersionRE is a Debian version as dpkg stores it: [epoch:]upstream[-revision] in its own characters.
	debVersionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~:-]{0,127}$`)
	debArchRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// dpkgStatuses are the values of ${db:Status-Status} (dpkg-query(1), dpkg's lib/dpkg/pkg-namevalue.c); onDisk are the
// ones whose files are installed (a package waiting on triggers is fully unpacked and configured); changing are the
// states dpkg leaves a package in while it unpacks, configures or removes it.
var (
	dpkgStatuses = []string{"not-installed", "config-files", "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending", "installed"}
	onDisk       = []string{"installed", "triggers-awaited", "triggers-pending"}
	changing     = []string{"half-installed", "unpacked", "half-configured"}
)

// errPackagesChanging is parsePackages' answer when a package is half-way through dpkg: the list is no reliable picture of
// the box, so it is not sent at all (core keeps the last good one).
var errPackagesChanging = errors.New("dpkg is installing or removing packages")

func (o *Ops) readPackages(ctx context.Context) (any, error) {
	res, code, err := o.exec(ctx, binDpkgQuery, argsDpkgQueryList...)
	switch {
	case err != nil:
		return nil, fmt.Errorf("dpkg-query: %w", err)
	case code != 0:
		return nil, fmt.Errorf("dpkg-query exited %d", code)
	case res.Truncated:
		return nil, errors.New("dpkg-query printed more than the bound")
	}
	list, dropped, err := parsePackages(res.Stdout)
	if errors.Is(err, errPackagesChanging) {
		return nil, server.NewReadError(http.StatusConflict, api.CodePackagesChanging, "dpkg is installing or removing packages; read the list again later.")
	}
	if err != nil {
		return nil, err
	}
	if dropped > 0 {
		o.log.WarnContext(ctx, "packages: installed packages with a name, version or architecture outside dpkg's rules were left out", "dropped", dropped, "listed", len(list))
	}
	o.withArchives(ctx, list)
	return api.PackagesState{Packages: list}, nil
}

// packageLines are the lines of argsDpkgQueryList's output, one per package: dpkg keeps a Homepage or Maintainer written over
// several lines and dpkg-query prints it as stored, so a line that starts with a space or a tab (dpkg's continuation line) belongs
// to the line before it, joined by a space. A package line never starts with one: it starts with the package name.
func packageLines(out []byte) [][]byte {
	var lines [][]byte
	for _, l := range bytes.Split(out, []byte("\n")) {
		if n := len(lines); n > 0 && len(l) > 0 && (l[0] == ' ' || l[0] == '\t') {
			lines[n-1] = slices.Concat(lines[n-1], []byte(" "), l[1:])
			continue
		}
		lines = append(lines, l)
	}
	if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
		lines = lines[:n-1]
	}
	return lines
}

// parsePackages reads argsDpkgQueryList's output. The structure fails closed (a line without at least 8 fields, an unknown
// status, no installed package, too many): then it returns no list at all. A package in a changing state gives
// errPackagesChanging (after the structure of every line has been checked). One installed package whose name, version,
// architecture, source or differing source version does not pass dpkg's rules (an old third-party package, a very long version) is left out and
// counted in dropped, so it cannot hide the rest of the box; its text is never used. Of the homepage only its host is kept,
// of the maintainer only the domain of its address (core/observe URLHost, MailDomain): never a person's name or address.
func parsePackages(out []byte) (list []api.Package, dropped int, err error) {
	list = []api.Package{}
	inFlux := false
	lines := packageLines(out)
	if len(lines) > api.MaxPackages*2 { // installed or not: dpkg's database itself is bounded too
		return nil, 0, errors.New("dpkg-query listed too many packages")
	}
	for i, l := range lines {
		f := bytes.SplitN(l, []byte("\t"), pkgFields)
		if len(f) != pkgFields {
			return nil, 0, fmt.Errorf("dpkg-query line %d has %d fields", i+1, len(f))
		}
		name, version, arch, source, status := string(f[0]), string(f[1]), string(f[2]), string(f[3]), string(f[5])
		sourceVersion := string(f[4])
		if sourceVersion == version {
			sourceVersion = ""
		}
		if !slices.Contains(dpkgStatuses, status) {
			return nil, 0, fmt.Errorf("dpkg-query line %d has an unknown status", i+1)
		}
		if slices.Contains(changing, status) {
			inFlux = true
		}
		if !slices.Contains(onDisk, status) {
			continue
		}
		if !debPkgNameRE.MatchString(name) || !debVersionRE.MatchString(version) || !debArchRE.MatchString(arch) ||
			(source != "" && !debPkgNameRE.MatchString(source)) ||
			(sourceVersion != "" && !debVersionRE.MatchString(sourceVersion)) { // never sent blank: the binary's would be compared
			dropped++
			continue
		}
		list = append(list, api.Package{Name: name, Version: version, Arch: arch, Source: source, SourceVersion: sourceVersion,
			HomepageHost: observe.URLHost(string(f[6])), MaintainerDomain: observe.MailDomain(string(f[7]))})
	}
	switch {
	case inFlux:
		return nil, 0, errPackagesChanging
	case len(list) == 0:
		return nil, 0, errors.New("dpkg-query listed no installed package")
	case len(list) > api.MaxPackages:
		return nil, 0, errors.New("dpkg-query listed too many packages")
	}
	slices.SortFunc(list, func(a, b api.Package) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Arch, b.Arch)) })
	return list, dropped, nil
}

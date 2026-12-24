package findings

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// pkgRead is how one function reads a package name: its kind, and how many reads of a row's package name it makes, pinned: a
// swInfo.pkgSrc (the name the distribution's data is read under), a Software.PkgSource (a row's own binary or source name), and a
// call of a helper that returns one name (ownPackage, distroWaitOf). One read more or less is a change to classify again.
type pkgRead struct {
	kind                string
	pkgSrc, src, helper int
}

// pkgReaders classifies every function (and package-level function value, as "var name") that reads a package name. On the Red Hat
// family the row that stands for the binaries of one source rpm carries their names too (pkgAlso), and a rule that reads only the
// row's own name misses a fix, a statement or a triage listed under a part. Kinds:
//   - group: hands a row with pkgAlso to the group's reading (sourcenames.go) before its own single-name reading;
//   - names: reads every name (pkgNames, withPkg);
//   - rows: reads the raw rows to group them (sourceparts.go);
//   - raw: names each row's own package by design (the feeds' scope, DevicePackages: every binary keeps its rows);
//   - build: what it reads does not depend on the name on the Red Hat family (the build: rpmOwn, a vendor's origin, a kernel's
//     source), or it uses only whether the row is the distribution's own build;
//   - label: names one package by design (one wait, one label per group: the row's own name);
//   - present: only checks that a package is known;
//   - set: sets the reading of the row;
//   - other: never reached for a row that stands for a group (an upstream build, the AI's identity, Debian's kernel images, rows
//     the matcher reads apart from the groups).
//
// A new reader is classified here with its counts, or the test fails.
var pkgReaders = map[string]pkgRead{
	"newSWInfo":          {kind: "set", pkgSrc: 4, src: 1},
	"swInfoOn":           {kind: "set", pkgSrc: 1},
	"pkgNames":           {kind: "names", pkgSrc: 3},
	"withPkg":            {kind: "names", pkgSrc: 1},
	"distroVerdict":      {kind: "group", pkgSrc: 2},
	"distroSpeaks":       {kind: "group", helper: 1},
	"distroWaitsOn":      {kind: "group", pkgSrc: 1},
	"distroSilence":      {kind: "group", pkgSrc: 2},
	"distroCandidates":   {kind: "names", pkgSrc: 1},
	"speakIndex":         {kind: "names", pkgSrc: 1},
	"distroMissedOf":     {kind: "names", helper: 1},
	"ownPackage":         {kind: "build", pkgSrc: 2}, // its name: the row's own, counted under it (distroMissedOf reads every name); its ok: the build
	"judgeOf":            {kind: "build", pkgSrc: 1, helper: 1},
	"distroDecides":      {kind: "build", pkgSrc: 2},
	"judge":              {kind: "build", pkgSrc: 2},
	"rowVerdict":         {kind: "build", pkgSrc: 1}, // a kernel the distribution signed (signedKernel); its rows come named by the caller
	"upstreamPackage":    {kind: "build", src: 2},
	"kernelPart":         {kind: "build", src: 1},
	"distroWaitOf":       {kind: "label", pkgSrc: 2}, // DistroWait.Package: one wait per group, under the row's own name (possible.go groups by it)
	"row":                {kind: "label", helper: 1}, // the wait it records (distroWaitOf)
	"lineAffectedSaid":   {kind: "label", pkgSrc: 1}, // the update a line's evidence names
	"name":               {kind: "label", src: 1},    // exploitedNames: the names a list entry is matched by, for the coverage report
	"runsElsewhereAlone": {kind: "present", pkgSrc: 1},
	"rpmBinary":          {kind: "rows", src: 1},
	"rpmStand":           {kind: "rows", src: 4},
	"unnamedBinary":      {kind: "rows", src: 2},
	"rpmPkgOf":           {kind: "raw", src: 1},
	"apkPkgOf":           {kind: "raw", src: 2},
	"debPkg":             {kind: "raw", src: 3},
	"rhelUnlisted":       {kind: "names", pkgSrc: 1}, // its name in the sentence: the row's own; the fixes of other releases: every name
	"streamJudge":        {kind: "other", pkgSrc: 2}, // Ubuntu Pro's streams: an Ubuntu row, never one that stands for a group
	"streamKeys":         {kind: "other", pkgSrc: 1}, // the same
	"distroUnlisted":     {kind: "other", pkgSrc: 1}, // a distribution whose data names the source: the Red Hat family's data asks (silenceAsks)
	"builtRelease":       {kind: "other", pkgSrc: 2}, // never a distribution whose data asks (silenceAsks), the only one with grouped rows
	"lineProduct":        {kind: "other", src: 1},    // the build a package's name names, read by the line verdicts for an upstream build only (a vendor's own .deb)
	"shownPkg":           {kind: "other", pkgSrc: 1}, // a deb row's own source package: the Red Hat family's rows never carry a source version
	"fixedInSoftware":    {kind: "other", pkgSrc: 1}, // the same
	"distroNative":       {kind: "other", src: 2},    // an upstream build's row (upstreamBuild), never grouped
	"metaQueryOf":        {kind: "other", src: 1},    // the identity from package metadata, not the distribution's data
	"installedKernel":    {kind: "other", src: 3},    // Ubuntu's and Debian's kernel images
	"sameInstallation":   {kind: "other", src: 2},    // two rows of deviceSoftware, where a part never is
}

// pkgReadCount is what one function reads (scanPkgReads); also: it reads pkgAlso.
type pkgReadCount struct {
	pkgSrc, src, helper int
	also                bool
}

// scanPkgReads counts the package-name reads of every function and package-level function value of files.
func scanPkgReads(files []*ast.File) map[string]pkgReadCount {
	out := map[string]pkgReadCount{}
	visit := func(name string, n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			c := out[name]
			switch x := n.(type) {
			case *ast.SelectorExpr:
				switch x.Sel.Name {
				case "pkgSrc":
					c.pkgSrc++
				case "PkgSource":
					c.src++
				case "pkgAlso":
					c.also = true
				default:
					return true
				}
			case *ast.CallExpr:
				id, ok := x.Fun.(*ast.Ident)
				if !ok || id.Name != "ownPackage" && id.Name != "distroWaitOf" {
					return true
				}
				c.helper++
			default:
				return true
			}
			out[name] = c
			return true
		})
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body != nil {
					visit(d.Name.Name, d.Body)
				}
			case *ast.GenDecl: // package-level values: a function literal, or one inside a composite (a distribution's adapter)
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, v := range vs.Values {
						name := vs.Names[min(i, len(vs.Names)-1)].Name
						visit("var "+name, v)
					}
				}
			}
		}
	}
	for name, c := range out {
		if c.pkgSrc == 0 && c.src == 0 && c.helper == 0 {
			delete(out, name) // reads pkgAlso only (the group's own code)
		}
	}
	return out
}

// checkPkgReads compares reads with table: every reader classified with its counts, every classified function still a reader, every
// "group" function reading pkgAlso.
func checkPkgReads(reads map[string]pkgReadCount, table map[string]pkgRead) []string {
	var errs []string
	for name, c := range reads {
		r, ok := table[name]
		switch {
		case !ok:
			errs = append(errs, fmt.Sprintf("%s reads a package name and is not classified in pkgReaders: read every name of a group (pkgNames) or say why one name is right", name))
		case c.pkgSrc != r.pkgSrc || c.src != r.src || c.helper != r.helper:
			errs = append(errs, fmt.Sprintf("%s (%s) now reads pkgSrc %d, PkgSource %d, one-name helpers %d times, classified with %d, %d, %d: classify the new read",
				name, r.kind, c.pkgSrc, c.src, c.helper, r.pkgSrc, r.src, r.helper))
		case r.kind == "group" && !c.also:
			errs = append(errs, fmt.Sprintf("%s is classified as handing a group to its reading but never reads pkgAlso", name))
		}
	}
	for name := range table {
		if _, ok := reads[name]; !ok {
			errs = append(errs, fmt.Sprintf("%s is classified in pkgReaders but reads no package name: remove it", name))
		}
	}
	slices.Sort(errs)
	return errs
}

// Every non-test file of the module is parsed: each function that reads a package name is classified with the reads it makes.
func TestDistroPackageReadsKnowTheGroup(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	for _, e := range checkPkgReads(scanPkgReads(files), pkgReaders) {
		t.Error(e)
	}
}

// The check catches what a review found it missed: one more name-dependent read in a function already classified (here as build),
// and a package-level function value that reads a name.
func TestDistroPackageReadsCatchANewRead(t *testing.T) {
	t.Parallel()
	const src = `package findings
func probe(in swInfo, s Software) bool { return in.pkgSrc != "" && s.PkgSource == in.pkgSrc }
var adapter = &distroData{source: func(s Software) string { return s.PkgSource }}
`
	f, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	errs := checkPkgReads(scanPkgReads([]*ast.File{f}), map[string]pkgRead{"probe": {kind: "build", pkgSrc: 1, src: 1}})
	if len(errs) != 2 || !strings.HasPrefix(errs[0], "probe (build) now reads pkgSrc 2") || !strings.HasPrefix(errs[1], "var adapter reads a package name") {
		t.Errorf("errors %q, want the extra read in probe and the unclassified package-level value", errs)
	}
	if errs := checkPkgReads(scanPkgReads([]*ast.File{f}), map[string]pkgRead{"probe": {kind: "build", pkgSrc: 2, src: 1}, "var adapter": {kind: "raw", src: 1}}); len(errs) != 0 {
		t.Errorf("classified with its reads: %q", errs)
	}
}

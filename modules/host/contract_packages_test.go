package host_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// INV-9: GET /v1/state/packages lists the packages whose files are on the box, from one fixed dpkg-query, read-only:
// no lock, no command, no argument from the request. The output is parsed fail-closed.
func TestContract_INV9_PackagesAreTheBoxsDpkgList(t *testing.T) {
	t.Parallel()
	e := startSys(t)
	e.m.RuleText("dpkg-query", "${Package}", strings.Join([]string{
		"openssh-server\t1:9.6p1-3ubuntu13.5\tamd64\topenssh\t\tinstalled\thttps://www.openssh.com/\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>",
		"g++\t4:13.2.0-7ubuntu1\tamd64\tgcc-defaults\t\tinstalled\t\t",
		"libc6\t2.39-0ubuntu8.4\ti386\tglibc\t\ttriggers-pending\t\t",
		"libc6\t2.39-0ubuntu8.4\tamd64\tglibc\t\tinstalled\t\t",
		"man-db\t2.12.0-4build2\tamd64\tman-db\t\ttriggers-awaited\t\t",
		"oldpkg\t1.0-1\tall\toldpkg\t\tconfig-files\t\t", // removed, configuration left: not on the box
		// a vendor's package: its maintainer is free text (a tab in it stays in its field); only the domain of the address is kept
		"acme-widget\t2.1.0-1\tamd64\tacme-widget\t\tinstalled\thttps://user@www.example.com:8443/widget\tJane\tDoe <jane@Example.com>",
		"",
	}, "\n"), 0, "", "")
	// apt's lists: the archive each installed version comes from, named by the Release file next to the list
	e.m.WriteRoot("var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Ubuntu\nLabel: Ubuntu\n")
	e.m.WriteRoot("var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble-updates_main_binary-amd64_Packages",
		"Package: openssh-server\nVersion: 1:9.6p1-3ubuntu13.5\n\nPackage: man-db\nVersion: 2.12.0-4build1\n")
	e.m.WriteRoot("var/lib/apt/lists/repo.example.com%3a8443_apt_dists_stable_Release", "Origin: Acme Repo\n")
	e.m.WriteRoot("var/lib/apt/lists/repo.example.com%3a8443_apt_dists_stable_main_binary-amd64_Packages", "Package: acme-widget\nVersion: 2.1.0-1\n")
	e.m.WriteRoot("var/lib/apt/lists/mirror.example.net_dists_stable_Release", "Origin: Other\n") // holds the same libc6 as another Origin: not decided
	e.m.WriteRoot("var/lib/apt/lists/mirror.example.net_dists_stable_main_binary-i386_Packages", "Package: libc6\nVersion: 2.39-0ubuntu8.4\n")
	e.m.WriteRoot("var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble-updates_main_binary-i386_Packages", "Package: libc6\nVersion: 2.39-0ubuntu8.4\n")
	st, err := e.h.Client.StatePackages(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := []api.Package{
		{Name: "acme-widget", Version: "2.1.0-1", Arch: "amd64", Source: "acme-widget", MaintainerDomain: "example.com", HomepageHost: "www.example.com",
			Archive: "Acme Repo", RepoHost: "repo.example.com"},
		{Name: "g++", Version: "4:13.2.0-7ubuntu1", Arch: "amd64", Source: "gcc-defaults"},
		{Name: "libc6", Version: "2.39-0ubuntu8.4", Arch: "amd64", Source: "glibc"},
		{Name: "libc6", Version: "2.39-0ubuntu8.4", Arch: "i386", Source: "glibc"},
		{Name: "man-db", Version: "2.12.0-4build2", Arch: "amd64", Source: "man-db"}, // the archive lists another version: none
		{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.5", Arch: "amd64", Source: "openssh", MaintainerDomain: "lists.ubuntu.com", HomepageHost: "www.openssh.com",
			Archive: "Ubuntu", RepoHost: "archive.ubuntu.com"},
	}
	if !slices.Equal(st.Packages, want) {
		t.Fatalf("packages %+v", st.Packages)
	}
	calls := e.m.Calls("dpkg-query")
	if len(calls) != 1 || len(calls[0]) != 2 || calls[0][0] != "-W" || !strings.HasPrefix(calls[0][1], "-f=${Package}") {
		t.Fatalf("dpkg-query calls %q", calls)
	}
	if code, _ := rawGet(t, e.h, "/v1/state/packages?name=x"); code != 400 {
		t.Errorf("a query string answered %d", code)
	}
}

// One line that is not a package, an unknown status or no installed package at all: the whole read fails (500), so core keeps the
// list it had instead of storing half of one or emptying it.
func TestContract_INV9_PackagesFailClosed(t *testing.T) {
	t.Parallel()
	for name, out := range map[string]string{
		"a field missing":   "bash\t5.2-1\tamd64\tbash\t\tinstalled\tx\n",
		"only bad names":    "Bash\t5.2-1\tamd64\tbash\t\tinstalled\t\t\n",
		"only bad versions": "bash\t5.2 1\tamd64\tbash\t\tinstalled\t\t\n",
		// over the 16 MiB bound of the runner in fewer packages than MaxPackages, so only the cut output refuses it
		"cut output": strings.Repeat("bash"+strings.Repeat("x", 100)+"\t5."+strings.Repeat("1", 100)+"\tamd64\tbash"+strings.Repeat("x", 100)+
			"\t\tinstalled\thttps://www.example.com/"+strings.Repeat("x", 900)+"\t\n", 18000),
		"unknown status": "bash\t5.2-1\tamd64\tbash\t\tgone\t\t\n",
		"none installed": "bash\t5.2-1\tamd64\tbash\t\tconfig-files\t\t\n",
		"empty":          "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := startSys(t)
			e.m.RuleText("dpkg-query", "${Package}", out, 0, "", "")
			if code, body := rawGet(t, e.h, "/v1/state/packages"); code != 500 || strings.Contains(string(body), "bash") {
				t.Fatalf("%d %s", code, body)
			}
		})
	}
	e := startSys(t)
	e.m.RuleText("dpkg-query", "${Package}", "bash\t5.2-1\tamd64\tbash\t\tinstalled\t\t\n", 2, "", "")
	if code, _ := rawGet(t, e.h, "/v1/state/packages"); code != 500 {
		t.Errorf("a failing dpkg-query answered %d", code)
	}
}

// One installed package whose name or version breaks dpkg's rules is left out (and logged), not the whole box.
func TestContract_INV9_AnOddPackageDoesNotHideTheRest(t *testing.T) {
	t.Parallel()
	e := startSys(t)
	e.m.RuleText("dpkg-query", "${Package}", "bash\t5.2-1\tamd64\tbash\t\tinstalled\t\t\nOld_Tool\t1.0\tamd64\tOld_Tool\t\tinstalled\t\t\n", 0, "", "")
	st, err := e.h.Client.StatePackages(t.Context())
	if err != nil || len(st.Packages) != 1 || st.Packages[0].Name != "bash" {
		t.Fatalf("packages %+v, %v; want bash only", st.Packages, err)
	}
}

// While apt runs (or after an interrupted run) a package is half-installed, unpacked or half-configured: the list is no
// snapshot of the box, so the read answers 409 packages_changing (no list, no 500) and core keeps the last good one.
func TestContract_INV9_PackagesMidChangeAreRetryable(t *testing.T) {
	t.Parallel()
	for _, st := range []string{"half-installed", "unpacked", "half-configured"} {
		t.Run(st, func(t *testing.T) {
			t.Parallel()
			e := startSys(t)
			e.m.RuleText("dpkg-query", "${Package}", "bash\t5.2-1\tamd64\tbash\t\tinstalled\t\t\nzsh\t5.9-6\tamd64\tzsh\t\t"+st+"\t\t\n", 0, "", "")
			if code, body := rawGet(t, e.h, "/v1/state/packages"); code != 409 || !strings.Contains(string(body), api.CodePackagesChanging) || strings.Contains(string(body), "bash") {
				t.Fatalf("%d %s", code, body)
			}
		})
	}
}

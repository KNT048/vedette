package agentintake

import (
	"strings"
	"testing"

	"github.com/go-faster/jx"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/observe"
)

// An apt archive's Origin label is written by whoever publishes the archive: a label that names the distribution says the
// distribution built the package only when the archive is read from one of the distribution's own hosts (an exact host, or a host
// under one at a dot boundary). Anywhere else the label proves nothing either way (a third party's archive, or a local mirror or
// caching proxy of the real one), so the origin is not known; a label that does not name the distribution is another party's
// whatever the host. Synthetic hosts and labels only.
func TestArchiveLabelCountsOnlyOnTheDistributionsOwnHosts(t *testing.T) {
	t.Parallel()
	origin := func(distro, archive, repo string) string {
		r := row{"name": "acme-widget", "version": "2.1.0-1", "arch": "amd64", "archive": archive, "repo": repo}
		items, _ := mapPackages(withDistro(map[string][]row{"deb_packages": {r}}, distro), 10)
		if len(items) != 1 {
			t.Fatalf("%d items for %v", len(items), r)
		}
		return items[0].Meta.Origin
	}
	cases := []struct {
		name, distro, archive, repo, want string
	}{
		{"the main archive", "ubuntu", "Ubuntu", "archive.ubuntu.com", observe.OriginDistribution},
		{"a country mirror of the main archive", "ubuntu", "Ubuntu", "xx.archive.ubuntu.com", observe.OriginDistribution},
		{"a cloud region's mirror of the main archive", "ubuntu", "Ubuntu", "region-1.cloud.archive.ubuntu.com", observe.OriginDistribution},
		{"the security archive", "ubuntu", "Ubuntu", "security.ubuntu.com", observe.OriginDistribution},
		{"the archive of other architectures", "ubuntu", "Ubuntu", "ports.ubuntu.com", observe.OriginDistribution},
		{"the extended security archive", "ubuntu", "UbuntuESMApps", "esm.ubuntu.com", observe.OriginDistribution},
		{"a host name in capitals with a final dot", "ubuntu", "Ubuntu", "Archive.Ubuntu.COM.", observe.OriginDistribution},
		{"the Debian archive", "debian", "Debian", "deb.debian.org", observe.OriginDistribution},
		{"the Debian security archive", "debian", "Debian", "security.debian.org", observe.OriginDistribution},
		{"a Debian country mirror", "debian", "Debian", "ftp.xx.debian.org", observe.OriginDistribution},
		{"Debian backports", "debian", "Debian Backports", "deb.debian.org", observe.OriginDistribution},

		{"a third party's archive labelled as the distribution's", "ubuntu", "Ubuntu", "repo.example.com", ""},
		{"a third party's archive labelled as Debian's", "debian", "Debian", "apt.example.net", ""},
		{"a corporate mirror of the real archive", "ubuntu", "Ubuntu", "mirror.corp.example", ""},
		{"a caching proxy at an address", "ubuntu", "Ubuntu", "192.0.2.10", ""},
		{"no host known", "ubuntu", "Ubuntu", "", ""},
		{"an official host's name with another domain after it", "ubuntu", "Ubuntu", "archive.ubuntu.com.evil.example", ""},
		{"an official host's name without a dot boundary", "ubuntu", "Ubuntu", "evilarchive.ubuntu.com", ""},
		{"another label of the official domain", "ubuntu", "Ubuntu", "people.ubuntu.com", ""},
		{"a Debian country mirror's form with more labels", "debian", "Debian", "ftp.evil.xx.debian.org", ""},
		{"another distribution's official host", "ubuntu", "Ubuntu", "deb.debian.org", ""},
		{"a distribution without a host row", "kali", "Kali", "http.kali.example", ""},

		{"a vendor's label on an official host", "ubuntu", "LP-PPA-example-widget", "archive.ubuntu.com", observe.OriginVendor},
		{"another distribution's label on an official host", "ubuntu", "Debian", "security.ubuntu.com", observe.OriginVendor},
		{"a vendor's label on its own host", "ubuntu", "Acme Repo", "repo.example.com", observe.OriginVendor},
		{"a vendor's label, no host known", "debian", "Acme Repo", "", observe.OriginVendor},
	}
	for _, c := range cases {
		if got := origin(c.distro, c.archive, c.repo); got != c.want {
			t.Errorf("%s (%s on %q, %s): %q, want %q", c.name, c.archive, c.repo, c.distro, got, c.want)
		}
	}
}

// Who built a package is told from what the package database records, against the device's own distribution: the same rule for every
// package, with synthetic packages only. The distribution's archive or its rpm Vendor say distribution; another archive or Vendor says
// vendor, with its domain kept; nothing, or only a maintainer domain (the distribution's or not), says not known.
func TestPackageOrigin(t *testing.T) {
	t.Parallel()
	deb := func(distro string, r row) observe.PkgMeta {
		items, _ := mapPackages(withDistro(map[string][]row{"deb_packages": {r}}, distro), 10)
		if len(items) != 1 {
			t.Fatalf("%d items for %v", len(items), r)
		}
		return items[0].Meta
	}
	rpm := func(distro string, r row) observe.PkgMeta {
		items, _ := mapPackages(map[string][]row{"os_version": {{"platform": distro}}, "rpm_packages": {r}}, 10)
		if len(items) != 1 {
			t.Fatalf("%d items for %v", len(items), r)
		}
		return items[0].Meta
	}
	widget := func(extra map[string]string) row {
		r := row{"name": "acme-widget", "version": "2.1.0-1", "arch": "amd64"}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	cases := []struct {
		name string
		got  observe.PkgMeta
		want observe.PkgMeta
	}{
		{"the distribution's archive", deb("debian", widget(map[string]string{"archive": "Debian", "repo": "deb.debian.org", "maintainer": "Jane Doe <jane@example.org>"})),
			observe.PkgMeta{Origin: observe.OriginDistribution, Archive: "Debian", Repo: "deb.debian.org", Maint: "example.org"}},
		{"the distribution's security archive", deb("ubuntu", widget(map[string]string{"archive": "UbuntuESM", "repo": "esm.ubuntu.com"})),
			observe.PkgMeta{Origin: observe.OriginDistribution, Archive: "UbuntuESM", Repo: "esm.ubuntu.com"}},
		{"a maintainer of the distribution, no archive", deb("debian", widget(map[string]string{"maintainer": "Example Team <team+pkg@lists.debian.org>"})),
			observe.PkgMeta{Maint: "lists.debian.org"}},
		{"a vendor's archive", deb("ubuntu", widget(map[string]string{"archive": "Acme Repo", "repo": "repo.example.com", "maintainer": "Acme Packagers <pkg@example.com>", "homepage": "https://www.example.com/widget"})),
			observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Acme Repo", Repo: "repo.example.com", Maint: "example.com", Home: "www.example.com"}},
		{"a rebuild of the distribution's source in another archive", deb("ubuntu", widget(map[string]string{"archive": "LP-PPA-example-widget", "maintainer": "lists.ubuntu.com"})),
			observe.PkgMeta{Origin: observe.OriginVendor, Archive: "LP-PPA-example-widget", Maint: "lists.ubuntu.com"}},
		{"another distribution's archive", deb("ubuntu", widget(map[string]string{"archive": "Debian"})),
			observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Debian"}},
		{"only a domain that is not the distribution's", deb("debian", widget(map[string]string{"maintainer": "Jane Doe <jane@example.org>"})),
			observe.PkgMeta{Maint: "example.org"}},
		{"no metadata", deb("debian", widget(nil)), observe.PkgMeta{}},
		{"no distribution known", deb("", widget(map[string]string{"archive": "Acme Repo", "maintainer": "example.com"})),
			observe.PkgMeta{Archive: "Acme Repo", Maint: "example.com"}},
		{"the distribution's rpm Vendor", rpm("rocky", row{"name": "acme-widget", "version": "2.1.0", "vendor": "Rocky Enterprise Software Foundation", "packager": "Release Engineering <releng@rockylinux.org>"}),
			observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Rocky Enterprise Software Foundation", Maint: "rockylinux.org"}},
		{"a distribution whose Vendor is not its ID", rpm("rhel", row{"name": "acme-widget", "version": "2.1.0", "vendor": "Red Hat, Inc.", "url": "https://www.example.com/"}),
			observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Red Hat, Inc.", Home: "www.example.com"}},
		{"a Red Hat rebuild on osquery's rhel platform (Rocky Linux)", rpm("rhel", row{"name": "glibc", "version": "2.34", "release": "60.el9", "vendor": "Rocky Enterprise Software Foundation"}),
			observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Rocky Enterprise Software Foundation"}},
		{"a Red Hat rebuild on osquery's rhel platform (AlmaLinux)", rpm("rhel", row{"name": "glibc", "version": "2.34", "release": "231.el9_7.2.alma.1", "vendor": "AlmaLinux"}),
			observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "AlmaLinux"}},
		{"EPEL on osquery's rhel platform: another project's build", rpm("rhel", row{"name": "htop", "version": "3.3.0", "vendor": "Fedora Project"}),
			observe.PkgMeta{Origin: observe.OriginVendor, Vendor: "Fedora Project"}},
		{"another project's rpm on the distribution", rpm("rocky", row{"name": "acme-widget", "version": "2.1.0", "vendor": "Fedora Project"}),
			observe.PkgMeta{Origin: observe.OriginVendor, Vendor: "Fedora Project"}},
		{"a vendor's rpm", rpm("rhel", row{"name": "acme-widget", "version": "2.1.0", "vendor": "Acme Corp <https://example.com/>", "packager": "John Smith <john@example.com>"}),
			observe.PkgMeta{Origin: observe.OriginVendor, Vendor: "Acme Corp", Maint: "example.com"}},
		{"an rpm without a Vendor", rpm("rhel", row{"name": "acme-widget", "version": "2.1.0", "vendor": "(none)"}), observe.PkgMeta{}},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, c.got, c.want)
		}
	}
}

// The text a package carries is the packager's: what is kept is cut to a domain, a host or a short plain label at the boundary, and text
// that does not fit is dropped, never the package.
func TestPackageMetadataIsCleanedNotTheRow(t *testing.T) {
	t.Parallel()
	m := observe.PkgMeta{
		Origin: "trusted", Archive: `Acme"},"origin":"distribution`, Repo: "repo.example.com:8443", Maint: "Jane Doe <jane@example.com>",
		Vendor: strings.Repeat("Acme Corp, ", 20), Home: "https://user@www.example.com:8443/x?y",
	}.Clean()
	if m.Origin != "" || m.Archive != "" || m.Repo != "" || m.Maint != "" || m.Home != "" { // Clean takes hosts only, never cuts a URL itself
		t.Fatalf("Clean kept %+v", m)
	}
	if m.Vendor == "" || len([]rune(m.Vendor)) > 64 || strings.HasSuffix(m.Vendor, ",") || m != m.Clean() {
		t.Fatalf("vendor %q is not cut to a clean label", m.Vendor)
	}
	for in, want := range map[string]string{
		"Jane Doe <jane@Example.COM>": "example.com", "pkg@lists.example.com": "lists.example.com", "lists.example.com": "lists.example.com",
		"Jane Doe": "", "jane@localhost": "", "jane@exаmple.com": "", "": "", "a@b.example.com>, c@d.example.com": "d.example.com",
	} {
		if got := observe.MailDomain(in); got != want {
			t.Errorf("MailDomain(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"https://user@www.example.com:8443/x?y": "www.example.com", "http://example.com": "example.com", "www.example.com/widget": "www.example.com",
		"javascript:alert(1)": "", "https://[2001:db8::1]/": "", "file:///etc/passwd": "",
	} {
		if got := observe.URLHost(in); got != want {
			t.Errorf("URLHost(%q) = %q, want %q", in, got, want)
		}
	}

	// A log from an agent: a metadata value that is not clean text (a control character, a number, an overlong homepage) is blanked,
	// and the package stays with the rest of its metadata.
	key := strings.Repeat("k", 43)
	body := `{"node_key":"` + key + `","log_type":"result","data":[{"name":"deb_packages","action":"snapshot","snapshot":[` +
		`{"name":"acme-widget","version":"2.1.0-1","arch":"amd64","source":"","maintainer":"example.com","homepage":"https://www.example.com/` + strings.Repeat("x", 300) + `","archive":"Acme\u0007Repo","repo":5}]}]}`
	in := parse(t, body)
	rows := in.snaps["deb_packages"]
	if len(rows) != 1 || rows[0]["name"] != "acme-widget" || rows[0]["maintainer"] != "example.com" || rows[0]["homepage"] != "" || rows[0]["archive"] != "" || rows[0]["repo"] != "" {
		t.Fatalf("rows %v (dropped %d)", rows, in.dropped)
	}
}

// A payload from an agent that sends no metadata (an older osquery config, the package reporter before it, Wazuh) parses and maps
// exactly as before: the same rows, no metadata.
func TestOlderPayloadsWithoutMetadataStillParse(t *testing.T) {
	t.Parallel()
	key := strings.Repeat("k", 43)
	in := parse(t, `{"node_key":"`+key+`","log_type":"result","data":[`+
		`{"name":"deb_packages","action":"snapshot","snapshot":[{"name":"acme-widget","version":"2.1.0-1","arch":"amd64","source":"acme"}]},`+
		`{"name":"rpm_packages","action":"snapshot","snapshot":[{"name":"acme-tool","version":"1.0","release":"1","arch":"x86_64","epoch":""}]}]}`)
	if in.dropped != 0 {
		t.Fatalf("%d rows dropped", in.dropped)
	}
	items, dropped := mapPackages(withDistro(in.snaps, "ubuntu"), maxRows)
	if dropped != 0 || len(items) != 2 {
		t.Fatalf("%d items, %d dropped: %+v", len(items), dropped, items)
	}
	for _, it := range items {
		if !it.Meta.IsZero() || !it.Packaged {
			t.Errorf("%s: meta %+v packaged %v", it.Product, it.Meta, it.Packaged)
		}
	}
	if items[0].PkgVersion != "2.1.0-1" || items[0].PkgSource != "acme" {
		t.Errorf("the deb row lost its release: %+v", items[0])
	}
}

// Two packages that are one row (one package of two architectures, binaries of one source at one release): it keeps the first's
// metadata, takes an origin when the first knows none, and knows none when the two say different ones.
func TestOneRowJoinsTheOriginOfItsPackages(t *testing.T) {
	t.Parallel()
	join := func(a, b row) observe.PkgMeta {
		items, _ := mapPackages(withDistro(map[string][]row{"deb_packages": {a, b}}, "ubuntu"), 10)
		if len(items) != 1 {
			t.Fatalf("%d items", len(items))
		}
		return items[0].Meta
	}
	bin := func(arch string, extra map[string]string) row {
		r := row{"name": "acme-widget", "version": "2.1.0-1", "arch": arch}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	ubuntu := map[string]string{"archive": "Ubuntu", "repo": "archive.ubuntu.com"}
	if m := join(bin("amd64", nil), bin("i386", ubuntu)); m.Origin != observe.OriginDistribution {
		t.Errorf("unknown then distribution: %+v", m)
	}
	if m := join(bin("amd64", ubuntu), bin("i386", map[string]string{"archive": "Acme Repo"})); m.Origin != "" || m.Archive != "Ubuntu" {
		t.Errorf("distribution and vendor: %+v", m)
	}
}

// An rpm row keeps the source package it was built from (INV-32): the name osquery's query cuts on the machine ("rpm" for rpm-libs), or
// the name a whole source rpm file gives when the package has a version of its own (perl's modules). rpm's "(none)", a file name
// without a version and a release, and anything that is not a package name keep none, as does Wazuh's rpm row. One row two packages
// give keeps a source only when both name it, in either order. Values as osquery 5.24.1 returns them on Rocky Linux 9.9.
func TestMapRpmPackagesKeepTheSourcePackage(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"rpm": "rpm", "python3.9": "python3.9", " glibc ": "glibc", "perl-5.32.1-481.el9.src.rpm": "perl", "x-1-2.nosrc.rpm": "x",
		"perl-Errno-1.30-481.el9.src.rpm": "perl-Errno", "(none)": "", "": "", "x.src.rpm": "", "x-1.src.rpm": "", "-1-2.src.rpm": "",
		"x--2.src.rpm": "", "x-1-.src.rpm": "", "a b": "", "../rpm": "", "jane@example.com": "", strings.Repeat("a", 101): "",
		strings.Repeat("a", 100) + "-1-2.src.rpm": strings.Repeat("a", 100),
	} {
		m := rpmMeta(row{"name": "pkg", "version": "1", "release": "2", "vendor": "Rocky Enterprise Software Foundation", "source": in}, "rhel")
		if m.SourcePackage != want || m.Origin != observe.OriginDistribution {
			t.Errorf("source %q: %+v, want the source package %q", in, m, want)
		}
	}

	rpm := func(name, source string) row {
		return row{"name": name, "version": "3.5.1", "release": "7.el9_7", "arch": "x86_64", "epoch": "1", "vendor": "Rocky Enterprise Software Foundation", "source": source}
	}
	list := func(rows ...row) map[string]observe.PkgMeta {
		t.Helper()
		items, dropped := mapPackages(withDistro(map[string][]row{"rpm_packages": rows}, "rhel"), maxRows)
		if dropped != 0 {
			t.Fatalf("%d rows dropped", dropped)
		}
		out := map[string]observe.PkgMeta{}
		for _, it := range items {
			out[it.Product] = it.Meta
		}
		return out
	}
	got := list(rpm("openssl", "openssl"), rpm("openssl-libs", "openssl"), rpm("rpm-libs", "rpm"), rpm("gpg-pubkey", "(none)"),
		rpm("perl-Errno", "perl-5.32.1-481.el9.src.rpm"))
	for product, want := range map[string]string{"OpenSSL": "openssl", "rpm-libs": "rpm", "gpg-pubkey": "", "perl-Errno": "perl"} {
		if m, ok := got[product]; !ok || m.SourcePackage != want || m.Origin != observe.OriginDistribution {
			t.Errorf("%s: %+v (listed %v), want the source package %q", product, m, ok, want)
		}
	}
	for _, pair := range [][2]row{
		{rpm("openssl", "openssl"), rpm("openssl-libs", "openssl3")}, // two source rpms in one row
		{rpm("openssl-libs", "openssl3"), rpm("openssl", "openssl")},
		{rpm("openssl", "openssl"), rpm("openssl-libs", "")}, // one says none: the row does not take the other's
		{rpm("openssl", ""), rpm("openssl-libs", "openssl")},
	} {
		if m := list(pair[0], pair[1])["OpenSSL"]; m.SourcePackage != "" || m.Vendor == "" || m.Origin != observe.OriginDistribution {
			t.Errorf("%s (%s) and %s (%s): %+v, want no source package and the rest kept", pair[0]["name"], pair[0]["source"], pair[1]["name"], pair[1]["source"], m)
		}
	}
	if m := list(row{"name": "openssl", "version": "3.5.1", "release": "7.el9_7", "source": "openssl"}, rpm("openssl-libs", "openssl"))["OpenSSL"]; m.SourcePackage != "openssl" || m.Vendor == "" {
		t.Errorf("a first package with only its source package takes who built it from the second: %+v", m)
	}

	// Wazuh's syscollector rows carry no source rpm the mapper reads.
	items, _ := mapPackages(withDistro(wazuhSnaps([]wzPackage{{Name: "rpm-libs", Version: "4.16.1.3-43.el9_9", Vendor: "Rocky Enterprise Software Foundation", Format: "rpm",
		Source: "rpm-4.16.1.3-43.el9_9.src.rpm"}}, ""), "rhel"), maxRows)
	if len(items) != 1 || items[0].Meta.SourcePackage != "" || items[0].Meta.Vendor == "" {
		t.Errorf("a Wazuh rpm row: %+v", items)
	}
}

// An rpm's source is the packager's text too: a value that is not clean (too long, a control character, not a string) is blanked and
// the package stays, with no source package. A deb's source is its identity in the distribution's data: a bad one drops the row, as
// before.
func TestRpmSourceIsBlankedNotThePackage(t *testing.T) {
	t.Parallel()
	key := strings.Repeat("k", 43)
	pkg := func(name, source string) string {
		return `{"name":"` + name + `","version":"1.0","release":"1.el9","arch":"x86_64","epoch":"","vendor":"Rocky Enterprise Software Foundation","source":` + source + `}`
	}
	in := parse(t, `{"node_key":"`+key+`","log_type":"result","data":[`+
		`{"name":"os_version","action":"snapshot","snapshot":[{"platform":"rhel"}]},`+
		`{"name":"rpm_packages","action":"snapshot","snapshot":[`+pkg("acme-long", `"`+strings.Repeat("a", 300)+`"`)+`,`+pkg("acme-ctl", `"acme\u0007"`)+`,`+
		pkg("acme-num", `5`)+`,`+pkg("acme-list", `["acme"]`)+`,`+pkg("acme-ok", `"acme"`)+`]},`+
		`{"name":"deb_packages","action":"snapshot","snapshot":[{"name":"acme-widget","version":"2.1.0-1","arch":"amd64","source":"acme\u0007"}]}]}`)
	if in.dropped != 1 || len(in.snaps["deb_packages"]) != 0 {
		t.Fatalf("the deb row with a bad source: %d dropped, rows %v", in.dropped, in.snaps["deb_packages"])
	}
	items, dropped := mapPackages(in.snaps, maxRows)
	if dropped != 0 || len(items) != 5 {
		t.Fatalf("%d items, %d dropped: %+v", len(items), dropped, items)
	}
	for _, it := range items {
		want := ""
		if it.Product == "acme-ok" {
			want = "acme"
		}
		if it.Meta.SourcePackage != want || it.Meta.Vendor == "" || !it.Packaged || it.PkgVersion != "0:1.0-1.el9" {
			t.Errorf("%s: %+v, want the package with the source package %q", it.Product, it, want)
		}
	}
}

func parse(t *testing.T, body string) logIn {
	t.Helper()
	var req oas.InventoryPostIntakeOsqueryLogReq
	if err := req.Decode(jx.DecodeStr(body)); err != nil {
		t.Fatal(err)
	}
	in, ok := parseLog(&req)
	if !ok {
		t.Fatal("the log was refused")
	}
	return in
}

// A vendor's build is never called the distribution's. Vendor repositories that rebuild a distribution's source keep its Maintainer
// (a database's own apt archive, a language runtime's PPA), so without an archive a distribution maintainer's domain decides nothing;
// a build service's or another product line's rpm Vendor that begins like the distribution's is not the distribution's. Synthetic
// packages only.
func TestPackageOriginNeverCallsAVendorBuildTheDistributions(t *testing.T) {
	t.Parallel()
	meta := func(distro, table string, r row) observe.PkgMeta {
		r["name"], r["version"] = "acme-widget", "2.1.0-1"
		items, _ := mapPackages(map[string][]row{"os_version": {{"platform": distro}}, table: {r}}, 10)
		if len(items) != 1 {
			t.Fatalf("%d items for %v", len(items), r)
		}
		return items[0].Meta
	}
	cases := []struct {
		name string
		got  observe.PkgMeta
		want observe.PkgMeta
	}{
		{"a vendor's rebuild with the distribution's maintainer, no archive", meta("debian", "deb_packages", row{"maintainer": "Example Team <team+widget@tracker.debian.org>"}),
			observe.PkgMeta{Maint: "tracker.debian.org"}},
		{"a vendor's rebuild of a Debian source on Ubuntu, no archive", meta("ubuntu", "deb_packages", row{"maintainer": "alioth-lists.debian.net"}),
			observe.PkgMeta{Maint: "alioth-lists.debian.net"}},
		{"a PPA build with the Ubuntu maintainer, no archive", meta("ubuntu", "deb_packages", row{"maintainer": "lists.ubuntu.com"}),
			observe.PkgMeta{Maint: "lists.ubuntu.com"}},
		{"an rpm without a Vendor, packaged at the distribution's domain", meta("almalinux", "rpm_packages", row{"vendor": "(none)", "packager": "Builder <packager@almalinux.org>"}),
			observe.PkgMeta{Maint: "almalinux.org"}},
		{"another Oracle product line's rpm on Oracle Linux", meta("ol", "rpm_packages", row{"vendor": "Oracle and/or its affiliates"}),
			observe.PkgMeta{Origin: observe.OriginVendor, Vendor: "Oracle and/or its affiliates"}},
		{"Oracle Linux's own rpm", meta("ol", "rpm_packages", row{"vendor": "Oracle America"}),
			observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Oracle America"}},
		{"a vendor name that only begins with a short distribution ID", meta("ol", "rpm_packages", row{"vendor": "Olympus Widgets Ltd"}),
			observe.PkgMeta{Origin: observe.OriginVendor, Vendor: "Olympus Widgets Ltd"}},
		{"a third party's build on the distribution's build service", meta("fedora", "rpm_packages", row{"vendor": "Fedora Project COPR (acme/widget)"}),
			observe.PkgMeta{Origin: observe.OriginVendor, Vendor: "Fedora Project COPR (acme/widget)"}},
		{"the distribution's own rpm", meta("fedora", "rpm_packages", row{"vendor": "Fedora Project"}),
			observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Fedora Project"}},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, c.got, c.want)
		}
	}
}

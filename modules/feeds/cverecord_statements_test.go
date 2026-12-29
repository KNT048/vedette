package feeds

import (
	"slices"
	"strings"
	"testing"
)

func sp(s string) *string { return &s }

// change is a version's changes with one status change.
func change(at, status string) []struct {
	At     string `json:"at"`
	Status string `json:"status"`
} {
	return []struct {
		At     string `json:"at"`
		Status string `json:"status"`
	}{{At: at, Status: status}}
}

// onlyUnaffected: an entry that states only unaffected ranges drops no affected statement; a lone unaffected version is the vendor's
// fixed release (the versions before it are affected), so an entry with one is not "only unaffected".
func TestOnlyUnaffected(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		a    cnaAffected
		want bool
	}{
		{"ranges only", cnaAffected{Versions: []cnaVersion{{Version: "1.5", LessThanOrEqual: sp("*"), Status: "unaffected"}, {Version: "0", LessThan: sp("1.2"), Status: "unaffected"}}}, true},
		{"a git commit beside", cnaAffected{Versions: []cnaVersion{{Version: "abc", LessThan: sp("def"), Status: "affected", VersionType: "git"}, {Version: "1.5", LessThanOrEqual: sp("*"), Status: "unaffected"}}}, true},
		{"a lone unaffected version", cnaAffected{Versions: []cnaVersion{{Version: "2.3", Status: "unaffected"}}}, false},
		{"a lone version beside a range", cnaAffected{Versions: []cnaVersion{{Version: "2.3", Status: "unaffected"}, {Version: "3.0", LessThanOrEqual: sp("*"), Status: "unaffected"}}}, false},
		{"unlisted versions affected", cnaAffected{DefaultStatus: "affected", Versions: []cnaVersion{{Version: "1.5", LessThanOrEqual: sp("*"), Status: "unaffected"}}}, false},
		{"an affected version", cnaAffected{Versions: []cnaVersion{{Version: "1.0", LessThan: sp("1.5"), Status: "affected"}, {Version: "1.5", LessThanOrEqual: sp("*"), Status: "unaffected"}}}, false},
		{"nothing", cnaAffected{}, false},
	} {
		if got := onlyUnaffected(c.a); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// complementEntry reads an "affected except" entry only when every statement reads and none contradicts another: an affected version
// or range inside an unaffected range, bounds that do not order, an included end of one version, a lone unaffected version, a status
// change or another status leave the entry as written.
func TestComplementEntry_Refuses(t *testing.T) {
	t.Parallel()
	u := func(from string, lt, le *string) cnaVersion {
		return cnaVersion{Version: from, LessThan: lt, LessThanOrEqual: le, Status: "unaffected", VersionType: "semver"}
	}
	for _, c := range []struct {
		name string
		vs   []cnaVersion
		ok   bool
	}{
		{"two unaffected ranges", []cnaVersion{u("0", sp("2.0"), nil), u("3.0", nil, sp("*"))}, true},
		{"an affected version outside", []cnaVersion{u("0", sp("2.0"), nil), {Version: "2.5", Status: "affected"}, u("3.0", nil, sp("*"))}, true},
		{"an affected version inside an unaffected range", []cnaVersion{u("0", sp("2.0"), nil), {Version: "1.5", Status: "affected"}}, false},
		{"an affected range overlapping an unaffected one", []cnaVersion{u("2.0", nil, sp("*")), {Version: "1.0", LessThan: sp("2.5"), Status: "affected"}}, false},
		{"an affected range ending where the unaffected one starts", []cnaVersion{u("2.0", nil, sp("*")), {Version: "1.0", LessThan: sp("2.0"), Status: "affected"}}, true},
		{"an affected range including the unaffected one's start", []cnaVersion{u("2.0", nil, sp("*")), {Version: "1.0", LessThanOrEqual: sp("2.0"), Status: "affected"}}, false},
		{"bounds that do not order", []cnaVersion{u("3.0.5", sp("3.0.5-h1"), nil)}, false},
		{"two starts that do not order", []cnaVersion{u("3.0.5", sp("4.0"), nil), u("3.0.5-h1", sp("5.0"), nil)}, false},
		{"an included end of one version", []cnaVersion{u("0", nil, sp("1.9"))}, false},
		{"a lone unaffected version", []cnaVersion{{Version: "2.0", Status: "unaffected"}}, false},
		{"a status change", []cnaVersion{{Version: "1.0", LessThan: sp("3.0"), Status: "unaffected", Changes: change("2.0", "affected")}}, false},
		{"another status", []cnaVersion{u("0", sp("2.0"), nil), {Version: "2.0", LessThan: sp("3.0"), Status: "unknown"}}, false},
	} {
		a := cnaAffected{Vendor: "Acme", Product: "Gateway", DefaultStatus: "affected", Versions: c.vs}
		b, ok := complementEntry(a, true)
		if ok != c.ok {
			t.Errorf("%s: read %v, want %v (%+v)", c.name, ok, c.ok, b.Versions)
		}
		if !ok && !slices.EqualFunc(b.Versions, a.Versions, func(x, y cnaVersion) bool { return x.Version == y.Version && x.Status == y.Status }) {
			t.Errorf("%s: the entry is not left as written", c.name)
		}
	}
}

// An entry without a defaultStatus that names only the releases a product is fixed from, up to every later one, says the ones before are
// affected (Mozilla's records name each line it fixed so); one with no such last range, or from the first version on, says nothing of a fix.
func TestParseCVERecord_OnlyTheFixedReleases(t *testing.T) {
	t.Parallel()
	const u, k = DefaultUnaffected, DefaultUnknown
	line := func(from, to string) string {
		return `{"version":"` + from + `","lessThanOrEqual":"` + to + `","status":"unaffected","versionType":"rpm"}`
	}
	for _, c := range []struct {
		name, versions string
		want           []span
	}{
		{"one per line, and every later release", line("115.47", "115.*") + "," + line("153.9", "153.*") + "," + line("162", "*"),
			[]span{{ee: "115.47", def: u}, {si: "116", ee: "153.9", def: u}, {si: "154", ee: "162", def: u}}},
		{"the later releases alone", line("162", "*"), []span{{ee: "162", def: u}}},
		{"a line that touches the later releases", line("140.1", "140.*") + "," + line("141", "*"), []span{{ee: "140.1", def: u}}},
		{"no later release", line("115.47", "115.*") + "," + line("153.9", "153.*"), nil},
		{"from the first version", line("0", "115.*") + "," + line("162", "*"), nil},
	} {
		got, err := ParseCVERecord(record(`{"vendor":"acme","product":"browser","versions":[`+c.versions+`]}`), "CVE-2026-1000")
		if err != nil || !slices.Equal(spansOf(genericRows(got.Ranges)), append([]span{}, c.want...)) {
			t.Errorf("%s: %+v %v, want %+v", c.name, spansOf(genericRows(got.Ranges)), err, c.want)
		}
	}
	got, err := ParseCVERecord(record(`{"vendor":"acme","product":"browser","versions":[{"version":"2.0","lessThan":"*","status":"unaffected"},{"version":"1.5","status":"affected"}]}`), "CVE-2026-1000")
	if err != nil || !slices.Equal(spansOf(genericRows(got.Ranges)), []span{{si: "1.5", ei: "1.5", def: k}}) {
		t.Errorf("a release named affected beside them: %+v %v", spansOf(genericRows(got.Ranges)), err)
	}
	entry := `{"vendor":"another","product":"browser","versions":[` + line("162", "*") + `]}`
	if got, err := ParseCVERecord(record(entry), "CVE-2026-1000"); err != nil || len(genericRows(got.Ranges)) != 0 {
		t.Errorf("a third party's record: %+v %v", spansOf(genericRows(got.Ranges)), err)
	}
}

// "Affected" for every version beside a range is the maker's word on its older releases; a third party's says no more than the range it looked at.
func TestParseCVERecord_AffectedBelowTheLowestStart(t *testing.T) {
	t.Parallel()
	for vendor, want := range map[string][]string{"Acme": {">=1.2.2 <=1.9.12", "<=1.2.2"}, "Acme Group (ACME)": {">=1.2.2 <=1.9.12", "<=1.2.2"}, "Quillstack": {">=1.2.2 <=1.9.12"}} {
		got, err := ParseCVERecord(record(`{"vendor":"`+vendor+`","product":"Gateway","defaultStatus":"affected","versions":[{"version":"1.2.2","lessThanOrEqual":"1.9.12","status":"affected","versionType":"semver"}]}`), "CVE-2026-1000")
		if rows := rowTexts(genericRows(got.Ranges)); err != nil || !slices.Equal(rows, want) {
			t.Errorf("%s: %q %v, want %q", vendor, rows, err, want)
		}
	}
}

// mergeUnaffected joins a range ending with a line's wildcard to the next line's first release candidate only ("7.3.*" then "7.4-rc1"):
// a later pre-release ("7.4-rc3", "7.4-beta1") may follow earlier ones the entry does not state unaffected.
func TestMergeUnaffected_OnlyTheFirstReleaseCandidate(t *testing.T) {
	t.Parallel()
	line := unaffectedSpan{start: "7.3.4", end: "7.4", line: true}
	for _, c := range []struct {
		next string
		ok   bool
	}{{"7.4-rc1", true}, {"7.4-RC1", true}, {"7.4-rc3", false}, {"7.4-beta1", false}, {"7.4", true}, {"7.5", true}} {
		got, ok := mergeUnaffected([]unaffectedSpan{line, {start: c.next}})
		if ok != c.ok {
			t.Errorf("%s after 7.3.*: ordered %v, want %v (%+v)", c.next, ok, c.ok, got)
		}
		if ok && c.next != "7.5" && (len(got) != 1 || got[0].end != "") {
			t.Errorf("%s after 7.3.*: %+v, want one range to the end", c.next, got)
		}
	}
}

// packageIdentity names a product by a package only when the collection is the package's own source repository: a code host's
// owner/repository, or a git repository's address. An ecosystem's page of a package of that name is no repository.
func TestPackageIdentity_SourceRepositoryOnly(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		url, name string
		want      bool
	}{
		{"https://github.com/util-linux/util-linux", "util-linux", true},
		{"https://github.com/util-linux/util-linux.git", "util-linux", true},
		{"https://gitlab.gnome.org/GNOME/epiphany", "epiphany", true},
		{"https://gitlab.com/gnuwget/wget2", "wget2", true},
		{"https://sourceware.org/git/glibc.git", "glibc", true},
		{"https://git.savannah.gnu.org/git/nano.git", "nano", true},
		{"https://hackage.haskell.org/package/zlib", "zlib", false},
		{"https://pypi.org/project/zlib", "zlib", false},
		{"https://cpan.org/modules", "Net-IDN-Encode", false},
		{"https://access.redhat.com/downloads/content/package-browser/zlib", "zlib", false},
		{"https://github.com/canonical", "snapd", false},
		{"https://github.com/madler/zlib/tree/main", "zlib", false},
		{"https://github.com/madler/zlib-ng", "zlib", false},
		{"http://github.com/madler/zlib", "zlib", false},
		{"https://github.com/madler/zlib?tab=readme", "zlib", false},
		{"https://user@github.com/madler/zlib", "zlib", false},
	} {
		if got := sourceRepository(c.url, c.name); got != c.want {
			t.Errorf("%s %s: %v, want %v", c.url, c.name, got, c.want)
		}
	}
	if _, _, _, _, ok := packageIdentity(cnaAffected{CollectionURL: "https://hackage.haskell.org/package/zlib", PackageName: "zlib"}); ok {
		t.Error("an ecosystem's package named zlib read as the zlib project")
	}
}

// describedSystems reads the systems a description names right after the product and before "prior to": none when it names none or
// says it unclearly, and not read when it names a system Vedette has no word for.
func TestDescribedSystems(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		desc string
		want []string
		ok   bool
	}{
		{"Use after free in Permissions in Google Chrome prior to 159.0.8154.58 allowed a remote attacker", nil, true},
		{"Use after free in WebView in Google Chrome on on Android prior to 159.0.8154.58 allowed", []string{"Android"}, true},
		{"Inappropriate implementation in Google Chrome on Mac prior to 1.0 allowed", []string{"macOS"}, true},
		{"for iOS in Google Chrome on iOS prior to 1.0", []string{"iOS"}, true},
		{"in Google Chrome on Mac,Windows prior to 1.0", []string{"macOS", "Windows"}, true},
		{"in Google Chrome on Linux and Windows prior to 1.0", []string{"Linux", "Windows"}, true},
		{"Injection in Chrome Tabs in Google Chrome prior to 152.0.7977.65 allowed", nil, true},
		{"in Google Chrome on ChromeOS prior to 1.0", nil, false},
		{"in Google Chrome on Linux and ChromeOS prior to 1.0", nil, false},
		{"Use after free in QUIC in Google Chrome on prior to 148.0.7778.179 allowed", nil, true},
		// the component named right before the product, when no system follows it
		{"Incorrect authorization in WebView in Google Chrome prior to 159.0.8154.58 allowed", []string{"Android"}, true},
		{"Use after free in WebView tag in Google Chrome prior to 1.0 allowed", nil, true},
		{"Use after free in Linux Toolkit Theming in Google Chrome prior to 158.0.8127.107 allowed", []string{"Linux"}, true},
		{"Inappropriate implementation in iOS in Google Chrome prior to 1.0", []string{"iOS"}, true},
		{"Use after free in Mobile in Google Chrome prior to 1.0", []string{"Android", "iOS"}, true},
		{"Use after free in Ozone in Google Chrome prior to 1.0", []string{"Linux"}, true},
		{"Inappropriate implementation in Desktop in Google Chrome prior to 1.0", nil, true},
		{"Use after free in ChromeOS Settings in Google Chrome prior to 1.0", nil, false},
		{"Use after free in Chrome OS Shell in Google Chrome prior to 1.0", nil, false},
		{"Use after free in WebView in Google Chrome on Mac prior to 1.0", []string{"macOS"}, true},
		{"A flaw in Chromebook firmware", nil, true},
		{"", nil, true},
	} {
		got, ok := describedSystems(c.desc, "Chrome")
		if ok != c.ok || !slices.Equal(got, c.want) {
			t.Errorf("%q: %v %v, want %v %v", c.desc, got, ok, c.want, c.ok)
		}
	}
}

// degenerateRead: "X lessThan X" is the versions before X only where nothing in the record says it is that one release.
func TestDegenerateRead(t *testing.T) {
	t.Parallel()
	deg := func(x string) cnaVersion {
		return cnaVersion{Version: x, LessThan: sp(x), Status: "affected", VersionType: "custom"}
	}
	chrome := func(vs ...cnaVersion) cnaAffected {
		return cnaAffected{Vendor: "Google", Product: "Chrome", Versions: vs}
	}
	other := cnaAffected{Vendor: "Acme", Product: "Console", DefaultStatus: "unaffected", Versions: []cnaVersion{{Version: "1.0", LessThan: sp("1.4"), Status: "affected"}}}
	for _, c := range []struct {
		name      string
		a         cnaAffected
		desc      string
		container []cnaAffected
		read, drp bool
		end       string   // the item's lessThan when read
		plats     []string // the entry's platforms after
	}{
		{name: "alone", a: chrome(deg("159.0.8154.58")), desc: "in Google Chrome prior to 159.0.8154.58", read: true, end: "159.0.8154.58"},
		{name: "on Android", a: chrome(deg("159.0.8154.58")), desc: "in Google Chrome on on Android prior to 159.0.8154.58", read: true, end: "159.0.8154.58", plats: []string{"Android"}},
		{name: "the entry's own platforms win", a: cnaAffected{Vendor: "Google", Product: "Chrome", Platforms: []string{"Windows"}, Versions: []cnaVersion{deg("1.0")}},
			desc: "in Google Chrome on Android prior to 1.0", read: true, end: "1.0", plats: []string{"Windows"}},
		{name: "on ChromeOS", a: chrome(deg("149.0.7827.115")), desc: "in Google Chrome on ChromeOS prior to 149.0.7827.115"},
		{name: "beside another item of the entry", a: chrome(deg("9.2.0"), cnaVersion{Version: "9.0.0", LessThanOrEqual: sp("9.1.6"), Status: "affected"}), drp: true},
		{name: "beside another entry's range", a: chrome(deg("9.2.0")), container: []cnaAffected{other}},
		{name: "a product named with its release", a: cnaAffected{Vendor: "Microsoft", Product: "Azure CycleCloud 8.9.2", Versions: []cnaVersion{deg("8.9.2")}}},
		{name: "a release inside a word of the name", a: cnaAffected{Vendor: "Apache", Product: "log4j2", Versions: []cnaVersion{deg("2.17.1")}}, read: true, end: "2.17.1"},
		{name: "one per train, in the order written", a: chrome(deg("5.37.156"), deg("5.29.251")), container: []cnaAffected{other}, read: true, end: "5.37.156, 5.29.251"},
		{name: "a git commit beside", a: chrome(deg("1.0"), cnaVersion{Version: "abc", LessThan: sp("def"), Status: "affected", VersionType: "git"}), read: true, end: "1.0"},
		{name: "defaultStatus unaffected", a: cnaAffected{Vendor: "Elastic", Product: "Kibana", DefaultStatus: "unaffected", Versions: []cnaVersion{deg("9.2.0")}}},
		{name: "defaultStatus affected", a: cnaAffected{Vendor: "Acme", Product: "Gateway", DefaultStatus: "affected", Versions: []cnaVersion{deg("9.2.0")}}},
		{name: "defaultStatus unknown", a: cnaAffected{Vendor: "Acme", Product: "Gateway", DefaultStatus: "unknown", Versions: []cnaVersion{deg("9.2.0")}}, read: true, end: "9.2.0"},
	} {
		container := append([]cnaAffected{c.a}, c.container...)
		b, read, drp := degenerateRead(c.a, c.desc, container)
		if read != c.read || drp != c.drp {
			t.Errorf("%s: read %v dropped %v, want %v %v", c.name, read, drp, c.read, c.drp)
			continue
		}
		switch {
		case read:
			last := b.Versions[len(b.Versions)-1]
			if last.Version != "0" || last.LessThan == nil || *last.LessThan != c.end || slices.ContainsFunc(b.Versions, degenerate) {
				t.Errorf("%s: versions %+v, want 0 lessThan %s", c.name, b.Versions, c.end)
			}
			if !slices.Equal(b.Platforms, c.plats) {
				t.Errorf("%s: platforms %v, want %v", c.name, b.Platforms, c.plats)
			}
		case drp:
			if slices.ContainsFunc(b.Versions, degenerate) || len(b.Versions) != len(c.a.Versions)-1 {
				t.Errorf("%s: versions %+v, want the item passed over", c.name, b.Versions)
			}
		default:
			if len(b.Versions) != len(c.a.Versions) || !slices.Equal(b.Platforms, c.a.Platforms) {
				t.Errorf("%s: %+v, want the entry as written", c.name, b)
			}
		}
	}
}

// A product with a version scheme keeps its own reading of "X lessThan X" (Synology's "7.2.1" lessThan "7.2.1": that line is not
// affected, which its scheme reads; statedRows): the reader neither rewrites it as the versions before X nor passes it over and makes
// the product lost.
func TestParseCVERecord_ASchemeKeepsXLessThanX(t *testing.T) {
	t.Parallel()
	got, err := ParseCVERecord(record(`{"vendor":"Synology","product":"DiskStation Manager (DSM)","defaultStatus":"unaffected","versions":[`+
		`{"version":"7.2.1","lessThan":"7.2.1","status":"affected"},{"version":"7.2.2","lessThan":"7.2.2-72806-7","status":"affected"}]}`), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(got.Ranges, func(r Range) bool {
		return r.Described() || r.Lost() || r.Unread() || r.EndExcl == "7.2.1" && r.StartIncl != "7.2.1"
	}) ||
		!slices.ContainsFunc(got.Ranges, func(r Range) bool {
			return r.StartIncl == "7.2.2" && r.EndExcl == "7.2.2-72806-7" && r.DefaultStatus == DefaultUnaffected
		}) {
		t.Errorf("rows %+v, want the scheme's rows as written", got.Ranges)
	}
	alone, err := ParseCVERecord(record(`{"vendor":"Synology","product":"DiskStation Manager (DSM)","versions":[{"version":"7.2.1","lessThan":"7.2.1","status":"affected"}]}`), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(alone.Ranges, func(r Range) bool { return r.Described() || r.EndExcl == "7.2.1" && r.StartIncl != "7.2.1" }) {
		t.Errorf("alone: rows %+v, never the versions before 7.2.1", alone.Ranges)
	}
}

// The rows of "X lessThan X" read as the versions before X are marked (Described), lost or not; an item passed over beside other
// ranges makes its product lost, so its list proves nothing; a record's versionType never names one of the reader's marks.
func TestParseCVERecord_DescribedAndPassedOver(t *testing.T) {
	t.Parallel()
	read := func(affected string) []Range {
		t.Helper()
		got, err := ParseCVERecord(record(affected), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		return got.Ranges
	}
	rows := read(`{"vendor":"Acme","product":"Gateway","versions":[{"version":"3.0","lessThan":"3.0","status":"affected","versionType":"custom"}]}`)
	if len(rows) != 1 || !rows[0].Described() || rows[0].Lost() || rows[0].EndExcl != "3.0" || !rows[0].Generic() {
		t.Errorf("alone: %+v, want one described row before 3.0", rows)
	}
	rows = read(`{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[{"version":"3.0","lessThan":"3.0","status":"affected"}]}`)
	if slices.ContainsFunc(rows, func(r Range) bool { return r.Described() || r.EndExcl == "3.0" && r.StatesUnlisted() }) {
		t.Errorf("alone, defaultStatus unaffected: %+v, want it not read (that release)", rows)
	}
	rows = read(`{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[{"version":"9.0.0","lessThanOrEqual":"9.1.6","status":"affected","versionType":"semver"},` +
		`{"version":"9.2.0","lessThan":"9.2.0","status":"affected","versionType":"semver"}]}`)
	if len(rows) != 1 || !rows[0].Lost() || rows[0].Described() || rows[0].StatesUnlisted() {
		t.Errorf("beside other ranges: %+v, want the range only, lost", rows)
	}
	rows = read(`{"vendor":"Acme","product":"Gateway","versions":[{"version":"3.0","lessThan":"3.0","status":"affected"}]},` +
		`{"vendor":"Acme","product":"Gateway","versions":[{"version":"unspecified","status":"affected"}]}`)
	if len(rows) != 1 || !rows[0].Described() || !rows[0].Lost() {
		t.Errorf("a lost product's described row: %+v, want described and lost", rows)
	}
	rows = read(`{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"2.0","status":"affected","versionType":"record-lost"},` +
		`{"version":"2.0","lessThan":"3.0","status":"affected","versionType":"record-described"}]}`)
	if slices.ContainsFunc(rows, func(r Range) bool { return r.Lost() || r.Described() }) {
		t.Errorf("a versionType naming a mark: %+v", rows)
	}
}

// A product without a version scheme whose affected statement the reader could not keep keeps none of its ranges stated unaffected
// for the generic comparison: nothing would show the statement left out calls a version inside one affected. A scheme's product keeps
// them (its unread row guards them), and so does a product whose entries all read.
func TestParseCVERecord_StatedRangesOfALostProduct(t *testing.T) {
	t.Parallel()
	stated := func(affected string) int {
		t.Helper()
		got, err := ParseCVERecord(record(affected), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range got.Ranges {
			if r.Unaffected() {
				n++
			}
		}
		return n
	}
	const unaffected = `{"vendor":"Acme","product":"Gateway","versions":[{"version":"0","lessThan":"2.0","status":"unaffected","versionType":"semver"}]}`
	if n := stated(unaffected); n != 1 {
		t.Errorf("entries that read: %d stated rows, want 1", n)
	}
	for name, lost := range map[string]string{
		"a version in words it cannot read": `{"vendor":"Acme","product":"Gateway","versions":[{"version":"1.x with the March rollup","status":"affected"}]}`,
		"a version that names no release":   `{"vendor":"Acme","product":"Gateway","versions":[{"version":"unspecified","status":"affected"}]}`,
		"a change that says neither":        `{"vendor":"Acme","product":"Gateway","versions":[{"version":"1.0","lessThan":"3.0","status":"affected","changes":[{"at":"12-50-71","status":"unaffected"}]}]}`,
		"an entry naming no product":        `{"vendor":"n/a","product":"n/a","versions":[{"version":"1.0","status":"affected"}]}`,
	} {
		if n := stated(lost + "," + unaffected); n != 0 {
			t.Errorf("%s: %d stated rows, want none", name, n)
		}
	}
	kernel := `{"vendor":"Linux","product":"Linux","versions":[{"version":"0","lessThan":"6.19","status":"unaffected","versionType":"semver"}]},` +
		`{"vendor":"Linux","product":"Linux","versions":[{"version":"unspecified","status":"affected"}]}`
	if n := stated(kernel); n != 1 {
		t.Errorf("a scheme's product: %d stated rows, want 1", n)
	}
}

// Beside NVD's rows, the rows read from "X lessThan X" are set aside (NVD decides): the product's other rows of that container are
// marked lost and its generic stated ranges dropped. Without NVD's rows nothing changes.
func TestDescribedAside(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-1000"
	cna := func(r Range) Range {
		r.CVE, r.Origin, r.Vendor, r.Product = cve, OriginCNA, "acme", "gateway"
		return r
	}
	rows := []Range{
		cna(Range{EndExcl: "24.12.0", VersionType: DescribedNotation, DefaultStatus: DefaultUnaffected}),
		cna(Range{StartIncl: "20.0", EndExcl: "20.5", DefaultStatus: DefaultUnaffected}),
		cna(Range{StartIncl: "25.0", VersionType: UnaffectedNotation, DefaultStatus: DefaultUnknown}),
		{CVE: cve, Origin: OriginCNA, Vendor: "acme", Product: "console", EndExcl: "2.0", DefaultStatus: DefaultUnaffected},
	}
	if got := matchRows(rows); !slices.ContainsFunc(got, Range.Described) {
		t.Errorf("without NVD: %+v, want the described row read", got)
	}
	with := append(slices.Clone(rows), Range{CVE: cve, Origin: OriginNVD, Part: "a", Vendor: "acme", Product: "gateway",
		CPE: "cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*", StartIncl: "24.0.0", EndExcl: "24.12.0"})
	got := describedAside(with)
	for _, r := range got {
		switch {
		case r.Described():
			t.Errorf("beside NVD: described row kept %+v", r)
		case r.Unaffected():
			t.Errorf("beside NVD: the product's stated range kept %+v", r)
		case r.Product == "gateway" && r.Origin == OriginCNA && !r.Lost():
			t.Errorf("beside NVD: the product's other row not lost %+v", r)
		case r.Product == "console" && r.Lost():
			t.Errorf("beside NVD: another product's row lost %+v", r)
		}
	}
	if len(got) != 3 || rows[1].Lost() {
		t.Errorf("beside NVD: %d rows (%+v), want 3, the input unchanged", len(got), got)
	}
	if m := matchRows(with); slices.ContainsFunc(m, func(r Range) bool {
		return r.Described() || r.Origin == OriginCNA && r.Product == "gateway" && !r.AffectedOnly
	}) {
		t.Errorf("matchRows beside NVD: %+v", m)
	}
	if !strings.HasPrefix(DescribedNotation, "record-") || strings.HasPrefix(DescribedNotation, VendorNotation) {
		t.Error("a described row is a generic row")
	}
}

// An entry that calls unlisted versions unaffected and lists only releases as unaffected names the fixed releases: it never says that
// no version of the product is affected. One that names no release still does.
func TestCVERecord_FixedReleasesAloneProveNothing(t *testing.T) {
	read := func(versions string) []Range {
		got, err := ParseCVERecord(record(`{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[`+versions+`]}`), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		return got.Ranges
	}
	for _, versions := range []string{
		`{"version":"3.2.0","status":"unaffected"},{"version":"2.256.0","status":"unaffected"}`,
		`{"version":"12.1.1.0","status":"unaffected"}`,
		`{"version":"7.0.x","status":"unaffected"}`,
	} {
		for _, r := range read(versions) {
			if r.Unaffected() {
				t.Errorf("%s: %+v", versions, r)
			}
		}
	}
	for _, versions := range []string{`{"version":"All","status":"unaffected"}`, `{"version":"*","status":"unaffected"}`, `{"version":"0","lessThan":"*","status":"unaffected"}`, ``} {
		if rows := read(versions); len(rows) != 1 || !rows[0].Unaffected() || rows[0].StartIncl != "0" || rows[0].EndExcl != "" {
			t.Errorf("%q: %+v", versions, rows)
		}
	}
}

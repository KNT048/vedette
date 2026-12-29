package feeds

import (
	"slices"
	"testing"
)

// Versions written in a notation other than CVE JSON 5's fields: GitHub's advisory comparators in "version", the product's name in
// front of the version, a list of per-train fixes after lessThan. Each is read into the rows the fields would give; anything the
// grammar does not cover keeps the product unusable (skipped), as before.
func TestParseCVERecord_RecordNotation(t *testing.T) {
	t.Parallel()
	const u, k = DefaultUnaffected, DefaultUnknown
	for _, c := range []struct {
		name, affected string
		want           []span
		skipped        int
	}{
		// GitHub's advisory grammar (vulnerable_version_range): "=", "<", "<=", ">", ">=", a comma joins two clauses (AND)
		{"= is one version", `{"vendor":"acme","product":"ledger","versions":[{"version":"= 8.9.6.1","status":"affected"}]}`,
			[]span{{si: "8.9.6.1", ei: "8.9.6.1", def: k}}, 0},
		{"< is below a fix", `{"vendor":"acme","product":"ledger","versions":[{"version":"< 8.9.6.4","status":"affected"}]}`,
			[]span{{ee: "8.9.6.4", def: k}}, 0},
		{">= and < joined by a comma", `{"vendor":"acme","product":"ledger","versions":[{"version":">= 2.0, < 2.3.1","status":"affected"}]}`,
			[]span{{si: "2.0", ee: "2.3.1", def: k}}, 0},
		{"<= is up to a release", `{"vendor":"acme","product":"ledger","versions":[{"version":"<= 0.6.0","status":"affected"}]}`,
			[]span{{ei: "0.6.0", def: k}}, 0},
		{"> starts after a release", `{"vendor":"acme","product":"ledger","versions":[{"version":"> 3.0.0, < 3.90.0","status":"affected"}]}`,
			[]span{{se: "3.0.0", ee: "3.90.0", def: k}}, 0},
		{">= alone is every later version", `{"vendor":"acme","product":"ledger","versions":[{"version":">= 1.2.0","status":"affected"}]}`,
			[]span{{si: "1.2.0", def: k}}, 0},
		{"clauses without blanks or comma, upper bound first", `{"vendor":"acme","product":"ledger","versions":[{"version":">=4.16.0 <4.16.1","status":"affected"},{"version":"<5.2, >=5.0","status":"affected"}]}`,
			[]span{{si: "4.16.0", ee: "4.16.1", def: k}, {si: "5.0", ee: "5.2", def: k}}, 0},
		{"two ranges of one product", `{"vendor":"acme","product":"ledger","versions":[{"version":">= 5.43.0, < 5.121.0","status":"affected"},{"version":">= 6.0.0, < 6.15.0","status":"affected"}]}`,
			[]span{{si: "5.43.0", ee: "5.121.0", def: k}, {si: "6.0.0", ee: "6.15.0", def: k}}, 0},

		// the product's own name in front of the version
		{"product name and comparators", `{"vendor":"acme","product":"Ledger","versions":[{"version":"ledger  >= 7.0.0, < 7.12.0","status":"affected"}]}`,
			[]span{{si: "7.0.0", ee: "7.12.0", def: k}}, 0},
		{"product name joined by a hyphen", `{"vendor":"acme","product":"Ledger","defaultStatus":"unaffected","versions":[{"version":"ledger-1.1.0","lessThan":"ledger-1.1.0h","status":"affected"},{"version":"Ledger-3.0.0","status":"affected"}]}`,
			[]span{{si: "1.1.0", ee: "1.1.0h", def: u}, {si: "3.0.0", ei: "3.0.0", def: u}}, 0},
		{"product name after unspecified", `{"vendor":"acme","product":"Ledger OS","versions":[{"version":"unspecified","lessThan":"Ledger OS 12.3","status":"affected","versionType":"custom"}]}`,
			[]span{{ee: "12.3", def: k}}, 0},
		{"a start that is a dash", `{"vendor":"acme","product":"Ledger","versions":[{"version":"-","lessThan":"12.3","status":"affected","versionType":"custom"}]}`, []span{{ee: "12.3", def: k}}, 0},
		{"any start", `{"vendor":"acme","product":"Ledger","versions":[{"version":"Any","lessThanOrEqual":"12.3","status":"affected"}]}`, []span{{ei: "12.3", def: k}}, 0},
		{"vendor and product name", `{"vendor":"Acme","product":"Ledger","versions":[{"version":"Acme Ledger <1.10.11","status":"affected"}]}`,
			[]span{{ee: "1.10.11", def: k}}, 0},
		{"an npm package's scope", `{"vendor":"acme","product":"ledger","versions":[{"version":"ledger <= 0.6.0","status":"affected"},{"version":"@ledgerjs/ledger < 0.8.12","status":"affected"}]}`,
			[]span{{ei: "0.6.0", def: k}, {ee: "0.8.12", def: k}}, 0},
		{"a release with a package revision after the product's name", `{"vendor":"acme","product":"Ledger","versions":[{"version":"ledger-9.3.1-2.1","status":"affected"}]}`,
			[]span{{si: "9.3.1-2.1", ei: "9.3.1-2.1", def: k}}, 0},
		{"product name at a change", `{"vendor":"acme","product":"Ledger","versions":[{"version":"ledger-1.0","lessThan":"ledger-2.0","status":"affected","changes":[{"at":"ledger-2.0","status":"unaffected"}]}]}`,
			[]span{{si: "1.0", ee: "2.0", fixed: "2.0", def: k}}, 0},

		// a list of fixes after lessThan, one per release train
		{"one fix per train", `{"vendor":"acme","product":"stream","defaultStatus":"unaffected","versions":[{"version":"1.15.0","lessThan":"1.20.4,2.0.2,2.1.2,2.2.1","status":"affected","versionType":"semver"}]}`,
			[]span{{si: "1.15.0", ee: "1.20.4", def: u}, {si: "1.21", ee: "2.0.2", def: u}, {si: "2.1", ee: "2.1.2", def: u}, {si: "2.2", ee: "2.2.1", def: u}}, 0},
		{"fixes on date-numbered trains", `{"vendor":"acme","product":"stream","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"2025.11.7, 2026.1.3","status":"affected"}]}`,
			[]span{{ee: "2025.11.7", def: u}, {si: "2026", ee: "2026.1.3", def: u}}, 0},
		{"last affected release per train", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThanOrEqual":"1.43.6, 1.44.3","status":"affected"}]}`,
			[]span{{ei: "1.43.6", def: k}, {si: "1.44", ei: "1.44.3", def: k}}, 0},
		{"a fix that is its train's first release", `{"vendor":"acme","product":"stream","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"1.43.9, 1.45.4, 1.46.0","status":"affected"}]}`,
			[]span{{ee: "1.43.9", def: u}, {si: "1.44", ee: "1.45.4", def: u}}, 0},
		{"a last affected release that is its train's first", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThanOrEqual":"1.9.5, 1.10.0","status":"affected"}]}`,
			[]span{{ei: "1.9.5", def: k}, {si: "1.10.0", ei: "1.10.0", def: k}}, 0},
		{"three fixes listed newest first", `{"vendor":"acme","product":"stream","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"2.2.1, 2.1.2, 1.20.4","status":"affected"}]}`,
			[]span{{ee: "1.20.4", def: u}, {si: "1.21", ee: "2.1.2", def: u}, {si: "2.2", ee: "2.2.1", def: u}}, 0},

		// what the grammar does not cover keeps the product unusable
		{"a list of one train (another component's numbers)", `{"vendor":"acme","product":"Acme Runtime","versions":[{"version":"10.0.0","lessThan":"10.0.111, 10.0.400","status":"affected","versionType":"custom"}]}`, nil, 1},
		{"a list of one train, sorted apart", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThan":"1.20.4, 2.0.2, 1.20.9","status":"affected"}]}`, nil, 1},
		{"two items newest first (two products' numbers)", `{"vendor":"acme","product":"Assist","versions":[{"version":"0","lessThanOrEqual":"3.11.4, 3.2.0","status":"affected"}]}`, nil, 1},
		{"a list out of train order", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThan":"7.14.2, 7.12.14, 8.4.2","status":"affected"}]}`, nil, 1},
		{"a list with a patch-level item", `{"vendor":"acme","product":"stream","defaultStatus":"unaffected","versions":[{"version":"0","lessThanOrEqual":"2.4.9, 2.4.8-p5, 2.4.7-p10","status":"affected"}]}`, nil, 1},
		{"a list of mixed lengths", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThan":"2026.2, \n2026.1.4, \n2025.11.8","status":"affected"}]}`,
			[]span{{ee: "2025.11.8", def: k}, {si: "2025.12", ee: "2026.1.4", def: k}}, 0},
		{"a list of which one is another's line", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThan":"1.20, 1.20.4","status":"affected"}]}`, nil, 1},
		{"a list that goes on later", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThan":"8.6.1.10,  8.7.0.0 or later","status":"affected"}]}`,
			[]span{{ee: "8.6.1.10", def: k}}, 0},
		{"a list with a trailing comma", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThan":"01.00.0400,","status":"affected"}]}`, nil, 1},
		{"a list starting above its first fix", `{"vendor":"acme","product":"stream","versions":[{"version":"2.0.0","lessThan":"1.20.4, 2.0.2","status":"affected"}]}`, nil, 1},
		{"a list with a change at its end", `{"vendor":"acme","product":"stream","versions":[{"version":"0","lessThan":"1.20.4, 2.0.2","status":"affected","changes":[{"at":"1.20.4","status":"unaffected"}]}]}`, nil, 1},
		{"a comma item that is no clause", `{"vendor":"acme","product":"ledger","versions":[{"version":">= 5.1.0, 5.21.5","status":"affected"}]}`, nil, 1},
		{"or", `{"vendor":"acme","product":"ledger","versions":[{"version":"< 1.0 || >= 2.0","status":"affected"}]}`, nil, 1},
		{"a version before its comparator", `{"vendor":"acme","product":"ledger","versions":[{"version":"12.2 <= 13.0","status":"affected"}]}`, []span{{si: "12.2", ei: "13.0", def: k}}, 0},
		{"two lower bounds", `{"vendor":"acme","product":"ledger","versions":[{"version":">= 1.0, > 2.0","status":"affected"}]}`, nil, 1},
		{"= with another clause", `{"vendor":"acme","product":"ledger","versions":[{"version":"= 1.0, < 2.0","status":"affected"}]}`, nil, 1},
		{"two upper bounds", `{"vendor":"acme","product":"ledger","versions":[{"version":"< 2.3, < 1.5","status":"affected"}]}`, nil, 1},
		{"three clauses", `{"vendor":"acme","product":"ledger","versions":[{"version":">= 1.0, < 2.0, < 3.0","status":"affected"}]}`, nil, 1},
		{"a reversed comparator range", `{"vendor":"acme","product":"ledger","versions":[{"version":">= 3.0, < 2.0","status":"affected"}]}`, nil, 1},
		{"an empty exclusive range", `{"vendor":"acme","product":"ledger","versions":[{"version":"> 2.0, <= 2.0","status":"affected"}]}`, nil, 1},
		{"a commit", `{"vendor":"acme","product":"ledger","versions":[{"version":"< c14231d801407640bc42c2dcf92783409ea6a7c7","status":"affected"}]}`, nil, 1},
		{"a commit starting with a digit", `{"vendor":"acme","product":"ledger","versions":[{"version":"< 6a0e7f7","status":"affected"}]}`, nil, 1},
		{"a branch name", `{"vendor":"acme","product":"ledger","versions":[{"version":"< master-764-e22272e","status":"affected"}]}`, nil, 1},
		{"a comparator after lessThan", `{"vendor":"acme","product":"ledger","versions":[{"version":"1.0","lessThan":"< 2.0","status":"affected"}]}`, []span{{si: "1.0", ee: "2.0", def: k}}, 0},
		{"a comparator beside lessThan", `{"vendor":"acme","product":"ledger","versions":[{"version":">= 1.0","lessThan":"2.0","status":"affected"}]}`, []span{{si: "1.0", ee: "2.0", def: k}}, 0},
		{"another package's versions: left out", `{"vendor":"acme","product":"ledger","versions":[{"version":"@acme/portal >= 2.29.1, < 2.51.5","status":"affected"},{"version":"ledger >= 5.43.0, < 5.121.0","status":"affected"}]}`,
			[]span{{si: "5.43.0", ee: "5.121.0", def: k}}, 0},
		{"an edition's name, not a release", `{"vendor":"acme","product":"Ledger","defaultStatus":"unaffected","versions":[{"version":"Ledger 2016","status":"affected"}]}`, nil, 1},
		{"a fixed release with the product's name inside an affected range", `{"vendor":"acme","product":"Ledger","versions":[{"version":"2.0","lessThan":"3.0","status":"affected"},{"version":"Ledger 2.4.1","status":"unaffected"}]}`,
			[]span{{si: "2.0", ee: "2.4.1", fixed: "2.4.1", def: k}}, 0},
		{"a name that is not the product's", `{"vendor":"acme","product":"Ledger OS","versions":[{"version":"unspecified","lessThan":"Ledger OS Mojave 10.14.5","status":"affected"}]}`, nil, 1},
	} {
		got, err := ParseCVERecord(record(c.affected), "CVE-2026-1000")
		if err != nil || !slices.Equal(spansOf(genericRows(got.Ranges)), append([]span{}, c.want...)) || got.LeftOut.Products() != c.skipped {
			t.Errorf("%s: %+v skipped %d %v, want %+v skipped %d", c.name, spansOf(genericRows(got.Ranges)), got.LeftOut.Products(), err, c.want, c.skipped)
		}
	}
}

// A product unusable for the generic comparison keeps the version as written in its vendor rows (statedRows), so nothing of what
// the record says is lost.
func TestParseCVERecord_RecordNotationKeptAsWritten(t *testing.T) {
	t.Parallel()
	got, err := ParseCVERecord(record(`{"vendor":"acme","product":"Acme Runtime","versions":[{"version":"10.0.0","lessThan":"10.0.111, 10.0.400","status":"affected","versionType":"custom"}]}`), "CVE-2026-1000")
	if err != nil || len(genericRows(got.Ranges)) != 0 || len(got.Ranges) != 1 || got.Ranges[0].EndExcl != "10.0.111, 10.0.400" || got.Ranges[0].Generic() {
		t.Fatalf("%+v %v", got.Ranges, err)
	}
}

// A version written "A-B" (two releases joined by a hyphen) is a range from A through B, as the CVE program's own enrichment rewrites
// it ("4.0.0-4.2.7" -> version 4.0.0, lessThanOrEqual 4.2.7) and NVD reads it. Read as one release it would say that every release
// inside the range is not affected (defaultStatus unaffected) or leave the product undecided. A package revision or build after the
// hyphen ("0.6.9-5", "9.3.1-2.1", "3.1.1-190328") is one release, as before; a string that can be either keeps the product unusable.
func TestParseCVERecord_HyphenRange(t *testing.T) {
	t.Parallel()
	const u, k = DefaultUnaffected, DefaultUnknown
	for _, c := range []struct {
		name, affected string
		want           []span
		skipped        int
	}{
		{"a range in one train", `{"vendor":"acme","product":"ledger","defaultStatus":"unaffected","versions":[{"version":"12.0.0-12.1.1","status":"affected"}]}`,
			[]span{{si: "12.0.0", ei: "12.1.1", def: u}}, 0},
		{"an end with more parts", `{"vendor":"acme","product":"ledger","versions":[{"version":"14.1.0-14.1.0.5","status":"affected"},{"version":"17.1-17.12","status":"affected"}]}`,
			[]span{{si: "14.1.0", ei: "14.1.0.5", def: k}, {si: "17.1", ei: "17.12", def: k}}, 0},
		{"a range across major releases", `{"vendor":"acme","product":"ledger","defaultStatus":"unaffected","versions":[{"version":"1.0.0-6.6.1","status":"affected"},{"version":"1.0-4.6.1","status":"affected"}]}`,
			[]span{{si: "1.0.0", ei: "6.6.1", def: u}, {si: "1.0", ei: "4.6.1", def: u}}, 0},
		{"a range from 0", `{"vendor":"acme","product":"ledger","defaultStatus":"unaffected","versions":[{"version":"0-0.7.0","status":"affected"}]}`,
			[]span{{ei: "0.7.0", def: u}}, 0},
		{"a range from the first release", `{"vendor":"acme","product":"ledger","defaultStatus":"unaffected","versions":[{"version":"0.0-2.2","status":"affected"}]}`,
			[]span{{ei: "2.2", def: u}}, 0},
		{"a range after the product's name", `{"vendor":"acme","product":"Ledger","versions":[{"version":"Ledger 1.0-1.23","status":"affected"}]}`,
			[]span{{si: "1.0", ei: "1.23", def: k}}, 0},
		{"one release written as a range", `{"vendor":"acme","product":"ledger","defaultStatus":"unaffected","versions":[{"version":"6.2.0-6.2.0","status":"affected"}]}`,
			[]span{{si: "6.2.0", ei: "6.2.0", def: u}}, 0},
		{"a range to a letter release of its start", `{"vendor":"acme","product":"ledger","defaultStatus":"unaffected","versions":[{"version":"1.1.0-1.1.0g","status":"affected"},{"version":"3.0.0","status":"affected"}]}`,
			[]span{{si: "1.1.0", ei: "1.1.0g", def: u}, {si: "3.0.0", ei: "3.0.0", def: u}}, 0},
		{"releases written with a v", `{"vendor":"acme","product":"ledger","versions":[{"version":"v9.20-v9.26","status":"affected"}]}`,
			[]span{{si: "v9.20", ei: "v9.26", def: k}}, 0},
		{"a fixed release beside the ranges", `{"vendor":"acme","product":"ledger","defaultStatus":"unaffected","versions":[{"version":"3.9.0-5.4.1","status":"affected"},{"version":"5.4.2","status":"unaffected"}]}`,
			[]span{{si: "3.9.0", ei: "5.4.1", fixed: "5.4.2", def: u}}, 0},

		// one release, as before
		{"a package revision", `{"vendor":"acme","product":"ledger","versions":[{"version":"0.6.9-5","status":"affected"}]}`,
			[]span{{si: "0.6.9-5", ei: "0.6.9-5", def: k}}, 0},
		{"a build number", `{"vendor":"acme","product":"ledger","versions":[{"version":"3.1.1-190328","status":"affected"},{"version":"15.0.1.13010-1","status":"affected"}]}`,
			[]span{{si: "3.1.1-190328", ei: "3.1.1-190328", def: k}, {si: "15.0.1.13010-1", ei: "15.0.1.13010-1", def: k}}, 0},
		{"a revision below its release", `{"vendor":"acme","product":"ledger","versions":[{"version":"9.3.1-2.1","status":"affected"}]}`,
			[]span{{si: "9.3.1-2.1", ei: "9.3.1-2.1", def: k}}, 0},
		{"a release of a package scheme", `{"vendor":"acme","product":"ledger","versions":[{"version":"1.0-1.5","status":"affected","versionType":"rpm"}]}`,
			[]span{{si: "1.0-1.5", ei: "1.0-1.5", def: k}}, 0},
		{"a revision numbered as its release's first number", `{"vendor":"acme","product":"ledger","versions":[{"version":"8.0.0-8","status":"affected"}]}`,
			[]span{{si: "8.0.0-8", ei: "8.0.0-8", def: k}}, 0},
		{"a package scheme written in capitals", `{"vendor":"acme","product":"ledger","versions":[{"version":"1.0-1.5","status":"affected","versionType":"RPM"}]}`,
			[]span{{si: "1.0-1.5", ei: "1.0-1.5", def: k}}, 0},
		{"a package's file name: name, release and revision", `{"vendor":"acme","product":"ledger","versions":[{"version":"ledger-2.2.13-3.7.1","status":"affected"}]}`,
			[]span{{si: "2.2.13-3.7.1", ei: "2.2.13-3.7.1", def: k}}, 0},
		{"a range after the product's name in a bound", `{"vendor":"acme","product":"Ledger","versions":[{"version":"0","lessThan":"Ledger 1.0-1.23","status":"affected"}]}`, nil, 1},
		{"a range or a release after the product's name in a bound", `{"vendor":"acme","product":"Ledger","versions":[{"version":"0","lessThan":"Ledger 5.1-19.2","status":"affected"}]}`, nil, 1},
		{"a hyphen range as a bound stays a bound", `{"vendor":"acme","product":"ledger","versions":[{"version":"0","lessThan":"1.1.8-24.71.1","status":"affected"}]}`,
			[]span{{ee: "1.1.8-24.71.1", def: k}}, 0},

		// a range or a release: the product stays unusable
		{"a revision or a range", `{"vendor":"acme","product":"ledger","versions":[{"version":"0.154-3.1","status":"affected"}]}`, nil, 1},
		{"a kernel's upload or a range", `{"vendor":"acme","product":"ledger","versions":[{"version":"4.15.0-38.41","status":"affected"}]}`, nil, 1},
		{"one number before the hyphen", `{"vendor":"acme","product":"ledger","versions":[{"version":"20-30.05.24","status":"affected"}]}`, nil, 1},
		{"beside other versions: left out", `{"vendor":"acme","product":"ledger","defaultStatus":"unaffected","versions":[{"version":"2.0","status":"affected"},{"version":"5.1-19.2","status":"affected"}]}`,
			[]span{{si: "2.0", ei: "2.0", def: k}}, 0},
	} {
		got, err := ParseCVERecord(record(c.affected), "CVE-2026-1000")
		if err != nil || !slices.Equal(spansOf(genericRows(got.Ranges)), append([]span{}, c.want...)) || got.LeftOut.Products() != c.skipped {
			t.Errorf("%s: %+v skipped %d %v, want %+v skipped %d", c.name, spansOf(genericRows(got.Ranges)), got.LeftOut.Products(), err, c.want, c.skipped)
		}
	}
}

// A product whose version scheme reads "A-B" as one release (NetScaler's "14.1-73.37": line 14.1, build 73.37) keeps it as one
// release: the hyphen is the scheme's, not a range.
func TestEntryRows_HyphenReleaseOfAScheme(t *testing.T) {
	t.Parallel()
	a := cnaAffected{Vendor: "Acme", Product: "Gateway", Versions: []cnaVersion{{Version: "14.1-73.37", Status: "affected"}}}
	if _, _, _, ok := entryRows(a, nil); ok {
		t.Fatal("no scheme: a range or a release, the entry must be unusable")
	}
	reads := func(start, end string, incl bool) bool { return start == "14.1-73.37" && end == start && incl }
	rows, _, _, ok := entryRows(a, reads)
	if !ok || len(rows) != 1 || rows[0].StartIncl != "14.1-73.37" || rows[0].EndIncl != "14.1-73.37" {
		t.Fatalf("a scheme that reads it as one release: %+v ok %v", rows, ok)
	}
	k := RecordProductKey("Citrix", "NetScaler ADC")
	if r := schemeReads("", k.Vendor, k.Product); r == nil || !r("14.1-73.37", "14.1-73.37", true) {
		t.Fatal("NetScaler's scheme must read its release as one release")
	}
}

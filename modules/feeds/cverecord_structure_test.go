package feeds

import (
	"slices"
	"strings"
	"testing"
)

// comparedRows is the rows of a record a device's version is compared with, one "vendor/product from to [systems]" each.
func comparedRows(t *testing.T, affected string) []string {
	t.Helper()
	got, err := ParseCVERecord(record(affected), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range got.Ranges {
		if !comparableRow(r, "") {
			continue
		}
		row := r.Vendor + "/" + r.Product + " " + r.StartIncl + " "
		if r.EndIncl != "" {
			row += "<=" + r.EndIncl
		} else {
			row += "<" + r.EndExcl
		}
		if len(r.Platforms) > 0 {
			row += " " + strings.Join(r.Platforms, ",")
		}
		if r.Lost() {
			row += " only-affected"
		}
		out = append(out, row)
	}
	slices.Sort(out)
	return out
}

// Each case is a real record cut to what matters: what its fields state is read, and what cannot be told stays out.
func TestParseCVERecord_Structure(t *testing.T) {
	t.Parallel()
	const (
		// CVE-2026-73436: an operating system sold for many switch series.
		arista = `{"vendor":"Arista Networks","product":"EOS","platforms":["710 Series","7280R/R2/R3/R4 Series","cEOS-lab"],"defaultStatus":"unaffected",` +
			`"versions":[{"version":"4.36.0F","lessThanOrEqual":"4.36.1F","status":"affected","versionType":"custom"}]}`
		// CVE-2026-42789: an application of Erlang/OTP numbers its own releases.
		erlangPart = `{"vendor":"Erlang","product":"OTP","packageName":"public_key","cpes":["cpe:2.3:a:erlang:erlang\\/otp:*:*:*:*:*:*:*:*"],` +
			`"versions":[{"version":"0.22","lessThan":"*","status":"affected","versionType":"otp","changes":[{"at":"1.21.8","status":"unaffected"}]}]}`
		erlangOTP = `{"vendor":"Erlang","product":"OTP","packageName":"otp","cpes":["cpe:2.3:a:erlang:erlang\\/otp:*:*:*:*:*:*:*:*"],` +
			`"versions":[{"version":"17.0","lessThan":"*","status":"affected","versionType":"otp","changes":[{"at":"27.3.4.19","status":"unaffected"}]}]}`
	)
	for name, c := range map[string]struct {
		affected string
		want     []string
	}{
		// CVE-2026-135761
		"a system no device is compared by beside known ones: unread, so it asks": {
			`{"vendor":"Revenera","product":"FlexNet Publisher","platforms":["Windows","MacOS","Linux","Solaris"],"defaultStatus":"unaffected",` +
				`"versions":[{"version":"0","lessThanOrEqual":"11.19.10","status":"affected","versionType":"custom"}]}`,
			nil,
		},
		"a system no device is compared by alone stays out": {
			`{"vendor":"Acme","product":"Box","platforms":["Solaris"],"versions":[{"version":"1.0","lessThan":"2.0","status":"affected"}]}`, nil,
		},
		"a negation stays out": {
			`{"vendor":"Acme","product":"Box","platforms":["All platforms except for Windows"],"versions":[{"version":"1.0","lessThan":"2.0","status":"affected"}]}`, nil,
		},
		"models alone: the product's, only ever affected": {arista, []string{"arista/eos 4.36.0F <=4.36.1F only-affected"}},
		// CVE-2026-19690: each DSM release has its own package releases
		"other platforms with other versions: not one statement": {
			`{"vendor":"Synology","product":"Central Management System","platforms":["DSM 7.4"],"versions":[{"version":"0","lessThan":"3.2.1-1259","status":"affected"}]},` +
				`{"vendor":"Synology","product":"Central Management System","platforms":["DSM 7.1"],"versions":[{"version":"0","lessThan":"3.1.2-1025","status":"affected"}]}`,
			nil,
		},
		// CVE-2025-47406: chip names stand where versions do
		"names beside models are no releases": {
			`{"vendor":"Qualcomm, Inc.","product":"Snapdragon","platforms":["Snapdragon Compute"],"defaultStatus":"unaffected",` +
				`"versions":[{"version":"IQX5121","status":"affected"},{"version":"QCM6490","status":"affected"}]}`, nil,
		},
		"a quoted CPE name, and a part's own numbering left aside": {erlangPart + "," + erlangOTP, []string{`erlang/erlang\/otp 17.0 <27.3.4.19`}},
		// CVE-2026-107590
		"several CPEs: the one of the entry's product": {
			`{"vendor":"qt","product":"Qt","cpes":["cpe:2.3:a:qt:qt:*:*:*:*:*:*:*:*","cpe:2.3:a:qt:qtbase:*:*:*:*:*:*:*:*"],"defaultStatus":"unaffected",` +
				`"versions":[{"version":"4.5.0","lessThanOrEqual":"6.8.8","status":"affected","versionType":"python"}]}`,
			[]string{"qt/qt 4.5.0 <=6.8.8"},
		},
		// CVE-2026-57949
		"a source revision beside a release range": {
			`{"vendor":"Yunai","product":"ruoyi-vue-pro","defaultStatus":"unaffected","versions":[{"version":"0","lessThanOrEqual":"2026.05","status":"affected"},` +
				`{"version":"c779a476617c58a38904191094d22df254b42542","status":"unaffected","versionType":"git"}]}`,
			[]string{"yunai/ruoyivuepro  <=2026.05"},
		},
		"up to a release that a change calls unaffected": {
			`{"vendor":"Acme","product":"Box","collectionURL":"https://themeforest.net","versions":[{"version":"1.0","lessThanOrEqual":"3.0.3",` +
				`"status":"affected","changes":[{"at":"3.0.3","status":"unaffected"}]}]}`,
			[]string{"acme/box 1.0 <3.0.3 only-affected"},
		},
		// CVE-2025-67857
		"a package of a project's own repository": {
			`{"packageName":"moodle","collectionURL":"https://github.com/moodle/moodle/","defaultStatus":"unaffected",` +
				`"versions":[{"version":"4.1.0","lessThan":"4.1.22","status":"affected","versionType":"semver"}]}`,
			[]string{"moodle/moodle 4.1.0 <4.1.22"},
		},
		// CVE-2026-81236
		"the product's initials before a release": {
			`{"vendor":"Dell","product":"Wyse Management Suite","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"WMS 2605.0.3.683","status":"affected"}]}`,
			[]string{"dell/wysemanagementsuite  <2605.0.3.683"},
		},
		"the word version before a release": {
			`{"vendor":"Acme","product":"Box","versions":[{"version":"0","lessThan":"version 4.2","status":"affected"}]}`,
			[]string{"acme/box  <4.2"},
		},
	} {
		if got := comparedRows(t, c.affected); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// What the reader leaves out of a record is counted by why.
func TestParseCVERecord_LeftOutByReason(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ affected, why string }{
		"no product to tell": {`{"vendor":"n/a","product":"n/a","versions":[{"version":"1.0","status":"affected"}]}`, LeftName},
		"another system":     {`{"vendor":"Acme","product":"Box","platforms":["Solaris"],"versions":[{"version":"1.0","lessThan":"2.0","status":"affected"}]}`, LeftPlatform},
		"a version in words": {`{"vendor":"Acme","product":"Box","versions":[{"version":"the 2.x line with the March rollup","status":"affected"}]}`, LeftVersion},
	} {
		got, err := ParseCVERecord(record(c.affected), "CVE-2026-1000")
		if err != nil || got.LeftOut[c.why] != 1 || len(got.LeftOut) != 1 {
			t.Errorf("%s: %v %v, want %s", name, got.LeftOut, err, c.why)
		}
	}
}

// A platform is passed over only when it certainly names no system: a model, an appliance, a way of installing. Any other word the
// reader cannot place may be a system written another way, and the statement then stays unread, so it asks.
func TestParseCVERecord_APlatformThatMayBeASystem(t *testing.T) {
	t.Parallel()
	entry := func(platforms string) string {
		return `{"vendor":"Acme","product":"Agent","platforms":[` + platforms + `],"defaultStatus":"unaffected",` +
			`"versions":[{"version":"1.0","lessThan":"5.0","status":"affected"}]}`
	}
	for _, word := range []string{"Apple macOS", "Mac OSX", "OSX", "Darwin", "Win32", "UNIX", "*nix", "Linux kernel", "Oracle Linux", "Linux (deb, rpm)",
		"Chrome OS", "Solaris", "VMware vSphere", "VMware vSphere (cloud gaming)", "Web"} {
		// beside a system the reader knows, the list is not narrowed to that one
		if got := comparedRows(t, entry(`"Windows","`+word+`"`)); slices.ContainsFunc(got, func(r string) bool { return strings.HasSuffix(r, " windows") }) && len(got) == 1 {
			t.Errorf("Windows beside %q: narrowed to %q", word, got)
		}
		// and alone it is no model: nothing is said of every system
		if got := comparedRows(t, entry(`"`+word+`"`)); word != "Apple macOS" && word != "Linux kernel" && word != "Oracle Linux" && word != "Linux (deb, rpm)" && len(got) != 0 {
			t.Errorf("%q alone: %q", word, got)
		}
	}
	for _, word := range []string{"Gen7", "gen 8", "GW-400 Series", "Appliance", "On-premises", "Agent-VM"} {
		if got := comparedRows(t, entry(`"Windows","`+word+`"`)); !slices.Equal(got, []string{"acme/agent 1.0 <5.0 windows"}) {
			t.Errorf("Windows beside %q: %q", word, got)
		}
		if got := comparedRows(t, entry(`"`+word+`"`)); !slices.Equal(got, []string{"acme/agent 1.0 <5.0 only-affected"}) {
			t.Errorf("%q alone: %q", word, got)
		}
	}
}

// An entry that names several products by their CPEs gives rows of the one it is about; each of the others is still named, so a
// device that runs it is asked.
func TestParseCVERecord_TheOtherProductsOfAnEntry(t *testing.T) {
	t.Parallel()
	const two = `{"vendor":"acme","product":"Browser","cpes":["cpe:2.3:a:acme:browser:*:*:*:*:*:*:*:*","cpe:2.3:a:other:edge_thing:*:*:*:*:*:*:*:*"],` +
		`"platforms":["Windows"],"defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"5.0","status":"affected"}]}`
	unread := func(affected string) (out []string) {
		got, err := ParseCVERecord(record(affected), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range got.Ranges {
			if r.Unread() {
				out = append(out, r.Vendor+"/"+r.Product+" "+strings.Join(r.Platforms, ","))
			}
		}
		return out
	}
	if got := unread(two); !slices.Equal(got, []string{"other/edge_thing windows"}) {
		t.Errorf("the other product: %q", got)
	}
	// an entry of its own states it: no question beside its rows
	const own = `{"vendor":"other","product":"edge_thing","cpes":["cpe:2.3:a:other:edge_thing:*:*:*:*:*:*:*:*"],"defaultStatus":"unaffected",` +
		`"versions":[{"version":"1.0","lessThan":"2.0","status":"affected"}]}`
	if got := unread(two + "," + own); len(got) != 0 {
		t.Errorf("stated by its own entry: %q", got)
	}
}

// A number proves nothing: a text that does not say it is hardware or a model asks, however it is written.
func TestParseCVERecord_ANumberIsNoModel(t *testing.T) {
	t.Parallel()
	entry := func(platforms string) string {
		return `{"vendor":"Acme","product":"Agent","platforms":[` + platforms + `],"defaultStatus":"unaffected",` +
			`"versions":[{"version":"1.0","lessThan":"5.0","status":"affected"}]}`
	}
	// the last two are no text anyone knows, and one of hardware the words do not say
	for _, word := range []string{"OS X 10.11", "OSX 10.15", "Darwin x86_64", "x86-64 Darwin", "64-bit OSX", "Win10", "Win7", "iPad OS 16.1",
		"SLE 15", "el8", "el9 x86_64", "AL2023", "UBI 9", "Alpine 3.19", "AOSP 6.0", "Zorblax 12", "BlueField-2"} {
		for _, platforms := range []string{`"Windows","` + word + `"`, `"` + word + `"`} {
			got := comparedRows(t, entry(platforms))
			// "iPad OS 16.1" alone names a system the reader may read; what it may not do is pass as a model
			if slices.ContainsFunc(got, func(r string) bool { return strings.HasSuffix(r, "only-affected") }) {
				t.Errorf("%s passed as a model: %q", platforms, got)
			}
			if len(got) == 1 && strings.HasSuffix(got[0], " windows") {
				t.Errorf("%s narrowed to Windows", platforms)
			}
		}
	}
}

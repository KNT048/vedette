package findings

import (
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		a, b string
		want int
	}{
		{"7.2.4", "7.2.4", 0},
		{"7.2", "7.2.0", 0},
		{"7.2.0.0", "7.2", 0},
		{"7.2.10", "7.2.9", 1},
		{"7.10", "7.9", 1},
		{"2.4.57", "v2.4.57", 0},
		{"V2.4.57", "2.4.56", 1},
		{"7.0.0 build 1234", "7.0.0", 0},
		{"7.0.0 build 1234", "7.0.1", -1},
		{"7.0.0 build 1234", "7.0.0 build 9999", 0},
		{"1.1.1w", "1.1.1", 1},
		{"1.17.12-d3ba1c85", "1.17.12", 0}, // the commit it was built from
		{"3.15.85.m0c2bba80", "3.15.85", 0},
		{"2.8.13.1ec003e", "2.8.13", 0},
		{"9.4.57.v20241219", "9.4.56", 1}, // the day of the build, as a tag writes it
		{"9.0.2-20261031", "9.0.2", 0},    // or alone
		{"11.0.0-M1", "11.0.0", -1},       // milestones come before the release and its candidates
		{"9.0.0.M27", "9.0.0.M4", 1},
		{"10.1.0-RC1", "10.1.0-M17", 1},
		{"11.0.5", "11.0.0-M1", 1},
		{"4.2-milestone-2", "4.2", -1},
		{"1.150.0-insider", "1.150.0", -1},
		{"1.1.1w", "1.1.1v", 1},
		{"1.1.1a", "1.1.2", -1},
		{"1.1.1za", "1.1.1z", 1}, // OpenSSL after "z": za, zb ... zz
		{"1.1.1zk", "1.1.1zb", 1},
		{"1.1.1zk", "1.1.1zk", 0},
		{"1.1.1zk", "1.1.2", -1},
		{"0.9.8za", "0.9.8y", 1},
		{"3.5.0", "1.0.2zl", 1},
		{"1.0.2p", "1.0.2", 1},
		{"10.0.19045.3693", "10.0.19045.3692", 1},
		{"10.0.19045.3693", "10.0.19044.9999", 1},
		{"DSM 7.1.1-42962", "7.1.1", 0},
		{"DSM 7.1.1-42962", "7.1.2", -1},
		{"1.0-rc1", "1.0", -1},
		{"1.0-rc1", "1.0.0", -1},
		{"1.0-rc2", "1.0-rc1", 1},
		{"1.0-beta", "1.0-rc1", -1},
		{"1.0-alpha", "1.0-beta", -1},
		{"1.0b2", "1.0a9", 1},
		{"1.0rc1", "1.0-RC1", 0},
		{"1.0~rc1", "1.0", -1},
		{"8.9p1", "8.9", 1},
		{"8.9p1", "9.0", -1},
		{"2.0-sp1", "2.0", 1},
		{"1.2.3+dfsg", "1.2.3", 0},
		{"1.2.3-4ubuntu1", "1.2.3", 0},
		{"1.2.3 GA", "1.2.3", 0},
		{"1.0-SNAPSHOT", "1.0", -1},
		{"20230101", "20221231", 1},
		{"115.0esr", "115.0", 0},
		{"1.99999999999999999", "1.2", 1},
	}
	for _, tt := range tests {
		t.Run(tt.a+"|"+tt.b, func(t *testing.T) {
			t.Parallel()
			got, ok := CompareVersions(tt.a, tt.b)
			if !ok {
				t.Fatalf("CompareVersions(%q,%q) not comparable", tt.a, tt.b)
			}
			if got != tt.want {
				t.Fatalf("CompareVersions(%q,%q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
			if back, _ := CompareVersions(tt.b, tt.a); back != -tt.want {
				t.Fatalf("not antisymmetric: reverse = %d", back)
			}
		})
	}
}

func TestCompareVersions_NotComparable(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"", "   ", "unknown", "latest", "n/a", "Build 268273", "patch 3", "x86_64", "R2", "(1.2)", "1.2.3-foo", "1.0-ubuntu", "1.0.git2023",
		"7.2.x", ".", strings.Repeat("1.", 40) + "1", strings.Repeat("9", 40), strings.Repeat("a", 200) + "1",
		"1.99999999999999999999999",
	} {
		if _, ok := CompareVersions(s, "1.0"); ok {
			t.Errorf("CompareVersions(%.30q, 1.0) claimed to be comparable", s)
		}
		if _, ok := CompareVersions("1.0", s); ok {
			t.Errorf("CompareVersions(1.0, %.30q) claimed to be comparable", s)
		}
	}
}

func TestVersionRange_Contains(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		r    VersionRange
		v    string
		want Tri
	}{
		{"all versions", VersionRange{}, "1.0", Yes},
		{"all versions, unknown version", VersionRange{}, "weird", Yes},
		{"start incl at bound", VersionRange{StartIncl: "7.0"}, "7.0.0", Yes},
		{"start incl below", VersionRange{StartIncl: "7.0"}, "6.9", No},
		{"start excl at bound", VersionRange{StartExcl: "7.0"}, "7.0", No},
		{"start excl above", VersionRange{StartExcl: "7.0"}, "7.0.1", Yes},
		{"end incl at bound", VersionRange{EndIncl: "7.2.4"}, "7.2.4", Yes},
		{"end incl above", VersionRange{EndIncl: "7.2.4"}, "7.2.5", No},
		{"end excl at bound", VersionRange{EndExcl: "7.2.4"}, "7.2.4", No},
		{"end excl below", VersionRange{EndExcl: "7.2.4"}, "7.2.3", Yes},
		{"closed interval inside", VersionRange{StartIncl: "7.0", EndExcl: "7.2.4"}, "7.1.9", Yes},
		{"closed interval outside high", VersionRange{StartIncl: "7.0", EndExcl: "7.2.4"}, "7.2.4", No},
		{"vendor string inside", VersionRange{StartIncl: "7.0", EndExcl: "7.2.4"}, "7.1.1 build 55", Yes},
		{"1.1.1w vs end excl 1.1.1w", VersionRange{EndExcl: "1.1.1w"}, "1.1.1w", No},
		{"3.5.0 vs before 0.9.8za", VersionRange{EndExcl: "0.9.8za"}, "3.5.0", No},
		{"1.0.2zc in 1.0.2 to 1.0.2zd", VersionRange{StartIncl: "1.0.2", EndExcl: "1.0.2zd"}, "1.0.2zc", Yes},
		{"1.1.1zk vs up to 1.1.1z", VersionRange{StartIncl: "1.1.1", EndIncl: "1.1.1z"}, "1.1.1zk", No},
		{"from a milestone", VersionRange{StartIncl: "11.0.0-M1", EndIncl: "11.0.27"}, "11.0.9", Yes},
		{"a commit after the release", VersionRange{EndExcl: "1.17.12"}, "1.17.12-d3ba1c85", No},
		{"a commit after the last affected release", VersionRange{EndIncl: "1.17.12"}, "1.17.12-d3ba1c85", Yes},
		{"two builds of one release", VersionRange{EndExcl: "1.17.12-a1b2c3d"}, "1.17.12-d3ba1c85", Unknown},
		{"the day a build was made", VersionRange{EndExcl: "9.0.3"}, "9.0.2-20261031", Yes},
		{"the day a build was made, fixed", VersionRange{EndExcl: "9.0.2"}, "9.0.2-20261031", No},
		{"two builds of one release by their days", VersionRange{EndExcl: "6.5-20251213"}, "6.5-20240427", Yes},
		{"the release against one build of it", VersionRange{EndExcl: "6.6.8-20251023"}, "6.6.8", Unknown},
		{"a day counted in the numbers", VersionRange{EndExcl: "6.6.8.20251023"}, "6.6.8", Yes},
		{"a day counted in the numbers, a year's line", VersionRange{EndExcl: "23.1.20260601"}, "23.1.5", Yes},
		{"a number that is no day", VersionRange{EndExcl: "2.0-20269999"}, "2.0-20269998", Yes},
		{"build metadata is not before its release", VersionRange{EndExcl: "11.6.14"}, "11.6.14+security-04", No},
		{"build metadata at the last affected release", VersionRange{EndIncl: "11.6.14"}, "11.6.14+security-04", Unknown},
		{"build metadata, counted", VersionRange{EndExcl: "11.6.14+security-04"}, "11.6.14+security~03", Yes},
		{"a release is before its later build", VersionRange{StartIncl: "11.6.0", EndExcl: "11.6.14+security-04"}, "11.6.14", Yes},
		{"a release is before its last affected build", VersionRange{EndIncl: "11.6.14+security-04"}, "11.6.14", Yes},
		{"a package of the release at its fix", VersionRange{EndExcl: "16.16"}, "16.16-4", No},
		{"a package of the last affected release", VersionRange{EndIncl: "16.15"}, "16.15-2", Yes},
		{"a package of a release before the fix", VersionRange{StartIncl: "16.0", EndExcl: "16.16"}, "16.15-2", Yes},
		{"a release before its later package", VersionRange{EndExcl: "3.0.5-2"}, "3.0.5", Yes},
		{"an update counted after an underscore", VersionRange{EndExcl: "1.8.0"}, "1.8.0_20", No},
		{"an update past the last affected release", VersionRange{EndIncl: "1.8.0"}, "1.8.0_20", Unknown},
		{"a month is no package", VersionRange{EndExcl: "2023"}, "2023-10", Unknown},
		{"a build in brackets", VersionRange{EndExcl: "2023.11.4"}, "2021.2.1 (build 99602)", Yes},
		{"a build in brackets at the release", VersionRange{EndExcl: "2023.11.4"}, "2023.11.4 (Build 147586)", Unknown},
		{"a note in brackets", VersionRange{EndExcl: "7.1.1"}, "7.1.1 (32-bit)", No},
		{"a beta counted after a dot", VersionRange{EndExcl: "0.108.0"}, "0.108.0-b.53", Yes},
		{"a post-release", VersionRange{EndIncl: "1.9.0"}, "1.9.0-post.1", No},
		{"a hotfix written apart", VersionRange{EndExcl: "2026.4.1 HF3"}, "2026.4.1", Yes},
		{"the hotfix itself", VersionRange{EndExcl: "2026.4.1 HF3"}, "2026.4.1-HF3", No},
		{"a build of the last affected release", VersionRange{EndIncl: "2026.2.1"}, "2026.2.1.40000", Yes},
		{"a build of the one release listed", VersionRange{StartIncl: "14.0", EndIncl: "14.0"}, "14.0.0.33046", Yes},
		{"a build of the fixed release", VersionRange{EndExcl: "2026.2.1"}, "2026.2.1.40000", No},
		{"a build of a later release", VersionRange{EndIncl: "2026.2.1"}, "2026.2.2.40000", No},
		{"a fourth number that counts fixes", VersionRange{EndIncl: "8.0.9"}, "8.0.9.12", No},
		{"a release that does not say its build", VersionRange{EndExcl: "2026.2.1.41000"}, "2026.2.1", Yes},
		{"an alpha after the release's first build", VersionRange{StartIncl: "6.0.0-0", EndExcl: "6.0.0-beta3"}, "6.0.0-alpha2", Yes},
		{"the release after its last affected build", VersionRange{StartIncl: "6.0.0-0", EndExcl: "6.0.0-beta3"}, "6.0.0", No},
		{"a release before the first build of the next", VersionRange{StartIncl: "6.0.0-0", EndExcl: "6.0.0-beta3"}, "5.9.9", No},
		{"the first package of the fixed release", VersionRange{EndExcl: "16.16"}, "16.16-0", No},
		{"unparseable version", VersionRange{StartIncl: "7.0"}, "weird", Unknown},
		{"empty version", VersionRange{EndExcl: "7.0"}, "", Unknown},
		{"unparseable bound", VersionRange{EndExcl: "next"}, "1.0", Unknown},
		{"definite violation beats unknown bound", VersionRange{StartIncl: "9.0", EndExcl: "next"}, "1.0", No},
		{"unknown bound, other satisfied", VersionRange{StartIncl: "1.0", EndExcl: "next"}, "2.0", Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.r.Contains(tt.v); got != tt.want {
				t.Fatalf("Contains(%q) = %v, want %v", tt.v, got, tt.want)
			}
		})
	}
}

func TestVersionRange_String(t *testing.T) {
	t.Parallel()
	for r, want := range map[VersionRange]string{
		{}:                                     "all versions",
		{StartIncl: "7.0", EndExcl: "7.2.1"}:   "7.0 or later, before 7.2.1",
		{StartExcl: "7.0", EndIncl: "7.2.1"}:   "later than 7.0, up to 7.2.1",
		{StartIncl: "7.2.4", EndIncl: "7.2.4"}: "version 7.2.4",
		{EndExcl: "2.4.58"}:                    "before 2.4.58",
	} {
		if got := r.String(); got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
	}
}

func FuzzCompareVersions(f *testing.F) {
	for _, s := range []string{"7.2.4", "7.2", "v2.4.57", "1.1.1w", "7.0.0 build 1234", "10.0.19045.3693", "DSM 7.1.1-42962", "1.0-rc1", "8.9p1", "1.0~beta2", "", "x", "1.0+meta"} {
		f.Add(s, s, s)
		f.Add(s, "1.0", "2.0.1")
	}
	f.Fuzz(func(t *testing.T, a, b, c string) {
		ab, okAB := CompareVersions(a, b)
		ba, okBA := CompareVersions(b, a)
		if okAB != okBA {
			t.Fatalf("comparability not symmetric for %q,%q", a, b)
		}
		if okAB && ab != -ba {
			t.Fatalf("not antisymmetric for %q,%q: %d vs %d", a, b, ab, ba)
		}
		if aa, ok := CompareVersions(a, a); ok && aa != 0 {
			t.Fatalf("not reflexive for %q", a)
		}
		// consistency (transitivity of <=) when all three parse
		bc, okBC := CompareVersions(b, c)
		ac, okAC := CompareVersions(a, c)
		if okAB && okBC && okAC && ab <= 0 && bc <= 0 && ac > 0 {
			t.Fatalf("not transitive: %q <= %q <= %q but %q > %q", a, b, c, a, c)
		}
		// ranges never panic and never claim Yes for an incomparable version
		r := VersionRange{StartIncl: b, EndExcl: c}
		if _, ok := CompareVersions(a, b); !ok && r.Contains(a) == Yes && b != "" {
			t.Fatalf("Contains said Yes for incomparable %q against bound %q", a, b)
		}
	})
}

// Regression: an ignored build/revision tail must never turn "cannot tell" into
// "equal" at a range boundary (review, bug 1).
func TestVersionRange_Contains_TailsAtBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		r    VersionRange
		v    string
		want Tri
	}{
		{"citrix bleed shape fixed build", VersionRange{EndExcl: "13.1-49.15"}, "13.1-49.15", No},
		{"citrix bleed shape older build", VersionRange{EndExcl: "13.1-49.15"}, "13.1-48.47", Yes},
		{"citrix bleed shape newer build", VersionRange{EndExcl: "13.1-49.15"}, "13.1-50.1", No},
		{"citrix bleed vs plain bound", VersionRange{EndExcl: "13.1"}, "13.1-48.47", Unknown},
		{"synology revision vs longer revision", VersionRange{EndExcl: "7.1.1-42962-5"}, "DSM 7.1.1-42962", Unknown},
		{"synology older revision", VersionRange{EndExcl: "7.1.1-42962"}, "DSM 7.1.1-42900", Yes},
		{"synology same revision", VersionRange{EndExcl: "7.1.1-42962"}, "DSM 7.1.1-42962", No},
		{"java update older", VersionRange{EndExcl: "1.8.0_361"}, "1.8.0_351", Yes},
		{"java update same", VersionRange{EndExcl: "1.8.0_361"}, "1.8.0_361", No},
		{"java update newer", VersionRange{EndExcl: "1.8.0_361"}, "1.8.0_371", No},
		{"build number older", VersionRange{EndExcl: "7.0.0 build 1300"}, "7.0.0 build 1234", Yes},
		{"build number same", VersionRange{EndExcl: "7.0.0 build 1234"}, "7.0.0 build 1234", No},
		{"build number vs plain end incl", VersionRange{EndIncl: "7.0.0"}, "7.0.0 build 1234", Unknown},
		{"build number vs plain start incl", VersionRange{StartIncl: "7.0.0"}, "7.0.0 build 1234", Yes}, // a build of 7.0.0 is "7.0.0 or later"
		{"build number vs plain start excl", VersionRange{StartExcl: "7.0.0"}, "7.0.0 build 1234", Unknown},
		{"build number below release bound is still decided", VersionRange{EndExcl: "7.0.1"}, "7.0.0 build 1234", Yes},
		{"date older", VersionRange{EndExcl: "2023-10-13"}, "2023-10-12", Yes},
		{"date same", VersionRange{EndExcl: "2023-10-12"}, "2023-10-12", No},
		{"opaque revision vs same revision", VersionRange{EndIncl: "1.2.3-4ubuntu1"}, "1.2.3-4ubuntu1", Yes},
		{"opaque revision vs other revision", VersionRange{EndIncl: "1.2.3-4ubuntu1"}, "1.2.3-5ubuntu1", Unknown},
		{"ga word vs plain", VersionRange{EndExcl: "1.2.3"}, "1.2.3 GA", Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.r.Contains(tt.v); got != tt.want {
				t.Fatalf("%+v.Contains(%q) = %v, want %v", tt.r, tt.v, got, tt.want)
			}
		})
	}
	// the plain order still ignores tails (and stays transitive)
	if c, ok := CompareVersions("7.0.0 build 1234", "7.0.0"); !ok || c != 0 {
		t.Fatalf("CompareVersions with build tail = %d,%v", c, ok)
	}
}

// Regression: digits after a separator belong to the qualifier (bug 3).
func TestCompareVersions_QualifierNumbersAfterSeparator(t *testing.T) {
	t.Parallel()
	for _, p := range [][2]string{
		{"2.0.0-beta.1", "2.0.0-beta.2"}, {"2.0.0-rc.1", "2.0.0-rc.2"}, {"2.0.0-rc-1", "2.0.0-rc-2"},
		{"2.0.0-rc 1", "2.0.0-rc 2"}, {"2.0.0_rc_1", "2.0.0_rc_2"}, {"2.0 sp 1", "2.0 sp 2"}, {"2.0.0-rc.9", "2.0.0-rc.10"},
	} {
		if c, ok := CompareVersions(p[0], p[1]); !ok || c != -1 {
			t.Errorf("CompareVersions(%q,%q) = %d,%v want -1", p[0], p[1], c, ok)
		}
	}
	if c, _ := CompareVersions("2.0.0-rc.1", "2.0.0-rc1"); c != 0 {
		t.Errorf("rc.1 and rc1 differ: %d", c)
	}
}

// Regression: "0" and "0.0.0" are placeholders, not versions (bug 5).
func TestVersionRange_Contains_PlaceholderIsUnknown(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"0", "0.0", "0.0.0", "v0.0.0.0", "0.0.0 build 12"} {
		for _, r := range []VersionRange{{EndExcl: "6.1.2"}, {StartIncl: "6.0"}, {StartIncl: "0", EndExcl: "1"}} {
			if got := r.Contains(v); got != Unknown {
				t.Errorf("%+v.Contains(%q) = %v, want unknown", r, v, got)
			}
		}
	}
	if got := (VersionRange{StartIncl: "0", EndExcl: "6.1.2"}).Contains("5"); got != Yes {
		t.Errorf("a zero bound must still work: %v", got)
	}
	if got := (VersionRange{}).Contains("0"); got != Yes {
		t.Errorf("all versions: %v", got)
	}
	if c, ok := CompareVersions("0", "1"); !ok || c != -1 {
		t.Errorf("plain order of 0: %d,%v", c, ok)
	}
}

// Debian's tilde sorts before the release itself, whatever word follows it ("10.1.61~us1" is a repack of 10.1.61, "1.0~git" a
// snapshot before 1.0). The word does not tell which of the two it is, so such a version orders against every other release, and
// against the release itself or another pre-release of it it is undecidable: a range that starts or ends at that release, or an
// exact list naming it, never decides it.
func TestCompareVersions_DebianTilde(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"10.1.61~us1", "7.0.81", 1, true},
		{"10.1.61~us1", "10.1.60", 1, true},
		{"10.1.61~us1", "10.1.61", 0, false}, // a repack of 10.1.61 or a snapshot before it: no order against the release itself
		{"1.7.24~ds1", "1.7.24", 0, false},
		{"1.7.24~ds1", "1.7.24+b1", 0, false},
		{"1.7.24~ds1", "1.7.24p1", -1, true},
		{"10.1.61~us1", "10.1.61.1", -1, true},
		{"10.1.61~us1", "10.1.62", -1, true},
		{"1.7.24~ds1", "1.7.23", 1, true},
		{"1.0~git", "1.0", 0, false},
		{"1.0~git", "0.9", 1, true},
		{"10.1.61~us1", "10.1.61~us1", 0, true},
		{"10.1.61~us1", "10.1.61-rc1", 0, false}, // two pre-releases of one release: no order is known
		{"10.1.61~us1", "10.1.61~us2", 0, false},
	} {
		got, ok := CompareVersions(c.a, c.b)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("CompareVersions(%s, %s) = %d %v, want %d %v", c.a, c.b, got, ok, c.want, c.ok)
		}
		if back, ok := CompareVersions(c.b, c.a); ok != c.ok || ok && back != -c.want {
			t.Errorf("CompareVersions(%s, %s) = %d %v, want %d %v", c.b, c.a, back, ok, -c.want, c.ok)
		}
	}
	for _, c := range []struct {
		r    VersionRange
		v    string
		want Tri
	}{
		{VersionRange{StartIncl: "7.0.0", EndIncl: "7.0.79"}, "10.1.61~us1", No},
		{VersionRange{EndExcl: "10.1.62"}, "10.1.61~us1", Yes},
		{VersionRange{EndExcl: "10.1.61"}, "10.1.61~us1", Unknown},
		{VersionRange{StartIncl: "1.7.24", EndExcl: "1.7.30"}, "1.7.24~ds1", Unknown},
		{VersionRange{StartIncl: "1.7.24", EndIncl: "1.7.24"}, "1.7.24~ds1", Unknown},
		{VersionRange{StartExcl: "1.7.23", EndExcl: "1.7.24"}, "1.7.24~ds1", Unknown},
		{VersionRange{StartIncl: "10.1.61-rc1"}, "10.1.61~us1", Unknown},
	} {
		if got := c.r.Contains(c.v); got != c.want {
			t.Errorf("%+v.Contains(%s) = %v, want %v", c.r, c.v, got, c.want)
		}
	}
}

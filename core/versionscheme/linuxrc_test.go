package versionscheme

import (
	"strings"
	"testing"
)

func spanOf(a, b, c string) (out struct {
	Span
	ok bool
}) {
	out.Span, out.ok = LinuxKernel.Span(a, b, c)
	return out
}

// A kernel range bound written "N.N-rcN" is a pre-release before the line's first release. The strings are the ones kernel.org's
// records carry (positive column) and the neighbours that are other notations and stay unread (negative column).
func TestLinuxKernel_PreReleaseBoundReads(t *testing.T) {
	t.Parallel()
	read := []string{"7.4-rc2", "7.4-rc10", "6.0-rc1", "5.18-rc3", "5.7-rc1", "6.5-rc7", "2.6.12-rc2"}
	unread := []string{
		"6.9-rc3+", "v6.9-rc1", "v2.6.12-rc2", "6.1-rc4-g2f3b1a", "5.15.0-rc3-generic", "5.15.0-rc3", "5.12-rc", "7.4-rc0", "7.4-rc",
		"4.1*", "4.1.x", "1da177e4c3f4", "009fc857c5f6", "linux-5.12.y", "8.1.0-rc0-x", "6.9 -rc3", "6.9-RC3",
		"6.8.0-45-generic", "6.1.76-1", "5.14.0-362.el9", "5.15.0.91", "5.10.0-27-amd64", "6.1.0-rc3.1",
	}
	for _, s := range read {
		sp, ok := LinuxKernel.Span("", s, "")
		if !ok || sp.End == nil || sp.End.Rank != -1 || sp.End.Display != s {
			t.Errorf("%q as a bound: %+v %v", s, sp, ok)
		}
	}
	for _, s := range unread {
		for _, sp := range []struct {
			Span
			ok bool
		}{spanOf("", s, ""), spanOf(s, "", "")} {
			switch {
			case !sp.ok:
			case strings.Contains(s, "rc"):
				t.Errorf("%q must stay unread as a bound", s)
			case sp.End != nil && sp.End.Rank == -1, sp.Start != nil && sp.Start.Rank == -1:
				t.Errorf("%q must not read as a pre-release", s)
			}
		}
	}
	// a device's own version is never read in this form, as a bound-only notation (a dirty tag stays unread)
	for _, s := range append(read, "6.9-rc3+", "v6.9-rc1", "6.1-rc4-g2f3b1a") {
		if _, ok := LinuxKernel.Installed(s, ""); ok {
			t.Errorf("a device reporting %q must stay unread", s)
		}
		if _, ok := LinuxKernel.Parse(s); ok && s != "" {
			t.Errorf("Parse reads %q: only Span may", s)
		}
	}
}

func TestLinuxKernel_PreReleaseOrder(t *testing.T) {
	t.Parallel()
	v := func(s string) Version {
		sp, ok := LinuxKernel.Span("", s, "")
		if !ok {
			t.Fatalf("%q", s)
		}
		return *sp.End
	}
	rel := func(s string) Version {
		x, ok := LinuxKernel.Parse(s)
		if !ok {
			t.Fatalf("%q", s)
		}
		return x
	}
	cases := []struct {
		a, b Version
		want int
		why  string
	}{
		{v("7.4-rc2"), v("7.4-rc10"), -1, "numeric, not text"},
		{v("7.4-rc10"), rel("7.4"), -1, "a pre-release is before the final"},
		{v("7.4-rc2"), rel("7.4.0"), -1, "never equal to the final"},
		{v("7.4-rc2"), rel("7.4.1"), -1, "before a stable release"},
		{rel("7.3.9"), v("7.4-rc1"), -1, "after the line before"},
		{v("7.4-rc1"), v("7.4-rc1"), 0, "itself"},
		{v("2.6.12-rc2"), rel("2.6.12"), -1, "before 3.0 the line has three numbers"},
	}
	for _, c := range cases {
		if got, ok := Compare(c.a, c.b); !ok || got != c.want {
			t.Errorf("%s %s vs %s: %d %v, want %d (%s)", c.a.Display, "", c.b.Display, got, ok, c.want, c.why)
		}
	}
	if trainFirst(v("7.4-rc2")) {
		t.Error("a pre-release is not its line's first release")
	}
	if sameTrain(v("7.4-rc2"), rel("7.4.1")) {
		t.Error("a pre-release is a train of its own")
	}
}

// The mainline record "5.19 lessThan 7.4-rc2" beside stable rows: a branch without a stable fix is placed by release order (affected),
// a kernel before the introduced version is outside every range, and a pre-release is never named as the fix.
func TestLinuxKernel_PreReleaseBoundsJudge(t *testing.T) {
	t.Parallel()
	sp := spans(t, LinuxKernel, [3]string{"5.19", "6.1.30", ""}, [3]string{"5.19", "7.4-rc2", ""})
	runJudge(t, LinuxKernel, sp, []judgeCase{
		{"EOL branch without a stable fix", "6.4.5", "", Affected, "7.4", "below the mainline pre-release; the fix is named as the final release of its line"},
		{"stable branch fixed", "6.1.30", "", NotAffected, "", "own branch fix"},
		{"stable branch before its fix", "6.1.10", "", Affected, "6.1.30", "the stable fix is named"},
		{"older than the introduced version", "5.15.100", "", NotAffected, "", "before 5.19"},
		{"the final of the line", "7.4", "", NotAffected, "", "the pre-release is before the final"},
		{"a stable release of the line", "7.4.1", "", NotAffected, "", "after the pre-release"},
		{"the line's first release, written 7.4.0", "7.4.0", "", NotAffected, "", "the same release as 7.4"},
	})
	// a span between two pre-releases holds no release: every release of the line is after it
	between := spans(t, LinuxKernel, [3]string{"7.4-rc1", "7.4-rc5", ""})
	runJudge(t, LinuxKernel, between, []judgeCase{
		{"the line's final", "7.4", "", NotAffected, "", "after rc5"},
		{"the line's first release, written 7.4.0", "7.4.0", "", NotAffected, "", "after rc5"},
		{"the line before", "7.3.9", "", NotAffected, "", "before rc1"},
		{"the line after", "7.5", "", NotAffected, "", "after rc5"},
	})
	intro := spans(t, LinuxKernel, [3]string{"7.4-rc1", "7.4.8", ""})
	runJudge(t, LinuxKernel, intro, []judgeCase{
		{"before the pre-release start", "7.3.20", "", NotAffected, "", "introduced in 7.4-rc1"},
		{"inside", "7.4.2", "", Affected, "7.4.8", "same train"},
		{"the final", "7.4", "", Affected, "7.4.8", "after the start"},
	})
}

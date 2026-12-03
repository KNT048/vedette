package rpmver

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The cases of rpm's own test suite for rpmvercmp (tests/rpmvercmp.at): versions and releases as rpm orders them.
func TestVercmp_RPMsOwnCases(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0", "2.0", -1}, {"2.0", "1.0", 1},
		{"2.0.1", "2.0.1", 0}, {"2.0", "2.0.1", -1}, {"2.0.1", "2.0", 1},
		{"2.0.1a", "2.0.1a", 0}, {"2.0.1a", "2.0.1", 1}, {"2.0.1", "2.0.1a", -1},
		{"5.5p1", "5.5p1", 0}, {"5.5p1", "5.5p2", -1}, {"5.5p2", "5.5p1", 1},
		{"5.5p10", "5.5p10", 0}, {"5.5p1", "5.5p10", -1}, {"5.5p10", "5.5p1", 1},
		{"10xyz", "10.1xyz", -1}, {"10.1xyz", "10xyz", 1},
		{"xyz10", "xyz10", 0}, {"xyz10", "xyz10.1", -1}, {"xyz10.1", "xyz10", 1},
		{"xyz.4", "xyz.4", 0}, {"xyz.4", "8", -1}, {"8", "xyz.4", 1}, {"xyz.4", "2", -1}, {"2", "xyz.4", 1},
		{"5.5p2", "5.6p1", -1}, {"5.6p1", "5.5p2", 1}, {"5.6p1", "6.5p1", -1}, {"6.5p1", "5.6p1", 1},
		{"6.0.rc1", "6.0", 1}, {"6.0", "6.0.rc1", -1},
		{"10b2", "10a1", 1}, {"10a2", "10b2", -1},
		{"1.0aa", "1.0aa", 0}, {"1.0a", "1.0aa", -1}, {"1.0aa", "1.0a", 1},
		{"10.0001", "10.0001", 0}, {"10.0001", "10.1", 0}, {"10.1", "10.0001", 0}, {"10.0001", "10.0039", -1}, {"10.0039", "10.0001", 1},
		{"4.999.9", "5.0", -1}, {"5.0", "4.999.9", 1},
		{"20101121", "20101121", 0}, {"20101121", "20101122", -1}, {"20101122", "20101121", 1},
		{"2_0", "2_0", 0}, {"2.0", "2_0", 0}, {"2_0", "2.0", 0},
		{"a", "a", 0}, {"a+", "a+", 0}, {"a+", "a_", 0}, {"a_", "a+", 0}, {"+a", "+a", 0}, {"+a", "_a", 0}, {"_a", "+a", 0},
		{"+_", "+_", 0}, {"_+", "+_", 0}, {"_+", "_+", 0}, {"+", "_", 0}, {"_", "+", 0},
		{"1.0~rc1", "1.0~rc1", 0}, {"1.0~rc1", "1.0", -1}, {"1.0", "1.0~rc1", 1}, {"1.0~rc1", "1.0~rc2", -1}, {"1.0~rc2", "1.0~rc1", 1},
		{"1.0~rc1~git123", "1.0~rc1~git123", 0}, {"1.0~rc1~git123", "1.0~rc1", -1}, {"1.0~rc1", "1.0~rc1~git123", 1},
		{"1.0^", "1.0^", 0}, {"1.0^", "1.0", 1}, {"1.0", "1.0^", -1},
		{"1.0^git1", "1.0^git1", 0}, {"1.0^git1", "1.0", 1}, {"1.0", "1.0^git1", -1}, {"1.0^git1", "1.0^git2", -1}, {"1.0^git2", "1.0^git1", 1},
		{"1.0^git1", "1.01", -1}, {"1.01", "1.0^git1", 1},
		{"1.0^20160101", "1.0^20160101", 0}, {"1.0^20160101", "1.0.1", -1}, {"1.0.1", "1.0^20160101", 1},
		{"1.0^20160101^git1", "1.0^20160101^git1", 0}, {"1.0^20160102", "1.0^20160101^git1", 1}, {"1.0^20160101^git1", "1.0^20160102", -1},
		{"1.0~rc1^git1", "1.0~rc1^git1", 0}, {"1.0~rc1^git1", "1.0~rc1", 1}, {"1.0~rc1", "1.0~rc1^git1", -1},
		{"1.0^git1~pre", "1.0^git1~pre", 0}, {"1.0^git1", "1.0^git1~pre", 1}, {"1.0^git1~pre", "1.0^git1", -1},
		{"1b.fc17", "1b.fc17", 0}, {"1b.fc17", "1.fc17", -1}, {"1.fc17", "1b.fc17", 1},
		{"1g.fc17", "1g.fc17", 0}, {"1g.fc17", "1.fc17", 1}, {"1.fc17", "1g.fc17", -1},
	} {
		if got := Vercmp(c.a, c.b); got != c.want {
			t.Errorf("Vercmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// Real installed and fixed versions of Rocky, AlmaLinux and Red Hat Enterprise Linux 9 packages, each pair ordered by rpm itself
// (rpm.vercmp in a Rocky Linux 9 container): Compare must agree on every one.
func TestCompare_AgreesWithRPMOnRealPackages(t *testing.T) {
	t.Parallel()
	f, err := os.Open("testdata/rpm-vercmp-pairs.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) != 3 {
			t.Fatalf("line %q", sc.Text())
		}
		want, _ := strconv.Atoi(p[2])
		got, ok := CompareStrings(p[0], p[1])
		if !ok || got != want {
			t.Errorf("Compare(%s, %s) = %d (parsed %v), rpm says %d", p[0], p[1], got, ok, want)
		}
		n++
	}
	if n < 1000 {
		t.Fatalf("%d pairs read", n)
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"2.34-290.el9_9", "0:2.34-290.el9_9", true},
		{"1:1.20.1-14.el9_2.1", "1:1.20.1-14.el9_2.1", true},
		{"02:1.0-1", "2:1.0-1", true},
		{"0:9.9p1-17.el9_9.rocky.0.1", "0:9.9p1-17.el9_9.rocky.0.1", true},
		{"8.0.35", "0:8.0.35", true},
		{"3.6.2-1.module+el9.2.0+15283+2c5fc1d5", "0:3.6.2-1.module+el9.2.0+15283+2c5fc1d5", true},
		{"", "", false}, {"x:1.0-1", "", false}, {"1.0-", "", false}, {":1.0", "", false}, {"1.0 -1", "", false}, {"-1", "", false},
		{strings.Repeat("1", 201), "", false},
	} {
		e, ok := Parse(c.in)
		if ok != c.ok || ok && e.String() != c.want {
			t.Errorf("Parse(%q) = %q %v, want %q %v", c.in, e.String(), ok, c.want, c.ok)
		}
	}
	// the epoch decides first, as a number; a release only one side names does not decide
	for _, c := range []struct {
		a, b string
		want int
	}{{"1:1.0-1", "0:9.9-9", 1}, {"10:1.0-1", "9:1.0-1", 1}, {"1.0", "1.0-5.el9", 0}, {"0:2.34-60.el9_2.7", "2.34-290.el9_9", -1}} {
		if got, ok := CompareStrings(c.a, c.b); !ok || got != c.want {
			t.Errorf("Compare(%q, %q) = %d %v, want %d", c.a, c.b, got, ok, c.want)
		}
	}
}

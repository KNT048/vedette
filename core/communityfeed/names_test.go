package communityfeed

import (
	"slices"
	"strings"
	"testing"
)

func TestLineStart_OfEachScheme(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ scheme, v, want string }{
		{"dotted/1", "2.55.3", "2.55"}, {"dotted/1", "1.1.1n", "1.1.1"}, {"dotted/1", "115.12", "115"}, {"dotted/1", "7", ""}, {"dotted/1", "0", ""},
		{"dotted/1", "4.3p30", "4.3"}, {"dotted/1", "13.1-49.13", "13.1"}, {"dotted/1", "2.4.0-rc1", ""}, {"dotted/1", "2.4.1-rc1", "2.4"}, {"dotted/1", "10.2.9-h1", "10.2.9"},
		{"dotted/1", "1.8.0-77", "1.8.0"}, {"dotted/1", "2016-sp2", "2016"}, {"dotted/1", "2-rc1", ""},
		{"java/1", "1.8.0_77", "8"}, {"java/1", "17.0.10", "17.0.0"}, {"juniper-junos/1", "21.4R3-S7", "21.4"}, {"juniper-junos/1", "15.1X49-D200", "15.1X49"},
		{"vmware-esxi/1", "ESXi80U3d-24585383", "8.0"}, {"synology-dsm/1", "7.2.1-69057-5", "7.2.1"}, {"citrix-netscaler/1", "14.1-73.37", "14.1"},
		{"linux-kernel/1", "6.1.149", "6.1"}, {"linux-kernel/1", "6.17", ""}, {"tomcat/1", "9.0.1", ""},
	} {
		got, ok := LineStart(c.scheme, c.v)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("LineStart(%s, %q) = %q, %v; want %q", c.scheme, c.v, got, ok, c.want)
		}
	}
}

func TestQuoteReleases_WordsPairsAndNoSeverity(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		scheme, quote string
		want          []string
	}{
		{"java/1", "Java SE: 6u113, 7u99, and 8u77; Java SE Embedded: 8u77.", []string{"1.6.0_113", "1.7.0_99", "1.8.0_77"}},
		{"dotted/1", "Fixed in bash 4.3 patch 30 (CVSS 9.8).", []string{"4.3", "4.3p30", "30"}},
		{"dotted/1", "Base score of 7.5; fixed in 2.55.3.", []string{"2.55.3"}},
		{"juniper-junos/1", "21.4 versions before 21.4R3-S7, on SRX5800 and SRX4600", []string{"21.4", "21.4R3-S7"}},
	} {
		if got := QuoteReleases(c.scheme, c.quote); !slices.Equal(got, c.want) {
			t.Errorf("%s %q = %q, want %q", c.scheme, c.quote, got, c.want)
		}
	}
}

// A range never runs backwards: its start is before its end in the scheme's order (or the same release as an included end).
func TestValidate_TheStartIsBeforeTheEnd(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		scheme, introduced, fixed, last string
		ok                              bool
	}{
		{"dotted/1", "2.4", "2.4.0-rc1", "", false}, {"dotted/1", "2.4", "2.4.1-rc1", "", true}, {"dotted/1", "2.4.0", "2.4.0-rc1", "", false}, {"dotted/1", "4.3p30", "4.3", "", false},
		{"dotted/1", "4.3", "4.3p30", "", true}, {"dotted/1", "2.56.1", "2.50.2", "", false}, {"dotted/1", "4.3p29", "", "4.3p29", true},
		{"dotted/1", "4.3", "", "4.3.0", true}, {"dotted/1", "4.3", "4.3.0", "", false}, {"dotted/1", "1.0-alpha1", "1.0-beta1", "", true},
		{"juniper-junos/1", "22.2", "21.4R3-S7", "", false}, {"juniper-junos/1", "21.4", "21.4R3-S7", "", true},
		{"java/1", "8", "", "1.8.0_77", true}, {"java/1", "17.0.0", "1.8.0_77", "", false},
	} {
		cl := validClaim()
		cl.Scheme, cl.Introduced, cl.Fixed, cl.LastAffected = c.scheme, c.introduced, c.fixed, c.last
		err := cl.Validate()
		if (err == nil) != c.ok || err != nil && !strings.HasSuffix(err.Error(), "bounds: introduced not before the end") {
			t.Errorf("%s %s to %s%s: %v, want ok %v", c.scheme, c.introduced, c.fixed, c.last, err, c.ok)
		}
	}
}

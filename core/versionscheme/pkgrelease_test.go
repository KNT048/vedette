package versionscheme

import "testing"

func TestPackageRelease(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"3.5.4.2~bookworm":     "3.5.4.2",
		"12.4+deb12":           "12.4",
		"7.8-debian12":         "7.8",
		"0.23.0~debian-trixie": "0.23.0",
		"2.14.3.bookworm":      "2.14.3",
		"1.167.1+bookworm1":    "1.167.1",
		"6.0.9+bpo12":          "6.0.9",
		"1.8.2~ubuntu24.04":    "1.8.2",
		"11.4.14+maria~deb12":  "11.4.14",
		"2.1.1+ent":            "2.1.1",
		"3.7.1+dfsg":           "3.7.1",
		"11.6.14+security-04":  "11.6.14+security-04",
		"1.34.6+k3s1":          "1.34.6+k3s1",
		"13.0.5.citus":         "13.0.5",
		"8.0.46-37":            "8.0.46-37", // the packager's revision is a number the maker's own lists may give
		"26.0.0~pre1810":       "26.0.0~pre1810",
		"8.40.0~beta.4":        "8.40.0~beta.4",
		"5.4.0.Final":          "5.4.0.Final",
		"9.0.0.beta":           "9.0.0.beta",
		"4.16.0+really2.41.3":  "4.16.0+really2.41.3",
		"17.0.21+11":           "17.0.21+11",
		"1.1.1w":               "1.1.1w",
		"bookworm":             "bookworm",
		"162.0.7999.1":         "162.0.7999.1",
		"":                     "",
	} {
		if got := PackageRelease(in); got != want {
			t.Errorf("PackageRelease(%q) = %q, want %q", in, got, want)
		}
	}
}

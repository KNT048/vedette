package observe

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/debver"
)

// A source version is kept when it is a Debian version, and every one kept is one core/debver compares; the sensor links no
// comparison of versions for it.
func TestClean_SourceVersion(t *testing.T) {
	t.Parallel()
	for v, keep := range map[string]bool{
		"2.39.3-9ubuntu6.5": true, "1:10.0.8-1": true, "1.3.4-20240123-1": true, "0~20240101+git1-1~bpo12+1": true, "7": true,
		"": false, "1.0-": false, "a1.0": false, ":1.0": false, "1:": false, "1.0 2": false, "1.0;id": false, "1x:2": false,
		strings.Repeat("1", maxMetaVer): true, strings.Repeat("1", maxMetaVer+1): false,
	} {
		got := PkgMeta{SourceVersion: v}.Clean().SourceVersion
		if (got != "") != keep || keep && (got != v || !debver.Valid(got)) {
			t.Errorf("%q: kept %q, want kept %v", v, got, keep)
		}
	}
}

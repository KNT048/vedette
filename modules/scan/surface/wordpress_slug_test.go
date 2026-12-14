package surface

import (
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
)

// A folder known only from a CVE record (WPComponent.OnlyIfLinked) is asked about only when the site's pages link to it, so that the
// many folders records name never reach the site's request cap; a folder the curated table gives is asked as before.
func TestWordPressFoldersOnlyARecordNamesAreAskedWhenLinked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		comps := plugins("a1") // curated
		for i := range 4 * maxWPRequests {
			comps = append(comps, WPComponent{Kind: "plugin", Slug: fmt.Sprintf("record-only-%d", i), OnlyIfLinked: true})
		}
		comps = append(comps, WPComponent{Kind: "plugin", Slug: "zeta-forms", OnlyIfLinked: true}) // the home page links to it
		w := &wpServer{home: wpHome(t)}
		res, err := scanWP(t, w, &probeLog{}, Options{WordPress: comps})
		if err != nil {
			t.Fatal(err)
		}
		if got := w.asked(); !slices.Equal(got, []string{"/", "miss", readme("zeta-forms"), readme("a1")}) {
			t.Fatalf("paths %q", got)
		}
		if s := res.WordPress[0]; s.Stopped != "" || len(s.Asked) != 3 { // core:, zeta-forms, a1
			t.Fatalf("site %+v: the request cap was reached or a folder not linked was asked", s)
		}
	})
}

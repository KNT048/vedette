package feeds

import (
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/productid"
)

// The statements of the Office update facts (core/bulletinfacts testdata: September to December 2026): one per CVE, ranges of the
// product's versions limited to Click-to-Run installs.
func TestChannelStatements(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../core/bulletinfacts/testdata/channel-builds.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := bulletinfacts.ParseChannels(data)
	if err != nil {
		t.Fatal(err)
	}
	tl := newTally()
	got := channelStatements(f.Sources[0], []string{"Click-to-Run"}, tl)
	if len(got) == 0 || tl.Accepted != len(got) {
		t.Fatalf("%d statements, %d accepted", len(got), tl.Accepted)
	}
	i := slices.IndexFunc(got, func(s lineStatement) bool { return s.CVE == "CVE-2026-122599" })
	if i < 0 {
		t.Fatal("December's CVE is missing")
	}
	s := got[i]
	if s.StatedAt != "2026-12-08" || s.Ref != f.Sources[0].URL || !slices.Equal(s.OnlyBuilds, []string{"Click-to-Run"}) {
		t.Errorf("%+v", s)
	}
	first, last := s.Rows[0], s.Rows[len(s.Rows)-1]
	if first.Introduced != "16.0.0" || first.Fixed != "16.0.14334.21116" || last.Fixed != "16.0.20625.20202" || first.Status != "affected" {
		t.Errorf("rows %+v", s.Rows)
	}
}

// heldRecords stands for the box's catalogue: the product's CVEs with their publication day and their maker's record names.
type heldRecords map[string]productCVE

func (h heldRecords) builds(string, string, []string) (map[string]string, error) { return nil, nil }

func (h heldRecords) productCVEs(productid.Product) (map[string]productCVE, error) {
	return maps.Clone(h), nil
}

// A CVE the page does not list: published before its first entry, fixed from the listed builds on; recorded by its maker for other
// platforms only, not affected; else nothing is stated.
func TestUnlistedStatements(t *testing.T) {
	t.Parallel()
	src := bulletinfacts.ChannelSource{ID: "microsoft-365-apps", URL: "https://learn.microsoft.com/x", Product: "microsoft|office", Prefix: "16.0.",
		Apart: []string{"for mac", "for android", "online", "windows"},
		Releases: []bulletinfacts.ChannelRelease{
			{Date: "2018-11-13", Builds: []string{"9126.2315", "11001.20108"}, CVEs: []string{"CVE-2018-8522"}},
			{Date: "2026-12-08", Builds: []string{"10417.20236", "20625.20202"}, CVEs: []string{"CVE-2026-122599"}},
		}}
	got, err := unlistedStatements(src, nil, channelStatements(src, nil, newTally()), heldRecords{
		"CVE-2017-11882":  {published: "2017-11-15"},
		"CVE-2018-8522":   {published: "2018-11-14"}, // listed: the page's word
		"CVE-2026-95922":  {published: "2026-11-10", named: []string{"office365formac", "officeforandroid", "windows_10_1607"}},
		"CVE-2026-100208": {published: "2026-09-25", named: []string{"365appsforenterprise", "officeltsc2021"}},
		"CVE-2026-2":      {published: "2026-09-25"},
		"CVE-2009-1":      {},
	}, newTally())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].CVE != "CVE-2017-11882" || got[1].CVE != "CVE-2026-95922" {
		t.Fatalf("%+v", got)
	}
	var from []string
	for _, r := range got[0].Rows {
		from = append(from, r.Status+" "+r.Introduced+" "+r.Fixed)
	}
	// 9126 and 10417 (a volume line listed later) from their lowest listed build, every line past the first entry's 11001 whole
	want := []string{"fixed 16.0.9126.2315 16.0.9127.0", "fixed 16.0.10417.20236 16.0.10418.0", "fixed 16.0.11001.20108 16.0.11002.0", "fixed 16.0.11002.0 16.1"}
	if !slices.Equal(from, want) {
		t.Errorf("%q", from)
	}
	if got[1].Rows[0].Status != "unaffected" {
		t.Errorf("%+v", got[1].Rows)
	}
}

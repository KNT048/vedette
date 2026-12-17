package sensoractive

import (
	"regexp"
	"testing"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/recog"
	"github.com/knt048/vedette/core/sensorlink"
)

// A Recog suggestion's OS that a person can confirm (it names a version) becomes the person's OS, and a person's OS that a matching row
// reads (productid.ReadStatement) is matched. Only a reading of the device can then replace it (inventory lapseOS): so no confirmable
// suggestion may be a statement a row reads unless this SNMP hand path reads the same text as the same product, which also hides the
// suggestion while the device states it. Over every positive example of the fingerprint data and our overlay. Known exceptions: the
// Cisco IOS row has no version order (scheme none), so its statements are only listed as not comparable; it never lapses anything.
func TestNoConfirmableSuggestionIsAStatementOnlyAPersonHolds(t *testing.T) {
	t.Parallel()
	set, err := recog.Load()
	if err != nil {
		t.Fatal(err)
	}
	digit := regexp.MustCompile(`[0-9]`) // inventory osHasVersion: the page offers Confirm
	known := map[string]bool{"cisco|ios": true}
	checked := 0
	for _, f := range recog.Files {
		for _, fp := range set.Fingerprints(f) {
			for _, ex := range fp.Examples {
				if ex.Negative {
					continue
				}
				r, _ := set.ReadFile(f, ex.Text)
				var in sensorlink.SNMPValues // the texts of the other files reach no hand path: their suggestions must be read by no row
				if f == recog.SNMPSysDescr {
					r, _ = set.ReadSNMP("", ex.Text)
					in.SysDescr = ex.Text
				}
				if r.OS == "" || !digit.MatchString(r.OS) {
					continue
				}
				st, ok := productid.ReadStatement(r.OS)
				if !ok {
					continue
				}
				checked++
				if known[st.Product.Key] {
					continue
				}
				hand, ok := productid.ReadStatement(identifySNMP(in).OS)
				if !ok || hand.Group() != st.Group() {
					t.Errorf("%s %q: the suggestion %q is read as %s, the hand path states %q", fp.ID, ex.Text, r.OS, st.Group(), identifySNMP(in).OS)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no example renders an OS a row reads: the test checks nothing")
	}
	t.Logf("%d confirmable suggestions a row reads, each read by the hand path too or of a row without order", checked)
}

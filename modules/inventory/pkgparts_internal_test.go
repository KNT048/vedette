package inventory

import (
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// The parts are stored with the rest of a reading's pkg_meta and read back; a document written before them reads without them, and a
// text that is not a list of parts is dropped while the other fields stay.
func TestPackageParts_Stored(t *testing.T) {
	t.Parallel()
	m := observe.PkgMeta{Origin: observe.OriginDistribution, Archive: "Ubuntu", Parts: "runtime sdk"}
	if text := metaJSON(m); text != `{"origin":"distribution","archive":"Ubuntu","parts":"runtime sdk"}` || metaOf(text) != m {
		t.Errorf("stored %s, read %+v", text, metaOf(text))
	}
	if got, want := metaOf(`{"origin":"distribution","archive":"Ubuntu"}`), (observe.PkgMeta{Origin: observe.OriginDistribution, Archive: "Ubuntu"}); got != want {
		t.Errorf("an older document: %+v", got)
	}
	if got, want := metaOf(`{"vendor":"Acme","parts":"runtime; drop"}`), (observe.PkgMeta{Vendor: "Acme"}); got != want {
		t.Errorf("a list that does not fit: %+v", got)
	}
	if text := metaJSON(observe.PkgMeta{Parts: "Runtime"}); text != "" {
		t.Errorf("nothing to keep stored as %s", text)
	}
}

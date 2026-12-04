package inventory

import (
	"reflect"
	"slices"
	"testing"
)

// Every field findings reads of a device's software (MatchSoftware) is either of the line, of who read it, of a person's mark, or of
// the reading; a reading's fields are compared by ReplaceSoftware through readView, so a list that changes one of them matches the
// device again. A new MatchSoftware field must be placed here, and a reading's field added to readView: otherwise a change of it alone
// would leave the device's findings as they were.
func TestReadViewCoversTheMatchInput(t *testing.T) {
	t.Parallel()
	ofLine := []string{"ID", "Vendor", "Product", "KevKeys", "Key", "Source", "MarkedAt", "MarkedBy", "ReportedSource", "Correction", "Superseded", "ShadowedBy"}
	// Guess is the reading's instance (nmap's os_guess), part of which reading it is; SeenAt is when it was read, not what (it moves at
	// every list and decides no verdict).
	notCompared := []string{"Guess", "SeenAt"}
	ofReading := map[string]string{"Display": "display", "Version": "version", "PkgVersion": "pkgVersion", "PkgSource": "pkgSource",
		"CPE": "cpe", "SetBy": "setBy", "Packaged": "packaged", "PkgOrigin": "meta", "Meta": "meta"}
	view := reflect.TypeFor[readView]()
	for f := range reflect.TypeFor[MatchSoftware]().Fields() {
		switch {
		case slices.Contains(ofLine, f.Name), slices.Contains(notCompared, f.Name):
		case ofReading[f.Name] != "":
			if _, ok := view.FieldByName(ofReading[f.Name]); !ok {
				t.Errorf("MatchSoftware.%s is read from the reading but readView has no %s", f.Name, ofReading[f.Name])
			}
		default:
			t.Errorf("MatchSoftware.%s is not placed: add it to readView (a reading's field) or to the line's fields here", f.Name)
		}
	}
	if _, ok := view.FieldByName("confidence"); !ok {
		t.Error("readView has no confidence: which reading of a line wins (Resolve) would change unseen")
	}
}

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
	// Platform is a person's answer about the line's system (INV-60): their write announces the match, and a lapse of it too. Replaced
	// is the person's value a lapse replaced (INV-73): the lapse changes the line's value, which announces the match.
	ofLine := []string{"ID", "Vendor", "Product", "KevKeys", "Key", "Source", "MarkedAt", "MarkedBy", "ReportedSource", "Correction", "Superseded", "ShadowedBy",
		"Platform", "Replaced"}
	// Guess and SelfStated are the reading's instance (nmap's os_guess, the stated mark), part of which reading it is; SeenAt is when it was read, not what (it moves at
	// every list and decides no verdict). Ports are the device's open ports that name the reading (inv_service), which decide no verdict:
	// a change of them that lapses a person's answer announces the match (lapsePlatforms). LinePorts and LineReadAt are what every
	// network reading of the line says, on which open ports and when: like SeenAt they decide no verdict, and a mitigation's check
	// (findings M-3c) reads them at the device's next match.
	notCompared := []string{"Guess", "SelfStated", "SeenAt", "Ports", "LinePorts", "LineReadAt"}
	// ReadName is the effective reading's own display, the same readView field.
	ofReading := map[string]string{"Display": "display", "ReadName": "display", "Version": "version", "PkgVersion": "pkgVersion", "PkgSource": "pkgSource",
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
}

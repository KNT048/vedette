package inventory

import (
	"reflect"
	"slices"
	"testing"
)

// Every field findings reads of a device (MatchDevice) is either in deviceView, which every write compares before and after to decide
// whether the device is matched again, or placed here with why a change of it needs no such compare. A new MatchDevice field must be
// placed here: otherwise a write that changes only it would leave the device's findings as they were.
func TestDeviceViewCoversTheMatchInput(t *testing.T) {
	t.Parallel()
	inView := map[string]string{"OS": "os", "Model": "model", "StatedOS": "stated", "AskedOS": "asked", "AgentOS": "agent", "SNMPOS": "snmp", "SNMPModel": "snmpModel", "ManualOS": "manual", "MAC": "mac", "Kind": "kind"}
	// StatedOS is compared as one text (announcedText). ID and Name say which device, not what it runs; SNMPOSAt
	// and SNMPModelAt say when the OS or the model was stated
	// (the same SNMP answer states both: the time moves with the value read in it), and OSCorrection and ModelCorrection who set the
	// person's OS and when: none decides a verdict. Software and NotInstalled are the device's lines, compared by ReplaceSoftware
	// (readView) and announced by a person's mark. StaleCorrections is always nil.
	notInView := []string{"ID", "Name", "SNMPOSAt", "SNMPModelAt", "OSCorrection", "ModelCorrection", "Software", "NotInstalled", "StaleCorrections"}
	view := reflect.TypeFor[deviceView]()
	for f := range reflect.TypeFor[MatchDevice]().Fields() {
		switch {
		case slices.Contains(notInView, f.Name):
		case inView[f.Name] != "":
			if _, ok := view.FieldByName(inView[f.Name]); !ok {
				t.Errorf("MatchDevice.%s is compared but deviceView has no %s", f.Name, inView[f.Name])
			}
		default:
			t.Errorf("MatchDevice.%s is not placed: add it to deviceView and matchView, or to the fields here that need no compare", f.Name)
		}
	}
	placed := map[string]bool{}
	for _, v := range inView {
		placed[v] = true
	}
	for f := range view.Fields() {
		if !placed[f.Name] {
			t.Errorf("deviceView.%s is no MatchDevice field's", f.Name)
		}
	}
}

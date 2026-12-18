package inventory

import (
	"reflect"
	"strings"
	"testing"

	"github.com/knt048/vedette/internal/apischema"
)

// declaredNeverSent are the properties an answer below declares and its Go type has no field for on purpose, "METHOD path: property
// path" with the reason. Empty today: every declared property is one the server can send.
var declaredNeverSent = map[string]string{}

// Every property the web contract declares for an answer of the inventory (contract.ts, through api/openapi.json) is one the
// handler's Go answer can carry. The handlers convert their own structs into the generated types through JSON, and an optional
// property the struct lacks is dropped without a word; the web tests read mocks that fill every property, so nothing failed when the
// Devices list never sent the identity its rows show (applied). Each answer is named by the function the handler converts, so the
// check follows the handler when that function's result changes. Add an answer here when a handler of the module answers with its
// own struct.
func TestAnswersCarryEveryDeclaredProperty(t *testing.T) {
	t.Parallel()
	for _, a := range []struct {
		method, path string
		goType       reflect.Type
	}{
		{"get", "/inventory/devices", reflect.TypeOf(listPage(DeviceList{}, nil))},       // InventoryGetInventoryDevices
		{"get", "/inventory/devices/{id}", reflect.TypeOf((*Service).DetailPage).Out(0)}, // InventoryGetInventoryDevicesID
	} {
		schema, err := apischema.Response(a.method, a.path, "200")
		if err != nil {
			t.Fatal(err)
		}
		op := strings.ToUpper(a.method) + " " + a.path
		for _, p := range apischema.Missing(schema, a.goType) {
			if _, ok := declaredNeverSent[op+": "+p]; ok {
				continue
			}
			t.Errorf("%s: the contract declares %s and %s has no field for it: the server never sends it", op, p, a.goType)
		}
	}
	for k, why := range declaredNeverSent {
		if why == "" {
			t.Errorf("declaredNeverSent %s has no reason", k)
		}
	}
}
